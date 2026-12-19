"""Command-line entry point for Gate (M0, Session 5).

Wires the existing stages into one local run: parse arguments, read the
evidence files the caller captured (a git unified diff and, optionally,
per-tool static-analysis JSON output), run Diff Guard and the static
analysis adapter, render the verdict, write the JSON run report and
print the human-readable decision trace to stdout. No network, no LLM,
no tool execution — the caller runs the tools and hands Gate their
output, exactly as the Session 3 brief fixed. The clock is injected
(``now``) so runs are deterministic and testable.

This module closes the recorded future-CLI notes:

- Sessions 2/3: "DiffParseError propagates; mapping it to a StageResult
  with outcome ``error`` is the future CLI's responsibility" (and the
  same for ``StaticAnalysisParseError``) — ``_error_stage`` builds that
  outcome=error StageResult, fail closed, with evidence hashes over the
  error message.
- Session 4: "CLI wiring, and report rendering beyond this model" — the
  verdict model is wired in via ``render_verdict`` and the report is
  rendered by ``gate_core.report``.

Documented interpretation of the Session 5 (frozen v5.2) brief
===============================================================

Interface
---------
``gate --diff <path> [--static tool=path ...] [--report path] [--stdout]``.
``--diff`` is required (a run without diff evidence is meaningless).
Each ``--static`` value is ``tool=path`` with tool one of ruff, bandit,
pyright; a tool may appear at most once (the stage names embed the tool,
and a duplicate would launder one tool's evidence under another). The
report defaults to ``gate-report.json`` in the current directory.
``--stdout`` additionally prints the full decision trace.

Stage naming
------------
Diff Guard runs as stage ``diff_guard``. Each static analysis input runs
as its own stage named ``static_analysis_<tool>``: the verdict engine
consumes per-stage results, and merging three tools into one stage
would let one tool's error hide another's findings. The required set
passed to ``render_verdict`` is every stage name (all M0 stages are
mandatory), so an absent stage can never pass silently.

Error mapping (fail closed)
---------------------------
A malformed diff, a malformed tool output, an unreadable or missing
evidence file, or a directory passed where a file was expected all map
to a ``StageResult(outcome="error")`` for that stage — never a crash,
never a skipped stage. The error stage carries the same digests as the
real stage would (``stage_config_digest`` from the stage module,
``runtime_config_digest`` over the CLI's own error config), and
``evidence_hashes`` contains the sha256 of the error text (UTF-8,
surrogate-safe: unencodable text is hashed over its surrogatepass
encoding so hostile input still produces stable evidence). The verdict
engine then treats error outcomes as needs_human (required stage
errored), which is exactly the documented contract.

Exit codes
----------
0 = pass, 1 = block, 2 = needs_human (mirrors the verdict; anything
else would invite callers to script against an unstable convention).
Argument errors exit 2 via argparse before any stage runs.

Out of M0 scope (documented decision): running the tools, capturing
exit codes/stderr (the caller supplies ``tool=path`` files; the adapter
cross-checks nothing about exit codes here — ``tool_exit_code`` stays
``None`` by documented opt-out), config files, baseline stores, SARIF.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from datetime import UTC, datetime
from pathlib import Path

from gate_core import diff_guard, static_analysis
from gate_core.contracts import Finding, IntegrityEvent, StageResult
from gate_core.diff_guard import DiffGuardConfig
from gate_core.report import build_report, dump_report
from gate_core.verdict import render_verdict

DEFAULT_REPORT: str = "gate-report.json"


def _decision_status(decision: str) -> int:
    """Process exit status for one verdict decision.

    0 = the run passed, 1 = blocked, 2 = needs a human. (Written as a
    function, not a ``pass``-keyed dict literal: a dict whose key or
    variable name resembles a credential trips bandit's B105 heuristic.)
    """
    if decision == "block":
        return 1
    if decision == "needs_human":
        return 2
    return 0


_STATIC_TOOLS: tuple[str, ...] = ("ruff", "bandit", "pyright")


class _Arguments:
    """Parsed CLI arguments (argparse namespace with a typed facade)."""

    def __init__(self, namespace: argparse.Namespace) -> None:
        self.diff: str = namespace.diff
        self.static: tuple[str, ...] = tuple(namespace.static)
        self.report: str = namespace.report
        self.stdout: bool = namespace.stdout


def _parse_static_specs(values: list[str]) -> list[tuple[str, str]]:
    """Validate ``tool=path`` specs; return (tool, path) pairs in order."""
    specs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for value in values:
        tool, separator, path = value.partition("=")
        if not separator:
            _usage_error(
                f"--static expects tool=path (one of {', '.join(_STATIC_TOOLS)}): {value!r}"
            )
        if tool not in _STATIC_TOOLS:
            _usage_error(
                f"unknown static analysis tool {tool!r} "
                f"(expected one of {', '.join(_STATIC_TOOLS)})"
            )
        if tool in seen:
            _usage_error(f"duplicate --static tool: {tool}")
        if not path:
            _usage_error(f"--static {tool}= requires a path")
        seen.add(tool)
        specs.append((tool, path))
    return specs


def _usage_error(message: str) -> None:
    """Print a usage error to stderr and exit 2 (the argparse convention)."""
    print(f"gate: error: {message}", file=sys.stderr)
    raise SystemExit(2)


def parse_arguments(argv: list[str]) -> _Arguments:
    """Parse and validate the CLI arguments (exit 2 on any error)."""
    parser = argparse.ArgumentParser(
        prog="gate",
        description="Gate: verify agent-produced evidence locally (M0).",
    )
    parser.add_argument(
        "--diff",
        required=True,
        help="path to a file holding the git unified diff under review",
    )
    parser.add_argument(
        "--static",
        action="append",
        default=[],
        metavar="TOOL=PATH",
        help="static analysis output file; TOOL is ruff, bandit or pyright "
        "(repeatable, once per tool)",
    )
    parser.add_argument(
        "--report",
        default=DEFAULT_REPORT,
        help=f"path for the JSON run report (default: {DEFAULT_REPORT})",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="print the full decision trace to stdout",
    )
    args = parser.parse_args(argv)
    _parse_static_specs(args.static)
    return _Arguments(args)


def _read_evidence(path: str) -> str:
    """Read one evidence file, failing closed on anything unusual."""
    target = Path(path)
    if target.is_dir():
        raise IsADirectoryError(f"is a directory: {path}")
    return target.read_text(encoding="utf-8")


def _error_evidence_hash(message: str) -> str:
    """Stable evidence hash for an error stage (surrogate-safe)."""
    return hashlib.sha256(message.encode("utf-8", "surrogatepass")).hexdigest()


def _error_stage(
    *,
    stage: str,
    message: str,
    stage_config_digest: str,
    started: datetime,
    ended: datetime,
) -> StageResult:
    """Build the fail-closed outcome=error StageResult for one stage.

    Closes the Sessions 2/3 note: parse and IO errors map to an error
    stage result instead of propagating out of the run.
    """
    return StageResult(
        stage=stage,
        required=True,
        outcome="error",
        tool_digest=None,
        stage_config_digest=stage_config_digest,
        runtime_config_digest=_error_runtime_digest(message),
        baseline_ref=None,
        evidence_hashes=(_error_evidence_hash(message),),
        started=started,
        ended=ended,
    )


_ERROR_RUNTIME_DIGEST_PAYLOAD: str = "gate-cli-error/1"


def _error_runtime_digest(message: str) -> str:
    """Runtime config digest for an error stage: the CLI error schema."""
    payload = f"{_ERROR_RUNTIME_DIGEST_PAYLOAD}\n{message}"
    return "sha256:" + hashlib.sha256(payload.encode("utf-8", "surrogatepass")).hexdigest()


def _diff_guard_default_digest() -> str:
    """sha256 over the canonical default DiffGuardConfig JSON (stage digest)."""
    config = DiffGuardConfig()
    payload = (
        f'{{"max_diff_bytes":{config.max_diff_bytes},"max_file_changes":{config.max_file_changes}}}'
    )
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


_DIFF_GUARD_DEFAULT_DIGEST: str = _diff_guard_default_digest()

_STATIC_CONFIG_DIGEST: str = static_analysis.STATIC_ANALYSIS_CONFIG_DIGEST


def _run_diff_stage(
    diff_text: str, started: datetime, ended: datetime
) -> tuple[
    StageResult,
    tuple[Finding, ...],
    tuple[IntegrityEvent, ...],
]:
    """Run Diff Guard, mapping any failure to an error stage result."""
    try:
        result = diff_guard.run_diff_guard(diff_text, started=started, ended=ended)
    except (diff_guard.DiffParseError, OSError, UnicodeError) as exc:
        message = f"diff_guard: {type(exc).__name__}: {exc}"
        return (
            _error_stage(
                stage="diff_guard",
                message=message,
                stage_config_digest=_DIFF_GUARD_DEFAULT_DIGEST,
                started=started,
                ended=ended,
            ),
            (),
            (),
        )
    return result.stage_result, result.findings, result.events


def _run_static_stage(
    tool: str,
    output: str,
    started: datetime,
    ended: datetime,
) -> tuple[
    StageResult,
    tuple[Finding, ...],
    tuple[IntegrityEvent, ...],
]:
    """Run one static analysis stage, mapping failures to error results.

    The adapter emits the fixed stage name ``static_analysis``; the CLI
    re-anchors the StageResult to ``static_analysis_<tool>`` so each
    tool's evidence stays a distinct stage for the verdict engine (one
    stage per tool: a merged stage could hide one tool's error behind
    another's findings). Every other field is carried over unchanged.
    """
    stage = f"static_analysis_{tool}"
    try:
        result = static_analysis.run_static_analysis(
            output,
            tool=tool,
            started=started,
            ended=ended,
        )
    except (static_analysis.StaticAnalysisParseError, OSError, UnicodeError) as exc:
        message = f"{stage}: {type(exc).__name__}: {exc}"
        return (
            _error_stage(
                stage=stage,
                message=message,
                stage_config_digest=_STATIC_CONFIG_DIGEST,
                started=started,
                ended=ended,
            ),
            (),
            (),
        )
    anchored = result.stage_result.model_copy(update={"stage": stage})
    return anchored, result.findings, result.events


def _iso_utc(now: datetime) -> str:
    """Canonical UTC ISO-8601 run id: ``YYYY-MM-DDTHH:MM:SSZ``."""
    stamp = now.astimezone(UTC)
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")


def run_gate(
    *,
    diff_path: str,
    static_paths: tuple[str, ...] = (),
    report_path: str = DEFAULT_REPORT,
    now: datetime | None = None,
    stdout: bool = False,
) -> int:
    """Run all stages over the evidence files; write the report; exit code.

    Every stage failure is contained: the stage reports ``error`` and
    the run continues, so one broken evidence file can never hide
    another stage's findings. The exit code mirrors the verdict.
    """
    started = now if now is not None else datetime.now(tz=UTC)
    specs = _parse_static_specs(list(static_paths))
    ended = started

    stages: list[StageResult] = []
    findings_by_stage: dict[str, tuple[Finding, ...]] = {}
    events: list[IntegrityEvent] = []

    diff_text: str
    try:
        diff_text = _read_evidence(diff_path)
    except (OSError, UnicodeError) as exc:
        message = f"diff_guard: {type(exc).__name__}: {exc}"
        stages.append(
            _error_stage(
                stage="diff_guard",
                message=message,
                stage_config_digest=_DIFF_GUARD_DEFAULT_DIGEST,
                started=started,
                ended=ended,
            )
        )
        findings_by_stage["diff_guard"] = ()
    else:
        stage_result, findings, stage_events = _run_diff_stage(diff_text, started, ended)
        stages.append(stage_result)
        findings_by_stage[stage_result.stage] = findings
        events.extend(stage_events)

    for tool, path in specs:
        stage = f"static_analysis_{tool}"
        output: str
        try:
            output = _read_evidence(path)
        except (OSError, UnicodeError) as exc:
            message = f"{stage}: {type(exc).__name__}: {exc}"
            stages.append(
                _error_stage(
                    stage=stage,
                    message=message,
                    stage_config_digest=_STATIC_CONFIG_DIGEST,
                    started=started,
                    ended=ended,
                )
            )
            findings_by_stage[stage] = ()
            continue
        stage_result, findings, stage_events = _run_static_stage(tool, output, started, ended)
        stages.append(stage_result)
        findings_by_stage[stage_result.stage] = findings
        events.extend(stage_events)

    verdict = render_verdict(
        stages,
        (result.stage for result in stages),
        findings_by_stage,
    )
    run = build_report(
        run_id=_iso_utc(started),
        verdict=verdict,
        stage_results=stages,
        findings_by_stage=findings_by_stage,
        integrity_events=events,
    )
    dump_report(run, report_path)
    if stdout:
        print(f"gate: decision={verdict.decision}", file=sys.stdout)
        for line in verdict.decision_trace:
            print(line, file=sys.stdout)
    return _decision_status(verdict.decision)


def main(argv: list[str] | None = None) -> int:
    """Console entry point; returns the process exit code."""
    arguments = parse_arguments(sys.argv[1:] if argv is None else argv)
    return run_gate(
        diff_path=arguments.diff,
        static_paths=arguments.static,
        report_path=arguments.report,
        stdout=arguments.stdout,
    )


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
