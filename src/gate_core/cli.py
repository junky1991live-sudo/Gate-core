"""Command-line entry point for Gate (M0, Session 5).

Wires the existing stages into one local run: parse arguments, read the
evidence files the caller captured (a git unified diff and, optionally,
per-tool static-analysis JSON output), run Diff Guard and the static
analysis adapter, render the verdict, write the JSON run report and
print the human-readable decision trace to stdout. No network, no LLM,
no tool execution — the caller runs the tools and hands Gate their
output, exactly as the Session 3 brief fixed. The clock is injected
(``now``) so runs are deterministic and testable, and must be
timezone-aware: a naive clock is rejected up front with a controlled
``GateArgumentError`` instead of crashing inside contract construction
or being silently reinterpreted as local time; the validated clock is
normalised to UTC once, at entry, so the run id carries one canonical
form, and a clock near ``datetime`` min/max whose conversion overflows
is the same controlled argument error (Session 5 round-2 hardening).
Round-5 (B5): the run id is the injected clock's anchor, while each
stage's ``started``/``ended`` are REAL UTC observations made around
that stage's actual work — distinct and accurate, never a fabricated
``started == ended`` pair. Round-6 (note 2) makes the determinism
claim precise: the verdict and the timestamp-FREE ``evidence_digest``
are stable for identical evidence regardless of the wall-clock time
the run executed at; the per-stage timestamps and the
``run_binding_digest`` that pins them together with the run id are the
report's wall-clock surface and vary between two real runs by design
(they describe real elapsed time).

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
report defaults to ``gate-report.json`` in the current directory and
must not be empty, contain ``..`` segments, a NUL byte, be a
non-regular file (a FIFO or ``/dev/null`` is refused, never replaced),
traverse a symlinked component, or name a ``--diff``/``--static``
evidence file (round-5, B3: the write must never overwrite the evidence
it just verified) — the report writer refuses all of them and writes
atomically. ``--require-static`` (round-5, B4) makes static-analysis
evidence mandatory: with no ``--static`` spec the run synthesizes a
``static_analysis`` error stage and exits needs_human — never a
diff-only pass. ``--stdout`` additionally prints the full
decision trace, ending with the report's bound ``evidence_digest``,
BEFORE the report write (round-5, B2; the digest line: round-11,
review note I1 — a consumer piping stdout can pin the printed verdict to
its evidence without reading the report file): a failed write
(controlled stderr, exit 2) can no longer silently suppress the
decision, and a consumer closing the pipe early is survived cleanly
(stdout is redirected to /dev/null, the report is still written, the
exit code still mirrors the verdict).

Bounded evidence reads
----------------------
Every evidence file is read through ``_read_bounded``: the stream is
pulled in bounded chunks (never one unbounded ``read()``) and the cap
is enforced WHILE streaming — an unbounded stream fails closed after
at most ``max_bytes + 1`` bytes, and no single read ever requests more
than the chunk size. A hostile oversized file is never fully loaded
into memory, so no run can be memory-exhausted by a fake evidence file.
Round-5 path discipline (B3, TOCTOU-closed): the file is opened through
a component-by-component ``O_NOFOLLOW`` walk — every directory
component AND the final component must be real names, never symlinks —
so the read can never be redirected and the descriptor the read uses
is the descriptor the walk validated. A NUL byte in the path,
non-regular files (FIFOs would hang the run; directories and devices
misbehave) and a replaced-between-stat-and-open inode are rejected
with a controlled ``OSError`` that maps to that stage's error outcome —
never a crash, a hang, a redirected read or a hidden pass: a symlinked
evidence file (final component included) is the stage's ``error``
outcome.
Diff evidence is capped at Diff Guard's own ``DEFAULT_MAX_DIFF_BYTES``
(the stage's documented byte limit) and static-analysis evidence at the
documented CLI cap ``MAX_STATIC_EVIDENCE_BYTES``. A diff file over the
byte limit emits exactly the stage's own GATE-DG-007 block signal (via
``diff_guard.oversized_diff_result``: same rule, message and evidence
event the in-stage check produces, with the evidence hash covering the
bounded head actually inspected) — the block taxonomy is preserved, not
downgraded to an error. A static file over the CLI cap maps to that
stage's error outcome (needs_human): the CLI cannot normalise evidence
it refuses to load, and the adapter's own entry-count limit still
applies underneath.

Repository root and path normalisation
---------------------------------------
``run_gate`` takes ``repo_root`` (default: the working directory) and
passes it to the static-analysis adapter, so absolute tool paths
inside the root relativise and no host path leaks into findings,
reports or verdicts. Configuration inputs normalise consistently:
``--static`` tool names are stripped and case-folded (``RUFF=`` and
``ruff=`` name the same tool; the duplicate rule applies AFTER the
normalisation), spec paths are stripped, and the CLI's own
``--diff``/``--report`` path arguments are stripped the same way.
Exit codes normalise through the adapter's per-tool table
(``tool_exit_code`` stays ``None`` here by the documented opt-out:
the CLI does not capture exit codes itself).

Verdict wiring
---------------
The run feeds every stage's integrity events to ``render_verdict``
(``integrity_events=``), so a hard tamper signal blocks the verdict —
never diluted by passing stages — and the decision trace records the
event. The event channel being engaged also makes the render fail
closed on any stage carrying no evidence hashes; every stage the CLI
builds (real or error) carries evidence hashes. The render is also
evidence-bound (the execution-limits review round): the CLI computes
``verdict_evidence_digest`` over exactly the stages, required set,
findings and events it hands to ``render_verdict`` and passes it as
``bound_evidence_digest`` — the render recomputes the digest over the
same evidence, and any mismatch (tampering between the binding and the
render, or a wiring bug that drops or swaps evidence) fails closed with
a controlled stderr message and exit 2, never a verdict, never a report.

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
evidence file, an invalid-UTF-8 file, or a directory passed where a file
was expected all map to a ``StageResult(outcome="error")`` for that
stage — never a crash, never a skipped stage. Round-4 review hardening
(note 4): an evidence file replaced between the check and the open, or
changed in size under the bounded read (deleted, truncated or appended
mid-read), is the same ``error`` mapping via ``_EvidenceMutatedError``
— a mutated read is never treated as absent-but-clean evidence. The
error stage carries
the same digests as the real stage would (``stage_config_digest``
sourced from the stage module itself — ``diff_guard.config_digest()`` /
``static_analysis.STATIC_ANALYSIS_CONFIG_DIGEST``, a single spelling
that cannot drift from the real stage's digest — and
``runtime_config_digest`` over the CLI's FIXED error schema, which is
configuration only: the error message is never mixed into the digest
(round-5, B5) — the message stays fully recorded as the stage's
evidence hash), and
``evidence_hashes`` contains the sha256 of the error text (UTF-8,
surrogate-safe: unencodable text is hashed over its surrogatepass
encoding so hostile input still produces stable evidence). The verdict
engine then treats error outcomes as needs_human (required stage
errored), which is exactly the documented contract.

Round-4 review hardening (note 6): the render, the report build and the
report write are all contained — a ``TypeError`` (a wiring bug) or any
``ValueError``/``OSError`` from those steps is a controlled stderr
message and exit 2, never a traceback, and a failed report write
prints no decision to stdout (no misleading pass or partial-evidence
claim).

Library boundary
----------------
``run_gate`` and ``parse_arguments`` are library-callable: malformed
``--static`` specs and naive clocks raise ``GateArgumentError`` (a
``ValueError``) — never ``SystemExit``, never a stderr print. Only the
CLI boundary converts it: ``parse_arguments``/``main`` print
``gate: error: ...`` to stderr and exit 2 (the argparse convention).
A report that cannot be written (missing parent directory, permission
denied, directory target, ``..`` or symlinked path) is a controlled
needs_human outcome too: the run prints ``gate: error: cannot write
report ...`` to stderr and exits 2 — a verdict whose evidence record
could not be persisted is exactly a human decision point, and a
traceback would be the crash the fail-closed contract forbids.

Exit codes
----------
0 = pass, 1 = block, 2 = needs_human (mirrors the verdict; anything
else would invite callers to script against an unstable convention).
Argument errors exit 2 via argparse before any stage runs, and a failed
report write also exits 2 (needs_human), as documented above. One
deliberate exception (round-11, review note L3): a write refused because the
run id was already used (two runs in one UTC second) still mirrors a
BLOCK verdict — exit 1 — because the refusal masks neither the decision
the run rendered nor its evidence; a refused PASS stays needs_human
(2): its report never landed, so nothing may claim it passed.

Attestation trust boundary (round-4 review hardening, note 8)
--------------------------------------------------------------
The ``--tool-version`` / ``--tool-executable`` / ``--tool-exit-code``
flags are CALLER ATTESTATIONS — claims about the tool that produced
each ``--static`` output — not proof that a tool actually ran. Gate
(M0) never executes tools itself, so the strongest honest binding
available is implemented: the attested identity binds into the
stage's ``tool_digest`` and the attested exit code is cross-checked
against the parsed output (a contradiction is the stage's error).
What that binding honestly does NOT prove: a dishonest caller can
fabricate a consistent (version, executable, exit code, output)
quadruple, because Gate never observed the execution. Genuine
execution attestation — Gate running the tool itself, or signed
attestation records — is M1 scope and explicitly deferred; nothing in
this module or its report claims execution was verified. The same
boundary applies to the report's unsigned ``evidence_digest`` (see
``gate_core.report``): it is an integrity digest, not a signature.

Out of M0 scope (documented decision): running the tools, capturing
exit codes/stderr (the caller supplies ``tool=path`` files; the adapter
cross-checks nothing about exit codes here — ``tool_exit_code`` stays
``None`` by documented opt-out), config files, baseline stores, SARIF.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import fcntl
import hashlib
import os
import stat
import sys
import time
from collections.abc import Callable, Generator, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, NoReturn

from gate_core import diff_guard, static_analysis
from gate_core.contracts import Finding, IntegrityEvent, StageResult
from gate_core.report import RunReport, build_report, dump_report
from gate_core.verdict import Verdict, render_verdict, verdict_evidence_digest

DEFAULT_REPORT: str = "gate-report.json"

#: Names this module exports for its tested surface. ``_read_bounded``,
#: ``_read_evidence``, ``_error_stage``, ``_EvidenceTooLargeError`` and
#: ``_EvidenceMutatedError`` carry a leading
#: underscore (internal helpers, never part of the CLI's public
#: promise) yet ARE part of the module's tested API: the test suite
#: pins them by these exact names. Declaring them in ``__all__`` keeps
#: pyright's reportPrivateUsage honest for every OTHER private name
#: while recognising these as deliberate exports.
__all__ = [
    "_EvidenceMutatedError",
    "_EvidenceTooLargeError",
    "_error_stage",
    "_read_bounded",
    "_read_evidence",
    "_read_report_target",
]

#: Bounded read cap for static-analysis evidence files (bytes). The
#: adapter deliberately carries no raw byte-size limit (its entry-count
#: limit bounds the parsing work), but the CLI still refuses to load an
#: unbounded file into memory: a hostile multi-gigabyte "tool output"
#: maps to that stage's error outcome instead of exhausting memory.
MAX_STATIC_EVIDENCE_BYTES: int = 8 * 1024 * 1024

#: Chunk size for every bounded evidence read (bytes). Small enough
#: that no single read is unbounded, large enough that real files take
#: a handful of reads; the cap itself is enforced while streaming.
_READ_CHUNK_BYTES: int = 64 * 1024

#: Bounded read cap for the report TARGET at the write point (bytes).
#: Round-10 (review note B3): the duplicate-run-id check reads whatever the
#: ``--report`` path currently is, and that read must be exactly as
#: disciplined as an evidence read — a real gate report is tiny, so a
#: target beyond this cap is not something Gate reloaded anyway; the
#: cap keeps a hostile multi-gigabyte target from exhausting memory
#: instead of failing the bounded read.
#: Round-12 (review note M1/N2): the cap is also the FAIL-CLOSED boundary
#: for large report targets — an over-cap REGULAR target cannot be
#: reloaded, so it cannot be proven NOT to be a previously landed
#: report under this run id, and the write is REFUSED (needs_human),
#: never a silent replace (see ``_OversizedReportTargetError``).
_MAX_REPORT_TARGET_READ_BYTES: int = 8 * 1024 * 1024

#: Round-12 (review note N4): the report-directory lock timeout (seconds).
#: The write point's exclusive flock was a BLOCKING acquire — a holder
#: that never releases hung every later same-directory run forever.
#: The acquire now polls LOCK_NB under this deadline; on timeout the
#: write is refused (needs_human) with the directory and the timeout
#: named, never a hang.
_REPORT_LOCK_TIMEOUT_SECONDS: float = 10.0

#: The poll interval between LOCK_NB attempts — short enough that the
#: acquire is responsive to a release, long enough that a waiting run
#: costs no measurable CPU.
_REPORT_LOCK_POLL_SECONDS: float = 0.05


class GateArgumentError(ValueError):
    """Raised on invalid CLI arguments or argument-like inputs.

    Carried by ``run_gate`` and ``parse_arguments`` as a plain
    ``ValueError`` (library callers catch or propagate it); only the CLI
    boundary converts it into the documented stderr message and exit 2.
    """


def _decision_status(decision: str) -> int:
    """Process exit status for one verdict decision.

    0 = the run passed, 1 = blocked, 2 = needs a human. (Written as a
    function, not a ``pass``-keyed dict literal: bandit's B105 fires on
    any dict literal carrying a ``pass`` KEY — verified against the
    pinned bandit 1.9.4 and pinned by test, whatever the variable is
    named — while a credential-like variable name alone does NOT fire
    on a dict display, only on a plain string assignment.)
    """
    if decision == "block":
        return 1
    if decision == "needs_human":
        return 2
    return 0


def _refused_write_status(decision: str) -> int:
    """Process exit status when the report write was refused (L3).

    Round-11 (review note L3): a write refused under a REUSED run id must
    not mask the verdict the run already rendered and printed. A BLOCK
    decision still mirrors to exit 1 — a CI must never read "tool
    problem, retry" (2) off a blocked change. A refused PASS may never
    exit 0: that run's report never landed, so nothing may claim it
    passed (needs_human, 2). needs_human maps to 2 either way.
    """
    if decision == "block":
        return 1
    return 2


_STATIC_TOOLS: tuple[str, ...] = ("ruff", "bandit", "pyright")


class _Arguments:
    """Parsed CLI arguments (argparse namespace with a typed facade)."""

    def __init__(
        self,
        namespace: argparse.Namespace,
        *,
        tool_versions: dict[str, str],
        tool_executables: dict[str, str],
        tool_exit_codes: dict[str, int],
    ) -> None:
        self.diff: str = namespace.diff
        self.static: tuple[str, ...] = tuple(namespace.static)
        self.report: str = namespace.report
        self.stdout: bool = namespace.stdout
        self.repo_root: str | None = namespace.repo_root
        # Round-5 review hardening (B4): the caller can make the static
        # stage REQUIRED for the run — its absence is then a synthesized
        # error stage (needs_human), never a silent diff-only pass.
        self.require_static: bool = namespace.require_static
        # Round-3 review hardening (N1/N6): the tool identity attestations
        # the caller supplies — parsed and validated, never raw strings.
        self.tool_versions: dict[str, str] = tool_versions
        self.tool_executables: dict[str, str] = tool_executables
        self.tool_exit_codes: dict[str, int] = tool_exit_codes


def _parse_static_specs(values: list[str]) -> list[tuple[str, str]]:
    """Validate and normalise ``tool=path`` specs; return (tool, path) pairs.

    Tool names are stripped and case-folded and spec paths are stripped
    BEFORE validation, so ``RUFF=`` and ``ruff=`` name the same tool and
    the duplicate rule applies AFTER the normalisation. Raises
    ``GateArgumentError`` (never ``SystemExit``): this is shared
    validation, usable from both the library entry point and the CLI
    boundary.
    """
    specs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for value in values:
        tool, separator, path = value.partition("=")
        if not separator:
            raise GateArgumentError(
                f"--static expects tool=path (one of {', '.join(_STATIC_TOOLS)}): {value!r}"
            )
        tool = tool.strip().casefold()
        path = path.strip()
        if tool not in _STATIC_TOOLS:
            raise GateArgumentError(
                f"unknown static analysis tool {tool!r} "
                f"(expected one of {', '.join(_STATIC_TOOLS)})"
            )
        if tool in seen:
            raise GateArgumentError(f"duplicate --static tool: {tool}")
        if not path:
            raise GateArgumentError(f"--static {tool}= requires a path")
        seen.add(tool)
        specs.append((tool, path))
    return specs


def _usage_error(message: str) -> NoReturn:
    """Print a usage error to stderr and exit 2 (the argparse convention)."""
    print(f"gate: error: {message}", file=sys.stderr)
    raise SystemExit(2)


def _parse_attestations(
    values: list[str], specs: list[tuple[str, str]], flag: str
) -> dict[str, str]:
    """Validate and normalise ``TOOL=VALUE`` identity attestations.

    Round-3 review hardening (N1/N6): every attestation names a tool
    that HAS a ``--static`` spec (attest what actually ran, never an
    unobserved tool), the tool appears at most once, and the value is
    stripped — a blank attestation is rejected, not silently kept.
    Raises ``GateArgumentError`` (never ``SystemExit``): shared
    validation, usable from the library entry point and the CLI
    boundary alike.
    """
    allowed = {tool for tool, _ in specs}
    attested: dict[str, str] = {}
    for value in values:
        tool, separator, payload = value.partition("=")
        if not separator:
            raise GateArgumentError(
                f"--{flag} expects TOOL=VALUE (one of {', '.join(sorted(allowed))}): {value!r}"
            )
        tool = tool.strip().casefold()
        if tool not in allowed:
            raise GateArgumentError(
                f"--{flag} attests tool {tool!r}, which has no --static spec "
                "(attest only what actually ran)"
            )
        if tool in attested:
            raise GateArgumentError(f"duplicate --{flag} attestation for tool: {tool}")
        payload = payload.strip()
        if not payload:
            raise GateArgumentError(f"--{flag} {tool}= requires a value")
        attested[tool] = payload
    return attested


def _parse_exit_code_attestations(
    values: list[str], specs: list[tuple[str, str]]
) -> dict[str, int]:
    """Validate ``TOOL=EXIT`` exit-code attestations (integers only)."""
    attested = _parse_attestations(values, specs, "tool-exit-code")
    codes: dict[str, int] = {}
    for tool, raw in attested.items():
        try:
            codes[tool] = int(raw)
        except ValueError:
            raise GateArgumentError(
                f"--tool-exit-code {tool}={raw!r} is not an integer exit code"
            ) from None
    return codes


def parse_arguments(argv: list[str]) -> _Arguments:
    """Parse and validate the CLI arguments; exit 2 on any error.

    Arguments:

    - ``--diff PATH`` (required): a file holding the git unified diff
      under review.
    - ``--static TOOL=PATH`` (repeatable, at most once per tool):
      static-analysis output file; TOOL must be one of ruff, bandit or
      pyright; a malformed spec or a duplicate tool is rejected.
    - ``--tool-version TOOL=VERSION`` / ``--tool-executable TOOL=PATH``
      / ``--tool-exit-code TOOL=CODE`` (repeatable, at most once per
      tool; round-3 review hardening, N1/N6): the caller attests the
      identity of the tool that produced each ``--static`` output — the
      version and executable bind into the stage's ``tool_digest``
      (the pyright version is attested exactly like ruff's), and the
      exit code is cross-checked against the parsed output (a
      contradiction is the stage's error, never a silent pass). The
      attested tool must have a ``--static`` spec; values are stripped;
      a non-integer exit code is rejected. These are caller
      attestations, not proof of execution — see the module's
      "Attestation trust boundary" section for the exact trust
      boundary and the M1 deferral of genuine execution attestation.
    - ``--report PATH``: path for the JSON run report, default
      ``gate-report.json`` in the current directory. The path must not
      contain ``..`` segments, a NUL byte, or a symlinked component
      (the writer rejects all three).
    - ``--repo-root PATH`` (round-3 review hardening): the repository
      root findings relativise against, instead of the working
      directory — cwd-independent runs for callers that invoke Gate
      from elsewhere.
    - ``--stdout``: additionally print the decision line and the full
      decision trace to stdout (diagnostics always go to stderr).

    Exit behaviour and error mapping: any argument error prints
    ``gate: error: ...`` to stderr and exits 2 (the argparse
    convention: argparse's own parse errors and this module's spec
    validation both exit 2; a spec error from ``run_gate`` raises
    ``GateArgumentError`` — a ``ValueError`` — for library callers,
    and only this boundary converts it to the stderr message and
    ``SystemExit(2)``).
    """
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
        "--tool-version",
        action="append",
        default=[],
        metavar="TOOL=VERSION",
        help="attest the version of the tool that produced TOOL=PATH "
        "(binds into the stage tool_digest; repeatable, once per tool)",
    )
    parser.add_argument(
        "--tool-executable",
        action="append",
        default=[],
        metavar="TOOL=PATH",
        help="attest the executable that produced TOOL=PATH "
        "(binds into the stage tool_digest; repeatable, once per tool)",
    )
    parser.add_argument(
        "--tool-exit-code",
        action="append",
        default=[],
        metavar="TOOL=CODE",
        help="attest the exit code the tool exited with (cross-checked "
        "against its output; repeatable, once per tool)",
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        metavar="PATH",
        help="repository root findings relativise against (default: the working directory)",
    )
    parser.add_argument(
        "--require-static",
        action="store_true",
        help="require static-analysis evidence: with no --static spec the run "
        "synthesizes an error stage and exits needs_human, never a diff-only pass",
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
    try:
        specs = _parse_static_specs(args.static)
        tool_versions = _parse_attestations(args.tool_version, specs, "tool-version")
        tool_executables = _parse_attestations(args.tool_executable, specs, "tool-executable")
        tool_exit_codes = _parse_exit_code_attestations(args.tool_exit_code, specs)
    except GateArgumentError as exc:
        _usage_error(str(exc))
    return _Arguments(
        args,
        tool_versions=tool_versions,
        tool_executables=tool_executables,
        tool_exit_codes=tool_exit_codes,
    )


class _EvidenceTooLargeError(Exception):
    """Internal: an evidence file exceeded the bounded read cap."""

    def __init__(self, path: str, total_bytes: int, head_bytes: bytes) -> None:
        self.path = path
        self.total_bytes = total_bytes
        self.head_bytes = head_bytes
        super().__init__(f"evidence file exceeds the read cap: {path}: {total_bytes} bytes")


class _EvidencePathError(OSError):
    """An evidence path that must never be opened (controlled, fail closed).

    A subtype of ``OSError`` so the existing error mapping — an unreadable
    evidence file becomes that stage's ``error`` outcome — catches these
    path rejections exactly like a missing or unreadable file.
    """


class _EvidenceMutatedError(OSError):
    """An evidence file that changed identity or content mid-read (fail closed).

    Round-4 review hardening (note 4): an evidence file that is REPLACED
    between the pre-open check and the open (the run would read a
    different inode than it validated), or that changes SIZE under the
    bounded read (deleted, truncated or appended mid-read — the read
    returns a prefix that would otherwise parse as clean, complete
    evidence), is a controlled error: the stage's ``error`` outcome,
    never a truncated-but-clean pass. A subtype of ``OSError`` so the
    existing error mapping catches it like any unreadable evidence.

    Honest boundary (documented, not silently narrower): a file that is
    unlinked AFTER the open but before/during the read still reads its
    complete pre-unlink content through the open descriptor — that read
    is internally consistent, so it is accepted; what this class catches
    is every detectable swap and size change.
    """

    def __init__(self, path: str, reason: str) -> None:
        super().__init__(f"evidence file {path!r} mutated during the read: {reason}")


def _read_bounded(
    read: Callable[[int], bytes],
    *,
    max_bytes: int,
    chunk_size: int,
    path: str,
) -> bytes:
    """Pull a stream through bounded chunks, enforcing the cap WHILE streaming.

    The reader is called with at most ``chunk_size`` bytes at a time and
    at most ``max_bytes + 1`` bytes in total: an unbounded stream fails
    closed (``_EvidenceTooLargeError``) after reading at most one byte
    over the cap, and the run never buffers a huge read first and
    discovers the limit afterwards. A stream that ends at or under the
    cap is returned whole.
    """
    if chunk_size < 1:
        raise ValueError("chunk_size must be a positive integer")
    if max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer")
    chunks: list[bytes] = []
    total = 0
    while True:
        request = min(chunk_size, max_bytes - total + 1)
        chunk = read(request)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            raise _EvidenceTooLargeError(path=path, total_bytes=total, head_bytes=b"".join(chunks))
    return b"".join(chunks)


def _read_evidence(path: str, *, max_bytes: int) -> bytes:
    """Read at most ``max_bytes`` of one REGULAR evidence file, in bounded chunks.

    A file at or under the cap is returned whole; a file over the cap
    raises ``_EvidenceTooLargeError`` carrying the honest on-disk size
    (``os.fstat`` of the open handle — exact for regular files; the
    capped length itself when a device reports a smaller, meaningless
    size) plus the bounded head actually read, so the caller can emit
    the stage's own size signal and hash exactly what was inspected,
    without ever loading the whole file. Anything unreadable raises
    ``OSError`` (missing file, directory, permissions).

    Round-5 path discipline (B3, TOCTOU-closed): the file is opened
    through a component-by-component ``O_NOFOLLOW`` walk — every
    directory component AND the final component must be real names,
    never symlinks, so the read can never be redirected outside the
    intended tree and the check-then-open race a path-by-path
    ``is_symlink()`` walk leaves open is structurally impossible: the
    descriptor the read uses is the descriptor the walk validated.
    A symlinked evidence file (final component included) is therefore
    a controlled ``_EvidencePathError`` — a redirected read can never
    masquerade as legitimate evidence, and the stage maps the error to
    ``error`` (needs_human), never a hidden pass. Non-regular files
    (FIFOs would hang the run on ``open``; directories and devices
    misbehave) are rejected before and after the open, and the open is
    non-blocking so even a swap cannot hang it.

    Round-4 review hardening (note 4, deletion and swap detection): the
    ``os.stat`` identity taken BEFORE the walk anchors the file the run
    intends to read — the descriptor the walk opens must land on the
    same device and inode (a replacement between the stat and the open
    raises ``_EvidenceMutatedError``), and a regular file at or under
    the cap must read back exactly its size — fewer bytes (deleted or
    truncated mid-read) or more (appended) means the evidence changed
    under the read, which is the same controlled error, never a
    silently truncated-but-clean read. A file unlinked after the open
    still reads its complete pre-unlink content through the descriptor;
    that read is internally consistent and accepted (the honest
    boundary).
    """
    if "\x00" in path:
        raise _EvidencePathError(f"evidence path contains a NUL byte: {path!r}")
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode):
        raise _EvidencePathError(f"evidence path is not a regular file: {path}")
    handle = _walk_open_evidence(path)
    stream: Any = None
    try:
        handle_info = os.fstat(handle)
        if not stat.S_ISREG(handle_info.st_mode):
            raise _EvidencePathError(f"evidence path is not a regular file: {path}")
        # Round-4 (note 4): the open must land on the inode that was
        # checked — a swap between the stat and the open is a mutation.
        if (handle_info.st_dev, handle_info.st_ino) != (info.st_dev, info.st_ino):
            raise _EvidenceMutatedError(
                path, "the file was replaced between the check and the open"
            )
        stream = os.fdopen(handle, "rb")
        try:
            data = _read_bounded(
                stream.read, max_bytes=max_bytes, chunk_size=_READ_CHUNK_BYTES, path=path
            )
        except _EvidenceTooLargeError as exc:
            size = os.fstat(stream.fileno()).st_size
            if size < exc.total_bytes:
                size = exc.total_bytes
            raise _EvidenceTooLargeError(
                path=path, total_bytes=int(size), head_bytes=exc.head_bytes
            ) from exc
        # Round-4 (note 4): a regular file at or under the cap must read
        # back exactly its size — a short read (deletion/truncation
        # mid-read) or a long read (appending mid-read) is a mutation.
        expected = os.fstat(stream.fileno()).st_size
        if expected <= max_bytes and len(data) != expected:
            raise _EvidenceMutatedError(
                path,
                f"the file changed during the read: {len(data)} bytes read, {expected} expected",
            )
        return data
    finally:
        if stream is None:
            os.close(handle)
        else:
            stream.close()


def _walk_open_evidence(path: str) -> int:
    """Open the evidence file through an ``O_NOFOLLOW`` component walk.

    Every directory component and the final name are opened relative to
    the previous component's file descriptor with ``O_NOFOLLOW``, so a
    symlinked parent or a symlinked final component cannot redirect the
    read (round-5, B3) — and the walk's descriptor IS the read's
    descriptor, which leaves no check-then-open window. A symlinked
    final component fails with ``ELOOP`` (mapped to the structured
    ``_EvidencePathError``); a missing or unreadable component stays a
    plain ``OSError`` for the stage's error mapping.
    """
    if "\x00" in path:
        raise _EvidencePathError(f"evidence path contains a NUL byte: {path!r}")
    absolute = path.startswith("/")
    parts = [part for part in path.split("/") if part not in ("", ".")]
    if not parts:
        raise _EvidencePathError(f"evidence path is empty or a directory: {path!r}")
    name = parts.pop()
    current = os.open("/" if absolute else ".", os.O_RDONLY | os.O_DIRECTORY)
    chain: list[int] = [current]
    try:
        for component in parts:
            previous = chain[-1]
            try:
                nxt = os.open(
                    component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=previous
                )
            except OSError as exc:
                # A symlinked directory fails the O_NOFOLLOW open with
                # ELOOP, or with ENOTDIR on kernels where the O_DIRECTORY
                # check fires first; the lstat re-check is error
                # CLASSIFICATION only (the open already refused the
                # redirect — no TOCTOU window matters here).
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    with contextlib.suppress(OSError):
                        if stat.S_ISLNK(os.lstat(component, dir_fd=previous).st_mode):
                            raise _EvidencePathError(
                                f"evidence path traverses a symlinked directory: {component}"
                            ) from exc
                raise
            chain.append(nxt)
        previous = chain[-1]
        try:
            return os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=previous)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise _EvidencePathError(
                    f"evidence path is a symlink (final component): {path}"
                ) from exc
            raise
    finally:
        for fd in chain:
            with contextlib.suppress(OSError):
                os.close(fd)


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
        runtime_config_digest=_error_runtime_digest(),
        baseline_ref=None,
        evidence_hashes=(_error_evidence_hash(message),),
        started=started,
        ended=ended,
    )


_ERROR_RUNTIME_DIGEST_PAYLOAD: str = "gate-cli-error/1"


def _error_runtime_digest() -> str:
    """Runtime config digest for an error stage: the CLI error schema only.

    Round-5 review hardening (B5): the digest describes the
    CONFIGURATION the stage ran under, never the error text — an error
    message is evidence, not configuration, and mixing it in made the
    digest vary with the failure's wording. The message stays fully
    recorded as the stage's evidence (the sha256 of the error text in
    ``evidence_hashes``), so two different errors share one honest
    config digest while keeping distinct evidence hashes.
    """
    return "sha256:" + hashlib.sha256(_ERROR_RUNTIME_DIGEST_PAYLOAD.encode("utf-8")).hexdigest()


def _utc_now() -> datetime:
    """The real UTC clock observed per stage (round-5, B5).

    ``run_gate``'s ``now`` stays the run's injected anchor (the run id
    and its determinism); each stage's ``started``/``ended`` are real,
    distinct observations of the clock around the stage's actual work,
    so the report's timestamps are accurate, never a fabricated
    ``started == ended`` pair. Tests monkeypatch this helper for
    deterministic assertions.
    """
    return datetime.now(tz=UTC)


#: Stage-config digest the real Diff Guard stage carries (single
#: spelling, imported from the stage module — never re-derived here).
_DIFF_GUARD_DEFAULT_DIGEST: str = diff_guard.config_digest()

_STATIC_CONFIG_DIGEST: str = static_analysis.STATIC_ANALYSIS_CONFIG_DIGEST


def _run_diff_stage(
    diff_text: str, started: datetime
) -> tuple[
    StageResult,
    tuple[Finding, ...],
    tuple[IntegrityEvent, ...],
]:
    """Run Diff Guard, mapping any failure to an error stage result.

    Round-5 (B5): the stage's ``ended`` timestamp is the real clock
    observed after the stage's work — the caller passes only the
    ``started`` observation.
    """
    try:
        result = diff_guard.run_diff_guard(diff_text, started=started, ended=_utc_now())
    except (diff_guard.DiffParseError, OSError, UnicodeError) as exc:
        message = f"diff_guard: {type(exc).__name__}: {exc}"
        return (
            _error_stage(
                stage="diff_guard",
                message=message,
                stage_config_digest=_DIFF_GUARD_DEFAULT_DIGEST,
                started=started,
                ended=_utc_now(),
            ),
            (),
            (),
        )
    return result.stage_result, result.findings, result.events


def _anchor_stage_result(result: StageResult, stage: str) -> StageResult:
    """Re-anchor the adapter's fixed stage name to ``static_analysis_<tool>``.

    Rebuilt through the ``StageResult`` constructor — never
    ``model_copy(update=...)``, which bypasses every pydantic validator
    (digest formats, strict types, the ``ended >= started`` invariant)
    and so could only be trusted if the update were already known valid.
    Every other field is carried over unchanged.
    """
    fields: dict[str, Any] = {name: getattr(result, name) for name in type(result).model_fields}
    fields["stage"] = stage
    return StageResult(**fields)


def _validated_attestations(
    values: Mapping[str, str] | None, specs: list[tuple[str, str]], field: str
) -> dict[str, str]:
    """Validate library-supplied identity attestations (fail closed).

    ``run_gate`` accepts the attestations as a mapping (the CLI hands
    the parsed flags through); every key must name a tool with a
    ``--static`` spec, values are stripped, and blanks are rejected —
    the same rules the CLI boundary enforces, applied at the library
    boundary so direct callers cannot bypass them.
    """
    allowed = {tool for tool, _ in specs}
    validated: dict[str, str] = {}
    if values is None:
        return validated
    for raw_tool, raw_value in values.items():
        tool = raw_tool.strip().casefold()
        if tool not in allowed:
            raise GateArgumentError(
                f"{field} attests tool {tool!r}, which has no static spec "
                "(attest only what actually ran)"
            )
        value = raw_value.strip()
        if not value:
            raise GateArgumentError(f"{field}[{tool!r}] must be a non-blank string")
        validated[tool] = value
    return validated


def _validated_exit_codes(
    values: Mapping[str, int] | None, specs: list[tuple[str, str]]
) -> dict[str, int]:
    """Validate library-supplied exit-code attestations (integers only)."""
    allowed = {tool for tool, _ in specs}
    validated: dict[str, int] = {}
    if values is None:
        return validated
    for raw_tool, code in values.items():
        tool = raw_tool.strip().casefold()
        if tool not in allowed:
            raise GateArgumentError(
                f"tool_exit_codes attests tool {tool!r}, which has no static spec "
                "(attest only what actually ran)"
            )
        if isinstance(code, bool):
            raise GateArgumentError(
                f"tool_exit_codes[{tool!r}] must be an integer exit code, not bool"
            )
        validated[tool] = code
    return validated


def _run_static_stage(
    tool: str,
    output: str,
    started: datetime,
    repo_root: str,
    *,
    tool_version: str | None = None,
    tool_executable: str | None = None,
    tool_exit_code: int | None = None,
) -> tuple[
    StageResult,
    tuple[Finding, ...],
    tuple[IntegrityEvent, ...],
]:
    """Run one static analysis stage, mapping failures to error results.

    The adapter emits the fixed stage name ``static_analysis``; the
    re-anchored StageResult carries ``static_analysis_<tool>`` so each
    tool's evidence stays a distinct stage for the verdict engine (one
    stage per tool: a merged stage could hide one tool's error behind
    another's findings). ``repo_root`` relativises absolute tool paths
    inside the repository so no host path leaks into findings;
    ``tool_version``/``tool_executable``/``tool_exit_code`` are the
    caller's identity attestations, bound into ``tool_digest`` and
    cross-checked against the parsed output (N1/N6). Every other field
    is carried over unchanged, through full validation. Round-5 (B5):
    the stage's ``ended`` is the real clock observed after the work.
    """
    stage = f"static_analysis_{tool}"
    try:
        result = static_analysis.run_static_analysis(
            output,
            tool=tool,
            repo_root=repo_root,
            tool_version=tool_version,
            tool_executable=tool_executable,
            tool_exit_code=tool_exit_code,
            started=started,
            ended=_utc_now(),
        )
    except (static_analysis.StaticAnalysisParseError, OSError, UnicodeError) as exc:
        message = f"{stage}: {type(exc).__name__}: {exc}"
        return (
            _error_stage(
                stage=stage,
                message=message,
                stage_config_digest=_STATIC_CONFIG_DIGEST,
                started=started,
                ended=_utc_now(),
            ),
            (),
            (),
        )
    anchored = _anchor_stage_result(result.stage_result, stage)
    return anchored, result.findings, result.events


def _iso_utc(now: datetime) -> str:
    """Canonical UTC ISO-8601 run id: ``YYYY-MM-DDTHH:MM:SSZ``.

    ``now`` must be timezone-aware (``run_gate`` rejects naive clocks at
    entry): ``astimezone`` on a naive clock would silently reinterpret it
    in the machine's local timezone and make the run id machine-dependent.
    """
    stamp = now.astimezone(UTC)
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")


def _validated_clock(now: datetime | None) -> datetime:
    """The run clock: injected (must be aware) or the real UTC now.

    A naive ``datetime`` would crash deep inside ``StageResult``
    construction with a pydantic ``ValidationError`` and be silently
    reinterpreted as local time by ``astimezone`` — rejected up front
    with the documented ``GateArgumentError`` instead. Round-2
    hardening: the clock is normalised to UTC HERE, so every timestamp
    the run emits — the run id and every stage's ``started``/``ended``
    — carries one canonical UTC form, and an aware clock near
    ``datetime.min``/``max`` whose UTC conversion overflows is the same
    controlled ``GateArgumentError`` BEFORE any work, not an uncaught
    ``OverflowError`` after the stages have run.
    """
    if now is None:
        return datetime.now(tz=UTC)
    if now.tzinfo is None or now.utcoffset() is None:
        raise GateArgumentError(
            f"now must be a timezone-aware datetime, got a naive one: {now.isoformat()!r}"
        )
    try:
        return now.astimezone(UTC)
    except (OverflowError, ValueError) as exc:
        raise GateArgumentError(
            f"now cannot be represented in UTC ({type(exc).__name__}: {exc}): {now.isoformat()!r}"
        ) from exc


def _validated_repo_root(repo_root: str | None) -> str:
    """The repository root findings relativise against (cwd by default).

    An explicitly provided root is stripped like every other path
    argument; a blank one is a controlled ``GateArgumentError``, never a
    silently assumed root.
    """
    if repo_root is None:
        return os.getcwd()
    root = repo_root.strip()
    if not root:
        raise GateArgumentError("repo_root must be a non-empty path when provided")
    return root


def _print_decision_trace(verdict: Verdict, evidence_digest: str) -> None:
    """Print the decision line, trace and bound digest, surviving a closed pipe.

    Round-5 review hardening: ``--stdout`` promises the decision and
    the trace, so they print BEFORE the report write — a failed write
    (a controlled stderr message and exit 2) no longer silently
    suppresses them, and the trace the caller sees always matches the
    verdict the run reached. Round-11 (review note I1) extends the channel
    to the evidence binding: one final line carries the report's own
    ``evidence_digest``, so a consumer piping stdout (and discarding
    the report file) can pin the printed verdict to its evidence —
    the digest is the content binding, identical for identical
    evidence across clocks. A consumer closing the pipe early
    (``gate ... | head``) is not a run failure: stdout is redirected to
    ``/dev/null`` (so the interpreter's shutdown flush cannot raise
    again), the report write continues, and the exit code still mirrors
    the verdict.
    """
    try:
        print(f"gate: decision={verdict.decision}", file=sys.stdout)
        for line in verdict.decision_trace:
            print(line, file=sys.stdout)
        print(f"gate: evidence_digest={evidence_digest}", file=sys.stdout)
        sys.stdout.flush()
    except BrokenPipeError:
        with contextlib.suppress(OSError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def _reject_report_over_evidence(report_path: str, evidence_paths: Sequence[str]) -> None:
    """``--report`` must never overwrite an evidence input (B3).

    The report write replaces its target atomically; if that target IS
    the diff or a static-evidence file, the run would destroy the very
    evidence it just verified. Both spellings (the same absolute path)
    and the same file under different spellings (device + inode
    identity) are rejected up front with a controlled
    ``GateArgumentError``; a report target that does not exist yet is
    the normal case and passes.
    """
    report_abs = os.path.abspath(report_path)
    evidence_abs = [os.path.abspath(path) for path in evidence_paths]
    for evidence, absolute in zip(evidence_paths, evidence_abs, strict=True):
        if absolute == report_abs:
            raise GateArgumentError(
                f"the report path must not overwrite an evidence file: {evidence}"
            )
    try:
        report_stat = os.stat(report_path)
    except OSError:
        return
    for evidence, absolute in zip(evidence_paths, evidence_abs, strict=True):
        if absolute == report_abs:
            continue
        try:
            evidence_stat = os.stat(evidence)
        except OSError:
            continue
        if (report_stat.st_dev, report_stat.st_ino) == (
            evidence_stat.st_dev,
            evidence_stat.st_ino,
        ):
            raise GateArgumentError(
                f"the report path must not overwrite an evidence file: {evidence}"
            )


def _read_report_target(path: str) -> str | None:
    """Bounded, non-blocking read of a REGULAR report target, or ``None``.

    Round-10 (review note B3): the duplicate-run-id check must read the
    report target exactly as defensively as the evidence reads — the
    previous plain ``Path.read_text`` BLOCKED forever on a FIFO target
    (a reader waits for a writer), grew without bound on an endless
    device like ``/dev/zero``, and followed a ``/dev/stdout`` symlink
    into the process's own stdout pipe. Here the open is
    ``O_NONBLOCK`` (a FIFO open never waits), the opened descriptor's
    real mode is checked (only a REGULAR file is read — a FIFO, device,
    pipe or socket behind any spelling, including through a symlink,
    cannot expose a reuse and is skipped untouched), and the read
    streams through ``_read_bounded`` so memory stays capped. A
    non-regular, unreadable or undecodable target is ``None`` — the
    documented boundary class (a FIFO, device, pipe or socket cannot
    be a landed report, and an undecodable file cannot expose a
    reuse). Round-12 (review note M1/N2): an over-cap REGULAR target is
    different in kind — it is exactly the shape a landed large report
    has, and Gate cannot read it, so it cannot rule a reused identity
    out; the over-cap read now RAISES ``_OversizedReportTargetError``
    so the write point refuses instead of silently replacing the
    target.
    """
    try:
        handle = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        return None
    stream: Any = None
    try:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            return None
        stream = os.fdopen(handle, "rb")
        data = _read_bounded(
            stream.read,
            max_bytes=_MAX_REPORT_TARGET_READ_BYTES,
            chunk_size=_READ_CHUNK_BYTES,
            path=path,
        )
        return data.decode("utf-8")
    except _EvidenceTooLargeError:
        raise _OversizedReportTargetError(
            f"the report target exceeds the {_MAX_REPORT_TARGET_READ_BYTES}-byte "
            "reload cap, so Gate cannot prove it is not a previously landed report "
            "under this run id — never a silent replace: move the file aside or "
            "write to a different --report path"
        ) from None
    except (OSError, UnicodeError):
        return None
    finally:
        if stream is None:
            os.close(handle)
        else:
            stream.close()


@contextlib.contextmanager
def _exclusive_report_write(report_path: str) -> Generator[None, None, None]:
    """Serialize the duplicate-check + write for one report target.

    Round-10 (review note M1): the refusal was a check-then-write with no
    lock between the two — two runs in the same UTC second (the SAME
    derived run id) could both pass the check before either write
    landed, and the later atomic rename silently REPLACED the earlier
    report under the shared identity: the exact silent replace round-9
    refused, resurrected by a race. Holding an exclusive ``flock`` on
    the target's PARENT DIRECTORY across the check and the write
    makes the pair one step for every Gate process: the first writer
    lands, the next same-id writer reads the landed report and is
    refused with the run id named — the winner's report stays intact.

    Honest boundaries (documented): the lock coordinates Gate
    processes only (advisory, by design — the WRITE path's own
    O_NOFOLLOW walk remains the security boundary and still refuses
    what it must); writers that never take the lock (a foreign
    process renaming the target between check and write) are outside
    M0's reach. Serialisation is per directory, so two DIFFERENT
    report targets in one directory queue briefly behind each other
    — never refused — and a different-id run still overwrites the
    target normally (pinned). POSIX only: ``fcntl`` is a POSIX
    module, the CI matrix and every gate run on Linux, and a platform
    without it fails the import loudly rather than silently losing
    the serialisation.

    Round-12 (review note N4): the acquire is no longer an unbounded
    BLOCK — a holder that never releases (a Gate process killed
    between acquire and release, a foreign lock taker) hung every
    later same-directory run forever. The acquire polls ``LOCK_NB``
    under a deadline (``_REPORT_LOCK_TIMEOUT_SECONDS``); on timeout
    the write is REFUSED — a ``TimeoutError`` (an ``OSError``, handled
    by the write-point containment: needs_human, exit 2, the
    directory and the timeout named) — never a hang, never a silent
    replace. Once the holder releases, the very same run writes
    normally.
    """
    parent = os.path.dirname(report_path) or "."
    lock_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        deadline = time.monotonic() + _REPORT_LOCK_TIMEOUT_SECONDS
        while True:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"the report directory lock for {parent} was still held after "
                        f"{_REPORT_LOCK_TIMEOUT_SECONDS}s — another Gate run holds it; the "
                        "write is refused rather than waiting forever"
                    ) from None
                time.sleep(_REPORT_LOCK_POLL_SECONDS)
        yield
    finally:
        os.close(lock_fd)


class _DuplicateRunIdError(ValueError):
    """The write point refused a REUSED run id (round-9, review note 7).

    Round-11 (review note L3) gives the refusal its own type so ``run_gate``
    can mirror the verdict through it (block still exits 1) while an
    ordinary write failure stays needs_human (exit 2).
    """


class _OversizedReportTargetError(ValueError):
    """An over-cap REGULAR report target cannot prove absence of a reuse.

    Round-12 (review note M1/N2, one atomicity requirement): the duplicate-
    run-id check reads the target under an 8 MiB cap, and an over-cap
    regular target previously returned ``None`` — treated as the same
    non-reloadable boundary as garbage — so the check was SKIPPED and
    the write proceeded: a same-target/same-run rerun silently
    REPLACED a landed report, including a BLOCK report replaced by a
    PASS. Gate cannot read the target at all, so it cannot rule the
    reuse out; the write is refused (needs_human, exit 2) and the
    previous file stays byte-intact — never a silent replace. Fail-
    closed over-coverage, documented: ANY over-cap regular target is
    refused, not only recognisable gate reports.
    """


def _refuse_duplicate_run_id(report_path: str, run_id: str) -> None:
    """A run id already persisted at the target is a reused identity.

    Round-9 (review note 7): the run id is second-precision UTC, so two
    runs in the same second derive the SAME identity — and a second
    run writing to the same report path would silently REPLACE the
    first report under that shared identity: two different runs, one
    id, the first run's evidence gone. The persistence point is the
    only place Gate (M0) can observe the reuse: when the target already
    reloads as a current-schema gate report carrying the SAME run id,
    this raises ``_DuplicateRunIdError`` (the caller maps it to the
    controlled refusal that keeps the previous report intact while the
    verdict still mirrors through — round-11, review note L3).

    Honest boundary: a target that is not a reloadable current gate
    report (garbage, a foreign file or a legacy schema) cannot expose
    a reuse, so the documented overwrite flow applies there; and two
    same-second runs writing to DIFFERENT targets cannot be detected
    without a run-id store, which M0 does not have — stated plainly,
    not claimed closed. Round-10 (review note B3): the target read is
    bounded, non-blocking and regular-only (``_read_report_target``)
    — a FIFO, an endless device or a symlinked stream target cannot
    hang the check or grow memory; a non-regular target is the same
    non-reloadable boundary as garbage. Round-12 (review note M1/N2): an
    over-cap REGULAR target is no longer that boundary — it is
    exactly the shape a landed LARGE report has, and Gate cannot read
    it, so it cannot rule a reused identity out: the read raises
    ``_OversizedReportTargetError`` and the write point REFUSES
    rather than silently replacing what it could not read.
    """
    existing = _read_report_target(report_path)
    if existing is None:
        return
    try:
        previous = RunReport.model_validate_json(existing)
    except (ValueError, TypeError):
        return
    if previous.run_id == run_id:
        raise _DuplicateRunIdError(
            f"the run id {run_id!r} was already used by the report at {report_path}: "
            "two runs in the same UTC second share one identity — rerun after the "
            "clock ticks or write to a different --report path"
        )


def run_gate(
    *,
    diff_path: str,
    static_paths: tuple[str, ...] = (),
    report_path: str = DEFAULT_REPORT,
    now: datetime | None = None,
    stdout: bool = False,
    repo_root: str | None = None,
    tool_versions: Mapping[str, str] | None = None,
    tool_executables: Mapping[str, str] | None = None,
    tool_exit_codes: Mapping[str, int] | None = None,
    require_static: bool = False,
) -> int:
    """Run all stages over the evidence files; write the report; exit code.

    Every stage failure is contained: the stage reports ``error`` and
    the run continues, so one broken evidence file can never hide
    another stage's findings. Evidence reads are bounded (enforced
    while streaming) and walk through ``O_NOFOLLOW`` component opens —
    no symlinked parent, no symlinked final component, no redirected
    read, no TOCTOU window (round-5, B3); an oversized diff still
    blocks with the stage's own byte-limit signal. ``repo_root``
    (default: the working directory) relativises absolute tool paths
    inside the repository. The run's integrity events reach the
    verdict, so a hard tamper signal blocks. The verdict render is
    evidence-bound: the digest computed over the run's own evidence is
    handed to ``render_verdict`` as ``bound_evidence_digest``, and a
    binding mismatch (or a ValueError/TypeError from the binding
    itself, round-5 B1 — e.g. an event kind that would forge trace
    lines) is a controlled exit 2 with a stderr message (never a
    traceback, never a report). ``require_static`` (round-5, B4) makes
    static-analysis evidence mandatory: with no ``--static`` spec the
    run synthesizes an ``static_analysis`` error stage and exits
    needs_human — never a diff-only pass. Per-stage ``started``/
    ``ended`` timestamps are real ``UTC`` observations (round-5, B5).
    The exit code mirrors the verdict; with ``--stdout`` the decision
    and trace print before the report write (a failed write is a
    controlled exit 2, never a silently suppressed decision), and a
    consumer closing the pipe early is survived cleanly. A report path
    that is empty, or that would overwrite a ``--diff``/``--static``
    input, is a controlled ``GateArgumentError``. Round-9 (review note 7): a
    target that already carries a current gate report with THIS run's
    id (two runs in the same UTC second share one identity) is a
    refused write — a controlled exit 2 that leaves the previous
    report intact, never a silent replace under a reused id. Round-12
    (review note M1/N2): an over-cap regular target is refused the same
    way — Gate cannot read it, so it cannot prove it is not a
    previously landed report under this run id, and the write is
    refused with the cap named, the previous file intact. Round-13
    (review note L3): both refusals mirror the verdict through
    ``_refused_write_status`` — a refused BLOCK exits 1 (never a
    misleading retry signal), a refused PASS stays needs_human (2).
    Raises ``GateArgumentError`` (a ``ValueError``) for malformed ``--static``
    specs, a naive ``now`` or a blank ``repo_root``; it never raises
    ``SystemExit`` and never prints for spec errors itself.
    """
    started = _validated_clock(now)
    root = _validated_repo_root(repo_root)
    specs = _parse_static_specs(list(static_paths))
    # Round-3 review hardening (N1/N6): the identity attestations are
    # validated against the specs (attest only what actually ran),
    # stripped, and bound into each stage's tool_digest; the exit code
    # is cross-checked inside the adapter — a contradiction is the
    # stage's error, never a silent pass.
    versions = _validated_attestations(tool_versions, specs, "tool_versions")
    executables = _validated_attestations(tool_executables, specs, "tool_executables")
    exit_codes = _validated_exit_codes(tool_exit_codes, specs)
    diff_path = diff_path.strip()
    report_path = report_path.strip()
    if not report_path:
        raise GateArgumentError("--report requires a non-empty path")
    _reject_report_over_evidence(report_path, [diff_path, *(path for _, path in specs)])

    stages: list[StageResult] = []
    findings_by_stage: dict[str, tuple[Finding, ...]] = {}
    events: list[IntegrityEvent] = []

    diff_text: str
    stage_started = _utc_now()
    try:
        diff_text = _read_evidence(diff_path, max_bytes=diff_guard.DEFAULT_MAX_DIFF_BYTES).decode(
            "utf-8"
        )
    except _EvidenceTooLargeError as exc:
        oversized = diff_guard.oversized_diff_result(
            exc.total_bytes,
            evidence_hashes=(hashlib.sha256(exc.head_bytes).hexdigest(),),
            started=stage_started,
            ended=_utc_now(),
        )
        stages.append(oversized.stage_result)
        findings_by_stage[oversized.stage_result.stage] = oversized.findings
        events.extend(oversized.events)
    except (OSError, UnicodeError) as exc:
        message = f"diff_guard: {type(exc).__name__}: {exc}"
        stages.append(
            _error_stage(
                stage="diff_guard",
                message=message,
                stage_config_digest=_DIFF_GUARD_DEFAULT_DIGEST,
                started=stage_started,
                ended=_utc_now(),
            )
        )
        findings_by_stage["diff_guard"] = ()
    else:
        stage_result, findings, stage_events = _run_diff_stage(diff_text, stage_started)
        stages.append(stage_result)
        findings_by_stage[stage_result.stage] = findings
        events.extend(stage_events)

    for tool, path in specs:
        stage = f"static_analysis_{tool}"
        output: str
        stage_started = _utc_now()
        try:
            output = _read_evidence(path, max_bytes=MAX_STATIC_EVIDENCE_BYTES).decode("utf-8")
        except _EvidenceTooLargeError as exc:
            message = (
                f"{stage}: evidence file exceeds the CLI read cap: "
                f"{exc.total_bytes} bytes (limit {MAX_STATIC_EVIDENCE_BYTES})"
            )
            stages.append(
                _error_stage(
                    stage=stage,
                    message=message,
                    stage_config_digest=_STATIC_CONFIG_DIGEST,
                    started=stage_started,
                    ended=_utc_now(),
                )
            )
            findings_by_stage[stage] = ()
            continue
        except (OSError, UnicodeError) as exc:
            message = f"{stage}: {type(exc).__name__}: {exc}"
            stages.append(
                _error_stage(
                    stage=stage,
                    message=message,
                    stage_config_digest=_STATIC_CONFIG_DIGEST,
                    started=stage_started,
                    ended=_utc_now(),
                )
            )
            findings_by_stage[stage] = ()
            continue
        stage_result, findings, stage_events = _run_static_stage(
            tool,
            output,
            stage_started,
            root,
            tool_version=versions.get(tool),
            tool_executable=executables.get(tool),
            tool_exit_code=exit_codes.get(tool),
        )
        stages.append(stage_result)
        findings_by_stage[stage_result.stage] = findings
        events.extend(stage_events)

    if require_static and not any(result.stage.startswith("static_analysis") for result in stages):
        # Round-5 (B4): static evidence is REQUIRED for this run and
        # none was supplied — synthesize the missing stage as an error
        # (required), so the verdict is needs_human, never a diff-only
        # pass. Honest boundary (documented, pinned by test): Gate
        # never executes tools, so it cannot verify that a SUPPLIED
        # output was produced against this diff — that is the M1
        # execution-attestation deferral.
        message = (
            "static_analysis: static analysis evidence is required "
            "(--require-static) but no --static spec was supplied"
        )
        stages.append(
            _error_stage(
                stage="static_analysis",
                message=message,
                stage_config_digest=_STATIC_CONFIG_DIGEST,
                started=_utc_now(),
                ended=_utc_now(),
            )
        )
        findings_by_stage["static_analysis"] = ()

    required_names = [result.stage for result in stages]
    try:
        bound_evidence_digest = verdict_evidence_digest(
            stages,
            required_names,
            findings_by_stage,
            integrity_events=tuple(events),
        )
    except (ValueError, TypeError) as exc:
        # Round-5 (B1): the binding (like the render below) is contained
        # — an event kind that would forge decision-trace lines, or any
        # wiring bug, is a controlled fail-closed stop, never a
        # ValueError escaping main as a traceback.
        print(f"gate: error: the verdict evidence binding failed: {exc}", file=sys.stderr)
        return 2
    try:
        verdict = render_verdict(
            stages,
            required_names,
            findings_by_stage,
            integrity_events=tuple(events),
            bound_evidence_digest=bound_evidence_digest,
        )
    except ValueError as exc:
        print(f"gate: error: the verdict evidence binding failed: {exc}", file=sys.stderr)
        return 2
    except TypeError as exc:
        # Round-4 (note 6): a wiring bug is a fail-closed stop, not a
        # traceback — the run ends needs_human with a stderr diagnostic.
        print(f"gate: error: the verdict could not be rendered: {exc}", file=sys.stderr)
        return 2
    try:
        run = build_report(
            run_id=_iso_utc(started),
            verdict=verdict,
            required_stages=required_names,
            stage_results=stages,
            findings_by_stage=findings_by_stage,
            integrity_events=events,
        )
    except (ValueError, TypeError) as exc:
        # Round-4 (note 6): same containment for the report build — a
        # controlled exit 2, never a traceback.
        print(f"gate: error: the report could not be built: {exc}", file=sys.stderr)
        return 2
    if stdout:
        # Round-5 (B2): the decision and trace print BEFORE the report
        # write, so a failed write can never silently suppress them.
        # Round-11 (review note I1): the channel also carries the report's
        # bound evidence digest — the printed verdict is pinnable to
        # its evidence without reading the report file.
        _print_decision_trace(verdict, run.evidence_digest)
    try:
        # Round-9 (review note 7): a report already persisted at the target
        # under THIS run id must not be silently replaced by a second,
        # different run sharing the identity — same UTC second, same
        # derived id. The refusal is the write-time fail-closed stop;
        # the previous report stays intact. Round-10 (review note M1): the
        # check and the write are ONE serialized step (an exclusive
        # flock on the parent directory) so two same-second runs can
        # never both pass the check and race the replace.
        with _exclusive_report_write(report_path):
            _refuse_duplicate_run_id(report_path, run.run_id)
            dump_report(run, report_path)
    except _DuplicateRunIdError as exc:
        # Round-11 (review note L3): a refused write under a REUSED identity
        # is a known, controlled condition — the verdict was rendered
        # and printed, only the identity write is refused. The exit
        # code mirrors the verdict: block still exits 1 (a CI must
        # never read "retry" off a blocked change); a pass that never
        # landed stays needs_human (2) — the previous report is intact
        # and nothing of THIS run was persisted.
        print(f"gate: error: cannot write report to {report_path}: {exc}", file=sys.stderr)
        return _refused_write_status(verdict.decision)
    except _OversizedReportTargetError as exc:
        # Round-12 (review note M1/N2): an over-cap regular target cannot be
        # reloaded, so a same-target/same-run rerun cannot be told from
        # a first write — the write is refused and the previous file
        # stays byte-intact. NEVER a silent replace: the refusal
        # applies to ANY over-cap regular target, whatever its content
        # (fail-closed over-coverage, documented in the error's
        # docstring).
        # Round-13 (review note L3): the refusal is CONSISTENT with the
        # duplicate-run-id refusal — the exit code mirrors the verdict
        # the run already rendered and printed: a BLOCK still exits 1
        # (a CI must never read "retry" off a blocked change — the
        # on-disk file still carries the PREVIOUS report's verdict,
        # and the second stderr line says so), while a refused PASS
        # stays needs_human (2). The pre-fix unconditional exit 2 let
        # a refused BLOCK over an intact PASS report read as a tool
        # problem while the file still said pass.
        print(f"gate: error: cannot write report to {report_path}: {exc}", file=sys.stderr)
        print(
            f"gate: the previous report at {report_path} stays byte-intact — "
            "verify its verdict before acting on this exit code",
            file=sys.stderr,
        )
        return _refused_write_status(verdict.decision)
    except (OSError, ValueError, TypeError) as exc:
        print(f"gate: error: cannot write report to {report_path}: {exc}", file=sys.stderr)
        return 2
    return _decision_status(verdict.decision)


def main(argv: list[str] | None = None) -> int:
    """Console entry point; returns the process exit code."""
    arguments = parse_arguments(sys.argv[1:] if argv is None else argv)
    try:
        return run_gate(
            diff_path=arguments.diff,
            static_paths=arguments.static,
            report_path=arguments.report,
            stdout=arguments.stdout,
            repo_root=arguments.repo_root,
            tool_versions=arguments.tool_versions,
            tool_executables=arguments.tool_executables,
            tool_exit_codes=arguments.tool_exit_codes,
            require_static=arguments.require_static,
        )
    except GateArgumentError as exc:
        _usage_error(str(exc))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
