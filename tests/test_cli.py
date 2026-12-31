"""Tests for the M0 Session 5 CLI.

Written BEFORE the implementation (test-first rule in AGENTS.md): the
first run of this suite is red (missing module ``gate_core.cli``), then
green after ``src/gate_core/cli.py`` is implemented.

Session 5 scope (CLI/report): argument parsing, reading evidence files
(diff text, per-tool static-analysis JSON), wiring the existing stages
(Diff Guard, static analysis adapter, verdict engine) into one run,
mapping per-stage parse failures to ``StageResult(outcome="error")``
(the future-CLI notes recorded in Sessions 2-4), rendering the verdict
to stdout, and writing the JSON report. The runtime clock is injected
(``run_id`` / timestamps) so every run is deterministic and testable;
no network, no LLM, no tool execution (callers capture tool output).

Extended in the Session 5 consolidated review round (Claude 10 +
DeepSeek 13 + adversarial 6): 23 new tests written BEFORE the fixes
(red first). New coverage: the library boundary (``run_gate`` raises
``GateArgumentError``, a ``ValueError`` — never ``SystemExit``, never a
stderr print — while ``parse_arguments`` still exits 2 with the argparse
convention), naive injected clocks rejected as a controlled error
(never a pydantic traceback, never local-time guessing), bounded
evidence reads (an oversized diff maps to the identical GATE-DG-007
block signal with evidence hashed over the bounded head; an oversized
static file maps to an error stage; invalid UTF-8 and directories stay
error stages; at-cap files still parse), report-write failures mapped
to a controlled stderr message and exit 2 (never a traceback), the
static stage re-anchored through full ``StageResult`` validation (never
``model_copy``), and the diff-guard stage digest single-sourced from
``diff_guard.config_digest()``.

Run: ``uv run pytest``
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from gate_core import cli, diff_guard
from gate_core.contracts import StageResult

HEX64_RE: re.Pattern[str] = re.compile(r"[0-9a-f]{64}")
DIGEST_RE: re.Pattern[str] = re.compile(r"sha256:[0-9a-f]{64}")
FIXED_NOW: datetime = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)


def clean_diff(path: str = "src/app.py") -> str:
    """A unified diff touching one ordinary source file (no signals)."""
    return (
        f"diff --git a/{path} b/{path}\n"
        "index 1111111..2222222 100644\n"
        f"--- a/{path}\n"
        f"+++ b/{path}\n"
        "@@ -1,2 +1,2 @@\n"
        " context\n"
        "-old\n"
        "+new\n"
    )


def bad_diff() -> str:
    """A structurally invalid diff (empty after the header)."""
    return "diff --git a/x.py b/x.py\n"


def clean_ruff() -> str:
    return json.dumps([])


def findings_ruff() -> str:
    return json.dumps(
        [
            {
                "code": "F401",
                "filename": "src/leak.py",
                "location": {"column": 8, "row": 3},
                "message": "`os` imported but unused",
                "severity": "error",
            }
        ]
    )


def clean_bandit() -> str:
    return json.dumps(
        {
            "errors": [],
            "results": [],
            "metrics": {
                "_totals": {
                    "SEVERITY.UNDEFINED": 0,
                    "SEVERITY.LOW": 0,
                    "SEVERITY.MEDIUM": 0,
                    "SEVERITY.HIGH": 0,
                    "CONFIDENCE.HIGH": 0,
                    "CONFIDENCE.LOW": 0,
                    "CONFIDENCE.MEDIUM": 0,
                    "CONFIDENCE.UNDEFINED": 0,
                    "loc": 5,
                    "nosec": 0,
                    "skipped_tests": 0,
                }
            },
        }
    )


def clean_pyright() -> str:
    return json.dumps(
        {
            "version": "1.1.414",
            "time": "0",
            "generalDiagnostics": [],
            "summary": {
                "filesAnalyzed": 1,
                "errorCount": 0,
                "warningCount": 0,
                "informationCount": 0,
                "timeInSec": 0.1,
            },
        }
    )


def write(tmp_path: Any, name: str, text: str) -> str:
    """Write one evidence file and return its path as str."""
    target = tmp_path / name
    target.write_text(text, encoding="utf-8")
    return str(target)


class TestParseArguments:
    def test_minimal_args(self) -> None:
        args = cli.parse_arguments(["--diff", "d.txt"])
        assert args.diff == "d.txt"
        assert args.static == ()
        assert args.report == "gate-report.json"
        assert args.stdout is False

    def test_full_args(self) -> None:
        args = cli.parse_arguments(
            [
                "--diff",
                "d.txt",
                "--static",
                "ruff=r.json",
                "--static",
                "bandit=b.json",
                "--static",
                "pyright=p.json",
                "--report",
                "out.json",
                "--stdout",
            ]
        )
        assert args.diff == "d.txt"
        assert args.static == ("ruff=r.json", "bandit=b.json", "pyright=p.json")
        assert args.report == "out.json"
        assert args.stdout is True

    def test_missing_diff_exits_with_usage_error(self) -> None:
        with pytest.raises(SystemExit) as excinfo:
            cli.parse_arguments([])
        assert excinfo.value.code == 2

    def test_unknown_static_tool_is_rejected_at_parse_time(self) -> None:
        with pytest.raises(SystemExit) as excinfo:
            cli.parse_arguments(["--diff", "d.txt", "--static", "flake8=f.json"])
        assert excinfo.value.code == 2

    def test_static_without_tool_prefix_is_rejected(self) -> None:
        with pytest.raises(SystemExit) as excinfo:
            cli.parse_arguments(["--diff", "d.txt", "--static", "ruff.json"])
        assert excinfo.value.code == 2

    def test_empty_tool_name_is_rejected(self) -> None:
        with pytest.raises(SystemExit) as excinfo:
            cli.parse_arguments(["--diff", "d.txt", "--static", "=r.json"])
        assert excinfo.value.code == 2

    def test_duplicate_tool_is_rejected(self) -> None:
        with pytest.raises(SystemExit) as excinfo:
            cli.parse_arguments(
                ["--diff", "d.txt", "--static", "ruff=a.json", "--static", "ruff=b.json"]
            )
        assert excinfo.value.code == 2


class TestRunGate:
    def test_clean_run_renders_pass(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 0
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "pass"
        stages = document["stage_results"]
        assert [s["stage"] for s in stages] == ["diff_guard"]
        assert stages[0]["outcome"] == "passed"

    def test_clean_run_with_static_tools(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(
                f"ruff={write(tmp_path, 'r.json', clean_ruff())}",
                f"bandit={write(tmp_path, 'b.json', clean_bandit())}",
                f"pyright={write(tmp_path, 'p.json', clean_pyright())}",
            ),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 0
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        assert [s["stage"] for s in document["stage_results"]] == [
            "diff_guard",
            "static_analysis_ruff",
            "static_analysis_bandit",
            "static_analysis_pyright",
        ]
        assert document["verdict"]["decision"] == "pass"

    def test_diff_guard_finding_blocks(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff(".github/workflows/ci.yml")),
            report_path=str(tmp_path / "report.json"),
            static_paths=(),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 1
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "block"
        assert document["findings_by_stage"]["diff_guard"][0]["rule_id"] == "GATE-DG-002"

    def test_static_finding_maps_to_stage_name_and_verdict_counts_it(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"ruff={write(tmp_path, 'r.json', findings_ruff())}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        # Round-5 (B4): a LOW static finding is advisory — the stage
        # passes, the finding is counted and cited, and the run passes
        # with visible evidence (hard severities still block).
        assert outcome == 0
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        static_stage = document["stage_results"][1]
        assert static_stage["stage"] == "static_analysis_ruff"
        assert static_stage["outcome"] == "passed"
        finding = document["findings_by_stage"]["static_analysis_ruff"][0]
        assert finding["rule_id"] == "RUF-F401"
        assert document["verdict"]["decision"] == "pass"
        assert document["verdict"]["summary"]["findings_by_severity"]["low"] == 1


class TestErrorMapping:
    """The Sessions 2-4 'future CLI' notes: parse errors become error stages."""

    def test_malformed_diff_maps_to_error_stage_result(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", bad_diff()),
            static_paths=(),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 2
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        stage = document["stage_results"][0]
        assert stage["stage"] == "diff_guard"
        assert stage["outcome"] == "error"
        assert document["verdict"]["decision"] == "needs_human"

    def test_malformed_static_output_maps_to_error_stage(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"ruff={write(tmp_path, 'r.json', 'not json')}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 2
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        stage = document["stage_results"][1]
        assert stage["stage"] == "static_analysis_ruff"
        assert stage["outcome"] == "error"
        assert document["verdict"]["decision"] == "needs_human"

    def test_missing_diff_file_maps_to_error_stage(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=str(tmp_path / "does-not-exist.diff"),
            static_paths=(),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 2
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        stage = document["stage_results"][0]
        assert stage["stage"] == "diff_guard"
        assert stage["outcome"] == "error"

    def test_missing_static_file_maps_to_error_stage(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"ruff={tmp_path / 'missing.json'}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 2
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        stage = document["stage_results"][1]
        assert stage["stage"] == "static_analysis_ruff"
        assert stage["outcome"] == "error"


class TestExitCodes:
    """Exit codes mirror the verdict: 0 pass, 1 block, 2 needs_human."""

    def test_pass_exits_zero(self, tmp_path: Any) -> None:
        assert (
            cli.run_gate(
                diff_path=write(tmp_path, "d.diff", clean_diff()),
                static_paths=(),
                report_path=str(tmp_path / "r.json"),
                now=FIXED_NOW,
                stdout=False,
            )
            == 0
        )

    def test_block_exits_one(self, tmp_path: Any) -> None:
        assert (
            cli.run_gate(
                diff_path=write(tmp_path, "d.diff", clean_diff("secrets/k.txt")),
                static_paths=(),
                report_path=str(tmp_path / "r.json"),
                now=FIXED_NOW,
                stdout=False,
            )
            == 1
        )

    def test_needs_human_exits_two(self, tmp_path: Any) -> None:
        assert (
            cli.run_gate(
                diff_path=write(tmp_path, "d.diff", bad_diff()),
                static_paths=(),
                report_path=str(tmp_path / "r.json"),
                now=FIXED_NOW,
                stdout=False,
            )
            == 2
        )


class TestDeterminismAndReport:
    def test_report_run_id_uses_injected_clock(self, tmp_path: Any) -> None:
        cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        assert document["run_id"] == "2026-12-19T12:00:00Z"

    def test_report_is_deterministic_for_same_inputs(self, tmp_path: Any, monkeypatch: Any) -> None:
        # Round-5 (B5): stage timestamps are real clock observations, so
        # determinism is asserted under a FIXED stage clock.
        ticks = iter([datetime(2026, 12, 19, 12, 0, 1, tzinfo=UTC)] * 8)
        monkeypatch.setattr(cli, "_utc_now", lambda: next(ticks))
        first = tmp_path / "first.json"
        second = tmp_path / "second.json"
        cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(first),
            now=FIXED_NOW,
            stdout=False,
        )
        cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(second),
            now=FIXED_NOW,
            stdout=False,
        )
        assert first.read_text(encoding="utf-8") == second.read_text(encoding="utf-8")

    def test_error_stage_result_digests_are_wellformed(self, tmp_path: Any) -> None:
        cli.run_gate(
            diff_path=write(tmp_path, "d.diff", bad_diff()),
            static_paths=(),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        stage = document["stage_results"][0]
        assert DIGEST_RE.fullmatch(stage["stage_config_digest"]) is not None
        assert DIGEST_RE.fullmatch(stage["runtime_config_digest"]) is not None
        for evidence in stage["evidence_hashes"]:
            assert HEX64_RE.fullmatch(evidence) is not None


class TestMainEntryPoint:
    def test_module_has_main_and_console_script(self) -> None:
        assert callable(cli.main)

    def test_main_dispatches_to_run_gate(self, tmp_path: Any, monkeypatch: Any) -> None:
        diff = write(tmp_path, "d.diff", clean_diff())
        argv = ["gate", "--diff", diff, "--report", str(tmp_path / "r.json")]
        monkeypatch.setattr("sys.argv", argv)
        assert cli.main() == 0


def clean_diff_of_exact_size(total_bytes: int) -> str:
    """A parseable clean diff whose UTF-8 length is exactly ``total_bytes``.

    The hunk counts (``-1,2 +1,2``) stay consistent: one padded context
    line plus the ``-old``/``+new`` pair, so the text parses for any
    padding width. ASCII-only, so ``len(text)`` equals the byte length.
    """
    prefix = (
        "diff --git a/src/pad.py b/src/pad.py\n"
        "index 1111111..2222222 100644\n"
        "--- a/src/pad.py\n"
        "+++ b/src/pad.py\n"
        "@@ -1,2 +1,2 @@\n"
        " context"
    )
    suffix = "\n-old\n+new\n"
    pad = total_bytes - len(prefix) - len(suffix)
    assert pad >= 0
    return prefix + "x" * pad + suffix


class TestLibraryBoundary:
    """Review fix: the library never exits and never prints on bad specs.

    ``run_gate`` is library code: malformed ``--static`` specs raise a
    ``GateArgumentError`` (a ``ValueError``) that the caller can catch —
    not ``SystemExit`` (which only the CLI boundary, ``parse_arguments``
    and ``main``, converts to the documented exit 2 with a stderr
    message).
    """

    def test_run_gate_rejects_malformed_static_spec_with_value_error(self, tmp_path: Any) -> None:
        with pytest.raises(cli.GateArgumentError) as excinfo:
            cli.run_gate(
                diff_path=write(tmp_path, "d.diff", clean_diff()),
                static_paths=("ruff.json",),
                report_path=str(tmp_path / "r.json"),
                now=FIXED_NOW,
            )
        assert isinstance(excinfo.value, ValueError)

    def test_run_gate_rejects_unknown_tool_with_value_error(self, tmp_path: Any) -> None:
        with pytest.raises(cli.GateArgumentError):
            cli.run_gate(
                diff_path=write(tmp_path, "d.diff", clean_diff()),
                static_paths=("flake8=f.json",),
                report_path=str(tmp_path / "r.json"),
                now=FIXED_NOW,
            )

    def test_run_gate_rejects_duplicate_tool_with_value_error(self, tmp_path: Any) -> None:
        with pytest.raises(cli.GateArgumentError):
            cli.run_gate(
                diff_path=write(tmp_path, "d.diff", clean_diff()),
                static_paths=("ruff=a.json", "ruff=b.json"),
                report_path=str(tmp_path / "r.json"),
                now=FIXED_NOW,
            )

    def test_run_gate_spec_error_prints_nothing_to_stderr(self, tmp_path: Any, capsys: Any) -> None:
        with pytest.raises(cli.GateArgumentError):
            cli.run_gate(
                diff_path=write(tmp_path, "d.diff", clean_diff()),
                static_paths=("nope=f.json",),
                report_path=str(tmp_path / "r.json"),
                now=FIXED_NOW,
            )
        assert capsys.readouterr().err == ""

    def test_parse_arguments_spec_error_reports_on_stderr(self, capsys: Any) -> None:
        with pytest.raises(SystemExit) as excinfo:
            cli.parse_arguments(["--diff", "d.txt", "--static", "ruff.json"])
        assert excinfo.value.code == 2
        assert capsys.readouterr().err.startswith("gate: error:")

    def test_main_exits_two_on_bad_spec(self, tmp_path: Any, capsys: Any) -> None:
        diff = write(tmp_path, "d.diff", clean_diff())
        with pytest.raises(SystemExit) as excinfo:
            cli.main(["--diff", diff, "--static", "ruff.json"])
        assert excinfo.value.code == 2
        assert capsys.readouterr().err.startswith("gate: error:")


class TestClockValidation:
    """Review fix: naive clocks are a controlled error, never a traceback.

    A naive ``datetime`` would otherwise crash deep inside ``StageResult``
    construction with a pydantic ``ValidationError``, and ``astimezone``
    would silently reinterpret it as local time, making ``run_id`` depend
    on the machine's timezone.
    """

    def test_naive_now_is_rejected_as_a_value_error(self, tmp_path: Any) -> None:
        with pytest.raises(cli.GateArgumentError):
            cli.run_gate(
                diff_path=write(tmp_path, "d.diff", clean_diff()),
                static_paths=(),
                report_path=str(tmp_path / "r.json"),
                now=datetime(2026, 12, 19, 12, 0, 0),
            )

    def test_naive_now_is_rejected_before_any_file_io(self, tmp_path: Any) -> None:
        # A missing diff file would otherwise map to an error stage; the
        # clock error must surface first (entry validation ordering).
        with pytest.raises(cli.GateArgumentError):
            cli.run_gate(
                diff_path=str(tmp_path / "missing.diff"),
                static_paths=(),
                report_path=str(tmp_path / "r.json"),
                now=datetime(2026, 12, 19, 12, 0, 0),
            )

    def test_non_utc_aware_clock_converts_to_utc_run_id(self, tmp_path: Any) -> None:
        five_east = timezone(timedelta(hours=5))
        now = datetime(2026, 12, 19, 17, 0, 0, tzinfo=five_east)  # 12:00 UTC
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path / "r.json"),
            now=now,
            stdout=False,
        )
        assert outcome == 0
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        assert document["run_id"] == "2026-12-19T12:00:00Z"


class TestBoundedEvidenceReads:
    """Review fixes: reads are bounded; taxonomy is preserved.

    The whole-file ``read_text`` was an unbounded read: a hostile huge
    evidence file was fully loaded (a ``MemoryError`` traceback) before
    the stage's own 512 KiB byte limit could refuse it. Reads are now
    capped at the stage's own limit for diffs and at a documented CLI
    cap for static output, and the oversize mapping keeps each stage's
    documented taxonomy: an oversized diff still emits the identical
    GATE-DG-007 block signal (evidence hashed over the bounded head,
    because that is what was actually inspected), and an oversized
    static file maps to the stage's error outcome (needs_human).
    """

    def test_oversized_diff_file_blocks_with_byte_limit_signal(self, tmp_path: Any) -> None:
        cap = diff_guard.DEFAULT_MAX_DIFF_BYTES
        path = write(tmp_path, "big.diff", clean_diff_of_exact_size(cap + 1024))
        outcome = cli.run_gate(
            diff_path=path,
            static_paths=(),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 1
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        stage = document["stage_results"][0]
        assert stage["stage"] == "diff_guard"
        assert stage["outcome"] == "failed"
        finding = document["findings_by_stage"]["diff_guard"][0]
        assert finding["rule_id"] == "GATE-DG-007"
        assert finding["severity"] == "high"
        # Round-11 (Claude I5): the diagnostic names the counting
        # method and the no-exclusions statement in the signal itself.
        assert finding["message"] == (
            f"oversized diff: total {cap + 1024} bytes (limit {cap}, "
            "counted as raw bytes of the whole unified diff text — no path is "
            "excluded, generated or vendored content included)"
        )
        assert document["verdict"]["decision"] == "block"

    def test_oversized_diff_evidence_hash_covers_only_the_bounded_head(self, tmp_path: Any) -> None:
        cap = diff_guard.DEFAULT_MAX_DIFF_BYTES
        path = write(tmp_path, "big.diff", clean_diff_of_exact_size(cap + 1024))
        cli.run_gate(
            diff_path=path,
            static_paths=(),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        with open(path, "rb") as handle:
            head = handle.read(cap + 1)
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        stage = document["stage_results"][0]
        assert stage["evidence_hashes"] == [hashlib.sha256(head).hexdigest()]

    def test_diff_file_exactly_at_cap_parses_normally(self, tmp_path: Any) -> None:
        cap = diff_guard.DEFAULT_MAX_DIFF_BYTES
        path = write(tmp_path, "edge.diff", clean_diff_of_exact_size(cap))
        outcome = cli.run_gate(
            diff_path=path,
            static_paths=(),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 0
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        assert document["stage_results"][0]["outcome"] == "passed"

    def test_oversized_static_file_maps_to_error_stage(self, tmp_path: Any) -> None:
        cap = cli.MAX_STATIC_EVIDENCE_BYTES
        path = write(tmp_path, "huge.json", "[]" + " " * cap)
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"ruff={path}",),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 2
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        stage = document["stage_results"][1]
        assert stage["stage"] == "static_analysis_ruff"
        assert stage["outcome"] == "error"
        assert document["verdict"]["decision"] == "needs_human"

    def test_static_file_exactly_at_cap_parses_normally(self, tmp_path: Any) -> None:
        cap = cli.MAX_STATIC_EVIDENCE_BYTES
        path = write(tmp_path, "edge.json", "[]" + " " * (cap - 2))
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"ruff={path}",),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 0
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        assert document["stage_results"][1]["outcome"] == "passed"

    def test_invalid_utf8_diff_maps_to_error_stage(self, tmp_path: Any) -> None:
        target = tmp_path / "bad.diff"
        target.write_bytes(b"diff --git a/x.py b/x.py\nindex 1111111..2222222 100644\n\xff\xfe\n")
        outcome = cli.run_gate(
            diff_path=str(target),
            static_paths=(),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 2
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        stage = document["stage_results"][0]
        assert stage["stage"] == "diff_guard"
        assert stage["outcome"] == "error"
        assert document["verdict"]["decision"] == "needs_human"

    def test_directory_as_diff_path_maps_to_error_stage(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=str(tmp_path),
            static_paths=(),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 2
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        stage = document["stage_results"][0]
        assert stage["stage"] == "diff_guard"
        assert stage["outcome"] == "error"


class TestReportWriteFailures:
    """Review fix: report-write failures are a controlled exit, not a crash.

    A directory target, a missing parent directory and the ``..`` path
    policy all used to escape ``run_gate`` as an uncaught traceback. They
    now map to a stderr message and exit 2 (needs_human): the run reached
    a verdict but no evidence record was persisted, which is exactly a
    human decision point.
    """

    def test_report_target_is_a_directory_returns_two(self, tmp_path: Any, capsys: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 2
        assert "cannot write report" in capsys.readouterr().err

    def test_report_path_with_parent_segment_returns_two(self, tmp_path: Any, capsys: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path / ".." / "escape.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 2
        assert "cannot write report" in capsys.readouterr().err

    def test_missing_report_parent_directory_returns_two(self, tmp_path: Any, capsys: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path / "no-such-dir" / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 2
        assert "cannot write report" in capsys.readouterr().err


class TestStaticStageAnchoring:
    """Review fix: re-anchoring goes through full contract validation.

    ``model_copy(update=...)`` bypasses every pydantic validator (digest
    formats, invariants, strict types); the anchored ``StageResult`` must
    be rebuilt through the constructor instead, carrying every field.
    """

    def test_anchoring_never_calls_model_copy(self, tmp_path: Any, monkeypatch: Any) -> None:
        def boom(*args: Any, **kwargs: Any) -> None:
            raise AssertionError("StageResult.model_copy must not be used by the CLI")

        monkeypatch.setattr(StageResult, "model_copy", boom)
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"ruff={write(tmp_path, 'r.json', findings_ruff())}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        # Round-5 (B4): the LOW ruff finding is advisory — the run passes
        # while model_copy stays unused (that is what this test pins).
        assert outcome == 0

    def test_anchored_stage_keeps_every_adapter_field(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        from gate_core import static_analysis

        # Round-5 (B5): stage timestamps are real clock observations —
        # pin them to FIXED_NOW so the adapter comparison is exact.
        monkeypatch.setattr(cli, "_utc_now", lambda: FIXED_NOW)
        source = write(tmp_path, "ruff.json", findings_ruff())
        output = (tmp_path / "ruff.json").read_text(encoding="utf-8")
        adapter = static_analysis.run_static_analysis(
            output, tool="ruff", started=FIXED_NOW, ended=FIXED_NOW
        )
        cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"ruff={source}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        anchored = document["stage_results"][1]
        expected = json.loads(adapter.stage_result.model_dump_json())
        assert anchored == {**expected, "stage": "static_analysis_ruff"}


class TestDigestSingleSourcing:
    """Review fix: the diff-guard stage digest has one source of truth.

    The CLI used to hand-roll the default-config digest JSON; any drift
    between the two spellings would desynchronise error-stage digests
    from real stage digests. The digest now comes from
    ``diff_guard.config_digest()`` and the equality is pinned.
    """

    def test_diff_guard_exposes_public_config_digest(self) -> None:
        digest = diff_guard.config_digest()
        assert DIGEST_RE.fullmatch(digest) is not None
        result = diff_guard.run_diff_guard(clean_diff(), started=FIXED_NOW, ended=FIXED_NOW)
        assert digest == result.stage_result.stage_config_digest

    def test_error_stage_digest_equals_real_stage_digest(self, tmp_path: Any) -> None:
        cli.run_gate(
            diff_path=str(tmp_path / "missing.diff"),
            static_paths=(),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        stage = document["stage_results"][0]
        assert stage["stage_config_digest"] == diff_guard.config_digest()


# --- Session 5 round-2 review fixes (Claude + DeepSeek notes; written first) --


REPO_ROOT: Path = Path(__file__).resolve().parents[1]


class TestRound2ClockRange:
    """Review fix (round 2, note 6): extreme aware clocks fail controlled.

    An aware ``datetime`` near ``datetime.min``/``max`` with an extreme
    offset overflows inside ``astimezone`` — the run crashed with an
    uncaught ``OverflowError`` after the stages had already run. The
    conversion must be controlled up front: a clock that cannot be
    represented in UTC is a ``GateArgumentError`` before any work, and
    boundary-representable clocks still run.
    """

    def test_extreme_low_clock_is_a_controlled_argument_error(self, tmp_path: Any) -> None:
        with pytest.raises(cli.GateArgumentError):
            cli.run_gate(
                diff_path=write(tmp_path, "d.diff", clean_diff()),
                report_path=str(tmp_path / "r.json"),
                now=datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=14))),
            )

    def test_extreme_high_clock_is_a_controlled_argument_error(self, tmp_path: Any) -> None:
        with pytest.raises(cli.GateArgumentError):
            cli.run_gate(
                diff_path=write(tmp_path, "d.diff", clean_diff()),
                report_path=str(tmp_path / "r.json"),
                now=datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone(timedelta(hours=-14))),
            )

    def test_extreme_clock_is_rejected_before_any_report_is_written(self, tmp_path: Any) -> None:
        report_path = tmp_path / "r.json"
        with pytest.raises(cli.GateArgumentError):
            cli.run_gate(
                diff_path=write(tmp_path, "d.diff", clean_diff()),
                report_path=str(report_path),
                now=datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=14))),
            )
        assert not report_path.exists()

    def test_boundary_representable_clocks_still_run(self, tmp_path: Any) -> None:
        low_edge = cli.run_gate(
            diff_path=write(tmp_path, "low.diff", clean_diff()),
            report_path=str(tmp_path / "low.json"),
            now=datetime(1, 1, 2, tzinfo=timezone(timedelta(hours=14))),
        )
        high_edge = cli.run_gate(
            diff_path=write(tmp_path, "high.diff", clean_diff()),
            report_path=str(tmp_path / "high.json"),
            now=datetime(9999, 12, 30, 23, 59, 59, tzinfo=timezone(timedelta(hours=-14))),
        )
        assert low_edge == 0
        assert high_edge == 0


class TestRound2EvidencePathHardening:
    """Review fixes (round 2, notes 7/8/19): NUL, FIFOs, symlinked parents.

    A NUL byte in an evidence path crashed the run with an uncaught
    ``ValueError``; a FIFO as the diff evidence hung the run forever on
    ``open``; a symlinked parent directory silently redirected the read
    outside the intended tree. All three must map to that stage's
    ``error`` outcome (needs_human), never a crash, a hang, or a read
    through a redirected path. A final-component symlink to a regular
    file remains legitimate evidence.
    """

    def test_nul_in_diff_path_maps_to_error_stage(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=str(tmp_path / "bad\x00name.diff"),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert outcome == 2
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        assert document["stage_results"][0]["outcome"] == "error"

    def test_nul_in_static_path_maps_to_error_stage(self, tmp_path: Any) -> None:
        # The NUL-bearing path is precomputed outside the f-string:
        # PEP 701 (backslashes inside f-string expressions) is 3.12-only
        # and this suite must collect under 3.11 too (round-7, note 9).
        bad_static = tmp_path / "bad\x00name.json"
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"ruff={bad_static}",),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert outcome == 2
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        assert document["stage_results"][1]["outcome"] == "error"
        assert document["stage_results"][1]["stage"] == "static_analysis_ruff"

    def test_fifo_diff_path_does_not_hang_and_maps_to_error_stage(self, tmp_path: Any) -> None:
        child = (
            "import json, os, sys\n"
            "sys.path.insert(0, 'src')\n"
            "from datetime import UTC, datetime\n"
            "from gate_core import cli\n"
            "tmp = sys.argv[1]\n"
            "fifo = os.path.join(tmp, 'fifo.diff')\n"
            "os.mkfifo(fifo)\n"
            "rc = cli.run_gate(diff_path=fifo,"
            " report_path=os.path.join(tmp, 'r.json'),"
            " now=datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC))\n"
            "doc = json.load(open(os.path.join(tmp, 'r.json')))\n"
            "print('OUTCOME', rc, doc['stage_results'][0]['outcome'], flush=True)\n"
        )
        completed = subprocess.run(  # noqa: S603
            [sys.executable, "-c", child, str(tmp_path)],
            cwd=REPO_ROOT,
            timeout=30,
            capture_output=True,
            text=True,
        )
        assert "OUTCOME 2 error" in completed.stdout, completed.stdout + completed.stderr

    def test_symlinked_evidence_parent_maps_to_error_stage(self, tmp_path: Any) -> None:
        real = tmp_path / "real"
        real.mkdir()
        write(real, "d.diff", clean_diff())
        link = tmp_path / "link"
        link.symlink_to(real)
        outcome = cli.run_gate(
            diff_path=str(link / "d.diff"),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert outcome == 2
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        assert document["stage_results"][0]["outcome"] == "error"

    def test_symlinked_regular_evidence_file_is_rejected(self, tmp_path: Any) -> None:
        # Round-5 (B3): the final component must be a real name too — a
        # symlinked evidence file can redirect the read, so it maps to
        # the stage's error outcome (needs_human), never a hidden pass.
        real_file = write(tmp_path, "d.diff", clean_diff())
        link = tmp_path / "link.diff"
        link.symlink_to(real_file)
        outcome = cli.run_gate(
            diff_path=str(link),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert outcome == 2


class TestRound2TimestampsAllUtc:
    """Review fix (round 2, note 17): every report timestamp is UTC.

    A non-UTC aware clock produced a UTC ``run_id`` but left the stage
    ``started``/``ended`` in the injected offset, so one report mixed
    timestamp formats. The clock must be normalised to UTC once, at
    entry, so every timestamp in the report carries the same canonical
    UTC form.
    """

    def test_non_utc_clock_produces_utc_stage_timestamps(self, tmp_path: Any) -> None:
        five_east = timezone(timedelta(hours=5))
        now = datetime(2026, 12, 19, 17, 0, 0, tzinfo=five_east)  # 12:00 UTC
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            report_path=str(tmp_path / "r.json"),
            now=now,
        )
        assert outcome == 0
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        assert document["run_id"] == "2026-12-19T12:00:00Z"
        # Round-5 (B5): stage timestamps are real UTC observations made
        # around the stage's work — distinct and accurate, never the
        # injected run clock repeated.
        stage = document["stage_results"][0]
        assert stage["started"].endswith("Z")
        assert stage["ended"].endswith("Z")
        assert stage["ended"] >= stage["started"]


class TestRound2StdoutDiscipline:
    """Review pin (round 2, note 14): stdout stays clean unless requested.

    The decision trace prints to stdout only under ``--stdout``; without
    it stdout carries nothing and every diagnostic goes to stderr.
    Pinned so the contract cannot regress silently.
    """

    def test_no_stdout_without_the_flag(self, tmp_path: Any, capsys: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 0
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == ""

    def test_needs_human_exit_writes_diagnostics_to_stderr_only(
        self, tmp_path: Any, capsys: Any
    ) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            report_path=str(tmp_path),  # a directory: the write must fail
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "cannot write report" in captured.err

    def test_stdout_flag_prints_decision_and_trace(self, tmp_path: Any, capsys: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=True,
        )
        assert outcome == 0
        captured = capsys.readouterr()
        assert captured.out.startswith("gate: decision=pass")
        assert "diff_guard" in captured.out


class TestRound2ParseArgumentsDocstring:
    """Review fix (round 2, note 11): ``parse_arguments`` documents its contract.

    The docstring was one line; the arguments, their defaults, the exit
    behaviour and the error mapping belong on the function a library
    caller reads first.
    """

    def test_docstring_documents_arguments_defaults_exits_and_errors(self) -> None:
        doc = cli.parse_arguments.__doc__ or ""
        for flag in ("--diff", "--static", "--report", "--stdout"):
            assert flag in doc, flag
        assert cli.DEFAULT_REPORT in doc
        for tool in ("ruff", "bandit", "pyright"):
            assert tool in doc, tool
        assert "exit 2" in doc
        assert "stderr" in doc
