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

Run: ``uv run pytest``
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

import pytest

from gate_core import cli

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
        # A failed REQUIRED stage blocks (Session 4 verdict contract).
        assert outcome == 1
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        static_stage = document["stage_results"][1]
        assert static_stage["stage"] == "static_analysis_ruff"
        assert static_stage["outcome"] == "failed"
        finding = document["findings_by_stage"]["static_analysis_ruff"][0]
        assert finding["rule_id"] == "RUF-F401"
        assert document["verdict"]["decision"] == "block"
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

    def test_report_is_deterministic_for_same_inputs(self, tmp_path: Any) -> None:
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
