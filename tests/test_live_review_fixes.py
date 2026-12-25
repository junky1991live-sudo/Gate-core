"""Tests for the Perplexity live-review fixes (Gate, post-Session 5).

Written BEFORE the implementation (test-first rule in AGENTS.md): every
cluster below was red against the Session 5 round-2 head (75 failing
tests at the first run), then green after the fixes.

The clusters map one-to-one onto the live review notes:

1. Absolute ruff/pyright paths relativise to the repo root — no host
   paths in findings, reports or verdicts.
2. Pyright exit codes and warnings handled per contract (pyright exits
   with the error count; warnings are findings, never silent clean).
3. DiffGuard coverage: conftest.py, tool configs (ruff/mypy/tox/pytest/
   setup), the gitleaks config, .gitattributes, .pth files,
   sitecustomize.py, dependabot YAML variants, api_key-style basenames,
   and deleted or weakened tests — all hard signals, never ``other``.
4. Verdict evidence binding: the verdict binds its evidence with a
   digest, fails closed on tamper/mismatch, and hard integrity events
   block (never diluted, averaged away or outweighed).
5. ``tool_digest`` binds the tool version and executable identity.
6. Hard-event dilution pins (in the integrity-event cluster).
7. Streaming limits enforced while reading evidence streams.
8. Configuration inputs and exit codes normalised consistently across
   tools and paths.
9. Non-ASCII (and quoted/escaped) git paths handled end to end.

Run: ``uv run pytest``
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

import pytest

from gate_core import cli, static_analysis, verdict
from gate_core.contracts import Finding, IntegrityEvent, StageResult
from gate_core.diff_guard import DiffParseError, classify_path, run_diff_guard
from gate_core.static_analysis import (
    StaticAnalysisParseError,
    normalise_pyright_json,
    run_static_analysis,
)

# --- shared building blocks -------------------------------------------------

FIXED_NOW: datetime = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)
HEX64: str = "a" * 64
DIGEST: str = f"sha256:{HEX64}"
REQUIRED: tuple[str, ...] = ("lint", "tests")


def ruff_diagnostic(**overrides: Any) -> dict[str, Any]:
    """One ruff-JSON-shaped diagnostic with sensible defaults."""
    diagnostic: dict[str, Any] = {
        "code": "F401",
        "filename": "src/leak.py",
        "location": {"column": 8, "row": 1},
        "message": "`os` imported but unused",
        "severity": "error",
    }
    diagnostic.update(overrides)
    return diagnostic


def bandit_finding(**overrides: Any) -> dict[str, Any]:
    """One bandit-JSON-shaped result entry with sensible defaults."""
    finding: dict[str, Any] = {
        "filename": "src/eval_call.py",
        "line_number": 4,
        "issue_severity": "MEDIUM",
        "issue_confidence": "HIGH",
        "test_id": "B307",
        "test_name": "blacklist",
        "issue_text": "Use of possibly insecure function - consider using safer ast.literal_eval.",
    }
    finding.update(overrides)
    return finding


def pyright_diagnostic(**overrides: Any) -> dict[str, Any]:
    """One pyright-JSON-shaped diagnostic with sensible defaults."""
    diagnostic: dict[str, Any] = {
        "file": "src/typed.py",
        "severity": "error",
        "message": 'Type "Literal[\'a\']" is not assignable to declared type "int"',
        "range": {"start": {"line": 1, "character": 9}, "end": {"line": 1, "character": 12}},
        "rule": "reportAssignmentType",
    }
    diagnostic.update(overrides)
    return diagnostic


def ruff_json(diagnostics: list[dict[str, Any]]) -> str:
    return json.dumps(diagnostics)


def bandit_json(results: list[dict[str, Any]]) -> str:
    tally: dict[str, int] = {}
    for result in results:
        name = result.get("issue_severity", "MEDIUM")
        tally[name] = tally.get(name, 0) + 1
    metrics = {
        "_totals": {
            "CONFIDENCE.HIGH": 0,
            "CONFIDENCE.LOW": 0,
            "CONFIDENCE.MEDIUM": 0,
            "CONFIDENCE.UNDEFINED": 0,
            "SEVERITY.HIGH": 0,
            "SEVERITY.LOW": 0,
            "SEVERITY.MEDIUM": 0,
            "SEVERITY.UNDEFINED": 0,
            "loc": 5,
            "nosec": 0,
            "skipped_tests": 0,
            **{f"SEVERITY.{name}": count for name, count in tally.items()},
        }
    }
    return json.dumps({"errors": [], "results": results, "metrics": metrics})


def pyright_json(diagnostics: list[dict[str, Any]]) -> str:
    counts: dict[str, int] = {"error": 0, "warning": 0, "information": 0}
    for diagnostic in diagnostics:
        name = diagnostic["severity"]
        counts[name] = counts.get(name, 0) + 1
    summary = {
        "filesAnalyzed": 1,
        "errorCount": counts["error"],
        "warningCount": counts["warning"],
        "informationCount": counts["information"],
        "timeInSec": 0.1,
    }
    return json.dumps(
        {
            "version": "1.1.414",
            "time": "1797488087271",
            "generalDiagnostics": diagnostics,
            "summary": summary,
        }
    )


def build_hunk(ctx: int, minus: int, plus: int, old_start: int = 1, new_start: int = 1) -> str:
    """Return one structurally valid hunk (header plus counted body lines)."""
    body: list[str] = [f" context{i}" for i in range(ctx)]
    body += [f"-removed{i}" for i in range(minus)]
    body += [f"+added{i}" for i in range(plus)]
    header = f"@@ -{old_start},{ctx + minus} +{new_start},{ctx + plus} @@"
    if not body:
        return header
    return "\n".join([header, *body])


def modified_file(path: str, hunks: list[str]) -> str:
    """Return a git unified-diff section for a modified text file."""
    head = (
        f"diff --git a/{path} b/{path}\nindex 1111111..2222222 100644\n--- a/{path}\n+++ b/{path}\n"
    )
    return head + "\n".join(hunks) + "\n"


def added_file(path: str, hunk: str) -> str:
    """Return a unified-diff section creating a new text file."""
    return (
        f"diff --git a/{path} b/{path}\n"
        "new file mode 100644\n"
        "index 0000000..2222222\n"
        "--- /dev/null\n"
        f"+++ b/{path}\n"
        f"{hunk}\n"
    )


def deleted_file(path: str, hunk: str) -> str:
    """Return a unified-diff section deleting a text file."""
    return (
        f"diff --git a/{path} b/{path}\n"
        "deleted file mode 100644\n"
        "index 1111111..0000000\n"
        f"--- a/{path}\n"
        "+++ /dev/null\n"
        f"{hunk}\n"
    )


def renamed_file(old: str, new: str, hunks: list[str] | None = None) -> str:
    """Return a rename section, optionally with content edits."""
    similarity = "100%" if hunks is None else "90%"
    section = (
        f"diff --git a/{old} b/{new}\n"
        f"similarity index {similarity}\n"
        f"rename from {old}\n"
        f"rename to {new}\n"
    )
    if hunks is not None:
        section += f"--- a/{old}\n+++ b/{new}\n" + "\n".join(hunks) + "\n"
    return section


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


def clean_ruff() -> str:
    return json.dumps([])


def write(tmp_path: Any, name: str, text: str) -> str:
    """Write one evidence file and return its path as str."""
    target = tmp_path / name
    target.write_text(text, encoding="utf-8")
    return str(target)


def make_stage_result(**overrides: Any) -> StageResult:
    """Return a valid passed required StageResult named 'lint'."""
    data: dict[str, Any] = {
        "stage": "lint",
        "required": True,
        "outcome": "passed",
        "stage_config_digest": DIGEST,
        "runtime_config_digest": DIGEST,
        "evidence_hashes": (HEX64,),
    }
    data.update(overrides)
    return StageResult(**data)


def make_finding(**overrides: Any) -> Finding:
    """Return a valid low-severity Finding on src/main.py line 10."""
    data: dict[str, Any] = {
        "fingerprint": "fp-001",
        "severity": "low",
        "status": "new",
        "rule_id": "GATE-001",
        "path": "src/main.py",
        "line": 10,
        "message": "example finding message",
    }
    data.update(overrides)
    return Finding(**data)


def make_integrity_event(**overrides: Any) -> IntegrityEvent:
    """Return a valid hard IntegrityEvent (kind 'finding')."""
    data: dict[str, Any] = {
        "event_class": "hard",
        "kind": "finding",
        "evidence_hash": HEX64,
    }
    data.update(overrides)
    return IntegrityEvent(**data)


def pyright_absolute_paths_output(root: str) -> str:
    """pyright --outputjson with ABSOLUTE paths, as real pyright emits."""
    return json.dumps(
        {
            "version": "1.1.414",
            "time": "0",
            "generalDiagnostics": [
                {
                    "file": f"{root}/src/typed.py",
                    "severity": "warning",
                    "message": 'Type "int" is not assignable to "str"',
                    "range": {
                        "start": {"line": 1, "character": 0},
                        "end": {"line": 1, "character": 4},
                    },
                    "rule": "reportAssignmentType",
                }
            ],
            "summary": {
                "filesAnalyzed": 1,
                "errorCount": 0,
                "warningCount": 1,
                "informationCount": 0,
                "timeInSec": 0.1,
            },
        }
    )


# --- live note 1: absolute tool paths relativise to the repo root -------------


class TestLiveReviewPathRelativisation:
    """Absolute paths inside the repo root relativise; outside fails closed.

    pyright emits absolute paths by default and ruff does when invoked
    with absolute arguments. A strict relative-only policy turns every
    real pyright run into a stage error, and a lax pass-through would
    leak host paths into findings, reports and verdicts. The adapter
    now takes the repository root: absolute paths inside it are
    relativised; anything outside it still fails closed (the tool has
    no business reporting files outside the repository). Without a
    ``repo_root`` the documented strict rejection stays.
    """

    def test_pyright_absolute_path_inside_root_relativised(self) -> None:
        result = run_static_analysis(
            pyright_json([pyright_diagnostic(file="/repo/src/typed.py")]),
            tool="pyright",
            repo_root="/repo",
        )
        assert result.findings[0].path == "src/typed.py"
        assert result.findings[0].fingerprint == "PYRIGHT-reportAssignmentType:src/typed.py:2"

    def test_ruff_absolute_path_inside_root_relativised(self) -> None:
        result = run_static_analysis(
            ruff_json([ruff_diagnostic(filename="/repo/src/leak.py")]),
            tool="ruff",
            repo_root="/repo",
        )
        assert result.findings[0].path == "src/leak.py"

    def test_bandit_absolute_path_inside_root_relativised(self) -> None:
        result = run_static_analysis(
            bandit_json([bandit_finding(filename="/repo/src/eval_call.py")]),
            tool="bandit",
            repo_root="/repo",
        )
        assert result.findings[0].path == "src/eval_call.py"

    def test_absolute_path_outside_root_fails_closed(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="outside the repo root"):
            run_static_analysis(
                pyright_json([pyright_diagnostic(file="/elsewhere/evil.py")]),
                tool="pyright",
                repo_root="/repo",
            )

    def test_absolute_traversal_out_of_root_rejected(self) -> None:
        # /repo/../etc/evil.py normalises outside the root: rejected,
        # never silently re-inside by lexical tricks.
        with pytest.raises(StaticAnalysisParseError, match="outside the repo root"):
            run_static_analysis(
                ruff_json([ruff_diagnostic(filename="/repo/../etc/evil.py")]),
                tool="ruff",
                repo_root="/repo",
            )

    def test_relative_paths_unchanged_when_repo_root_given(self) -> None:
        result = run_static_analysis(
            ruff_json([ruff_diagnostic()]),
            tool="ruff",
            repo_root="/repo",
        )
        assert result.findings[0].path == "src/leak.py"

    def test_without_repo_root_absolute_still_rejected(self) -> None:
        # The opt-out keeps the documented strict behaviour: no root,
        # no relativisation, fail closed.
        with pytest.raises(StaticAnalysisParseError, match="relative"):
            normalise_pyright_json(pyright_json([pyright_diagnostic(file="/repo/src/x.py")]))


# --- live note 2: pyright exit codes and warnings -----------------------------


class TestLiveReviewPyrightExitAndWarnings:
    """pyright follows the real CLI exits; warnings are findings, not noise.

    Round-3 review hardening (B2, verified against pyright 1.1.414):
    pyright exits 0 with no error diagnostics, 1 with ONE OR MORE
    errors (the count is not the exit code), and 2/3/4 when the tool
    itself failed — that output is rejected, not parsed. ruff/bandit
    exit 1 iff any finding exists. And warnings are never silently
    clean: any finding fails the stage, exactly as the documented
    contract pins.
    """

    def test_pyright_warnings_only_with_exit_zero_parses(self) -> None:
        payload = pyright_json([pyright_diagnostic(severity="warning")])
        result = run_static_analysis(payload, tool="pyright", tool_exit_code=0)
        assert result.findings[0].severity == "info"
        # Round-5 (B4): warning findings are advisory info — the stage
        # passes (hard severities are the only stage failures).
        assert result.stage_result.outcome == "passed"

    def test_pyright_exit_one_with_multiple_errors_parses(self) -> None:
        # B2: exit 1 means one or more error diagnostics — the count is
        # not the exit code, so a faithful 3-error run exits 1.
        result = run_static_analysis(
            pyright_json([pyright_diagnostic(), pyright_diagnostic(), pyright_diagnostic()]),
            tool="pyright",
            tool_exit_code=1,
        )
        assert len(result.findings) == 3
        # Round-5 (B4): error diagnostics are LOW severity — advisory,
        # cited; the stage passes.
        assert result.stage_result.outcome == "passed"

    def test_pyright_tool_failure_exit_with_errors_raises(self) -> None:
        # Exit 3 is pyright's own failure exit: the output cannot be
        # trusted as evidence, no matter how many errors it claims.
        with pytest.raises(StaticAnalysisParseError, match="exit"):
            run_static_analysis(
                pyright_json([pyright_diagnostic(), pyright_diagnostic(), pyright_diagnostic()]),
                tool="pyright",
                tool_exit_code=3,
            )

    def test_pyright_exit_one_with_error_and_warning(self) -> None:
        payload = pyright_json([pyright_diagnostic(), pyright_diagnostic(severity="warning")])
        result = run_static_analysis(payload, tool="pyright", tool_exit_code=1)
        assert len(result.findings) == 2
        assert result.stage_result.outcome == "passed"

    def test_pyright_exit_code_above_error_count_raises(self) -> None:
        payload = pyright_json([pyright_diagnostic()])
        with pytest.raises(StaticAnalysisParseError, match="exit"):
            run_static_analysis(payload, tool="pyright", tool_exit_code=2)

    def test_pyright_exit_zero_with_errors_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="exit"):
            run_static_analysis(
                pyright_json([pyright_diagnostic()]), tool="pyright", tool_exit_code=0
            )

    def test_pyright_negative_exit_code_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="exit"):
            run_static_analysis(pyright_json([]), tool="pyright", tool_exit_code=-1)

    def test_ruff_exit_zero_with_warning_findings_still_raises(self) -> None:
        # ruff exits 1 on ANY finding, warnings included; the
        # normalisation is per tool, never a blanket rule.
        payload = ruff_json([ruff_diagnostic(severity="warning")])
        with pytest.raises(StaticAnalysisParseError, match="exit"):
            run_static_analysis(payload, tool="ruff", tool_exit_code=0)


# --- live notes 3 + 9: DiffGuard coverage and non-ASCII git paths --------------


class TestLiveReviewCoverageSurfaces:
    """Config and test-execution surfaces must be caught, never ``other``.

    conftest.py, tool configs (ruff/mypy/tox/pytest/setup), the gitleaks
    config, .gitattributes, .pth files, sitecustomize.py, dependabot
    YAML variants and api_key-style basenames previously classified as
    ``other`` — an ordinary change — so tampering with any of them
    passed Diff Guard silently. They are hard signals now.
    """

    @pytest.mark.parametrize(
        "path",
        [
            "conftest.py",
            "tests/conftest.py",
            "ruff.toml",
            ".ruff.toml",
            "mypy.ini",
            ".mypy.ini",
            "tox.ini",
            "pytest.ini",
            "setup.py",
            "setup.cfg",
            "pylintrc",
            ".flake8",
            "sitecustomize.py",
            "vendor/sitecustomize.py",
            "usercustomize.py",
            "env/extra.pth",
        ],
    )
    def test_test_and_tool_config_surfaces_classify_tool_config(self, path: str) -> None:
        # Nested instances are NOT inert: ruff, mypy, pytest, tox and
        # setuptools all discover their configs per directory, and a
        # conftest.py anywhere executes during collection. Fail closed:
        # every depth signals.
        assert classify_path(path) == "tool_config"

    def test_root_exact_gitleaks_and_dependabot_variants_classify_tool_config(self) -> None:
        assert classify_path(".gitleaks.toml") == "tool_config"
        assert classify_path(".gitleaks.yaml") == "tool_config"
        assert classify_path(".gitleaks.yml") == "tool_config"
        assert classify_path(".gitleaks.json") == "tool_config"
        assert classify_path("gitleaks.toml") == "tool_config"
        assert classify_path(".github/dependabot.yaml") == "tool_config"
        assert classify_path(".dependabot/config.yml") == "tool_config"
        assert classify_path(".gitattributes") == "tool_config"

    @pytest.mark.parametrize(
        "path",
        [
            "config/api_key.json",
            "CONFIG/API_KEY.YAML",
            "settings/apikey.txt",
            "deploy/api-key.conf",
            "gcp/service_account.json",
        ],
    )
    def test_api_key_style_basenames_classify_secret_like(self, path: str) -> None:
        # 'token' stays excluded (tokenizer.py), but api_key / apikey /
        # api-key / service_account basenames are credential surfaces.
        assert classify_path(path) == "secret_like"

    def test_conftest_change_emits_tool_config_signal(self) -> None:
        diff = modified_file("tests/conftest.py", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "failed"
        assert result.findings[0].rule_id == "GATE-DG-003"
        assert result.findings[0].severity == "high"
        assert result.findings[0].path == "tests/conftest.py"

    def test_gitleaks_config_weakening_blocks(self) -> None:
        diff = modified_file(".gitleaks.toml", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        assert result.findings[0].rule_id == "GATE-DG-003"
        assert result.stage_result.outcome == "failed"

    def test_pth_file_added_blocks(self) -> None:
        diff = added_file("env/extra.pth", build_hunk(0, 0, 1))
        result = run_diff_guard(diff)
        assert result.findings[0].rule_id == "GATE-DG-003"
        assert result.findings[0].severity == "high"

    def test_api_key_file_change_blocks_critical(self) -> None:
        diff = modified_file("config/api_key.json", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        assert result.findings[0].rule_id == "GATE-DG-004"
        assert result.findings[0].severity == "critical"

    def test_dependabot_yaml_variant_change_blocks(self) -> None:
        diff = modified_file(".github/dependabot.yaml", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        assert result.findings[0].rule_id == "GATE-DG-003"
        assert result.stage_result.outcome == "failed"

    def test_gitattributes_change_blocks(self) -> None:
        # .gitattributes can mark files as binary/-diff and so hide their
        # content from later reviews: a hard signal, not noise.
        diff = modified_file(".gitattributes", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        assert result.findings[0].rule_id == "GATE-DG-003"
        assert result.stage_result.outcome == "failed"


class TestLiveReviewTestDeletionWeakening:
    """Deleted or weakened tests are a hard signal (GATE-DG-009).

    A diff that deletes a test file outright, renames it out of the
    test naming surface, or removes lines inside a test file is exactly
    how an agent quietly weakens the gate; none of it may pass as an
    ordinary change. Deletion/rename-away is ``critical``; in-place
    line removal inside a test file is ``high``.
    """

    def test_deleted_test_file_emits_critical_signal(self) -> None:
        diff = deleted_file("tests/test_gate.py", build_hunk(0, 2, 0, new_start=0))
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "failed"
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-009"
        assert finding.severity == "critical"
        assert finding.path == "tests/test_gate.py"
        assert result.events[0].kind == "tests_deleted"

    def test_weakened_test_file_emits_high_signal(self) -> None:
        diff = modified_file("tests/test_gate.py", [build_hunk(0, 2, 1)])
        result = run_diff_guard(diff)
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-009"
        assert finding.severity == "high"
        assert result.events[0].kind == "tests_weakened"

    def test_renamed_away_from_test_surface_emits_critical(self) -> None:
        diff = renamed_file("tests/test_gate.py", "src/helpers.py")
        result = run_diff_guard(diff)
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-009"
        assert finding.severity == "critical"
        assert finding.path == "tests/test_gate.py"

    def test_renamed_into_test_surface_is_not_weakening(self) -> None:
        diff = renamed_file("src/helpers.py", "tests/test_gate.py")
        result = run_diff_guard(diff)
        assert result.findings == ()
        assert result.events == ()

    def test_addition_only_test_change_is_not_weakening(self) -> None:
        diff = modified_file("tests/test_gate.py", [build_hunk(0, 0, 2)])
        result = run_diff_guard(diff)
        assert result.findings == ()

    def test_non_test_source_deletions_stay_clean(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(0, 3, 0)])
        result = run_diff_guard(diff)
        assert result.findings == ()

    def test_conftest_py_deletion_counts_as_test_deletion(self) -> None:
        diff = deleted_file("tests/conftest.py", build_hunk(0, 1, 0, new_start=0))
        result = run_diff_guard(diff)
        rules = {finding.rule_id for finding in result.findings}
        # Both hard signals: the tool_config class rule AND the
        # test-deletion rule (conftest is test surface AND a config
        # surface; defence in depth).
        assert rules == {"GATE-DG-003", "GATE-DG-009"}


class TestLiveReviewNonAsciiQuotedPaths:
    """Non-ASCII (and quoted/escaped) git paths handled end to end.

    git C-quotes any path containing bytes outside the printable ASCII
    range (and any path with quotes/backslashes):
    ``diff --git "a/src/caf\\303\\251.py" "b/src/caf\\303\\251.py"``.
    The quoted form used to be a parse error, so a legitimate
    non-ASCII path errored the whole stage. Quoted paths are now
    decoded — octal UTF-8 byte escapes plus the standard C escapes —
    and then face exactly the same canonical-path validation as
    unquoted ones; nothing about the fail-closed rules changes.
    """

    def test_quoted_non_ascii_path_decodes_end_to_end(self) -> None:
        old = '"a/src/caf\\303\\251.py"'
        new = '"b/src/caf\\303\\251.py"'
        diff = (
            f"diff --git {old} {new}\n"
            "index 1111111..2222222 100644\n"
            f"--- {old}\n"
            f"+++ {new}\n"
            "@@ -1,2 +1,2 @@\n"
            " context\n"
            "-old\n"
            "+new\n"
        )
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "passed"
        assert result.file_changes[0].primary_path == "src/café.py"

    def test_quoted_secret_path_still_blocks_critical(self) -> None:
        old = '"a/.env"'
        new = '"b/.env"'
        diff = (
            f"diff --git {old} {new}\n"
            "index 1111111..2222222 100644\n"
            f"--- {old}\n"
            f"+++ {new}\n"
            "@@ -0,0 +1,1 @@\n"
            "+SECRET=1\n"
        )
        result = run_diff_guard(diff)
        assert result.findings[0].rule_id == "GATE-DG-004"
        assert result.findings[0].severity == "critical"
        assert result.findings[0].path == ".env"

    def test_quoted_path_with_space_parses(self) -> None:
        old = '"a/src/my file.py"'
        new = '"b/src/my file.py"'
        diff = (
            f"diff --git {old} {new}\n"
            "index 1111111..2222222 100644\n"
            f"--- {old}\n"
            f"+++ {new}\n"
            "@@ -1,1 +1,1 @@\n"
            " context\n"
        )
        result = run_diff_guard(diff)
        assert result.file_changes[0].primary_path == "src/my file.py"

    def test_quoted_rename_paths_decode(self) -> None:
        diff = (
            'diff --git "a/src/caf\\303\\251.py" "b/src/cafe.py"\n'
            "similarity index 100%\n"
            'rename from "src/caf\\303\\251.py"\n'
            'rename to "src/cafe.py"\n'
        )
        result = run_diff_guard(diff)
        change = result.file_changes[0]
        assert change.old_path == "src/café.py"
        assert change.new_path == "src/cafe.py"
        assert change.change_type == "renamed"

    def test_invalid_escape_in_quoted_path_raises(self) -> None:
        diff = (
            'diff --git "a/caf\\z.py" "b/caf\\z.py"\n'
            "index 1111111..2222222 100644\n"
            '--- "a/caf\\z.py"\n'
            '+++ "b/caf\\z.py"\n'
        )
        with pytest.raises(DiffParseError, match="escape"):
            run_diff_guard(diff)

    def test_quoted_path_decoding_invalid_utf8_raises(self) -> None:
        # A lone lead byte is not valid UTF-8: fail closed, never
        # half-decoded garbage in a finding path.
        diff = (
            'diff --git "a/caf\\303.py" "b/caf\\303.py"\n'
            "index 1111111..2222222 100644\n"
            '--- "a/caf\\303.py"\n'
            '+++ "b/caf\\303.py"\n'
        )
        with pytest.raises(DiffParseError, match="UTF-8"):
            run_diff_guard(diff)

    def test_unterminated_quoted_header_raises(self) -> None:
        diff = 'diff --git "a/src/caf.py b/x.py\nindex 1..2 100644\n--- a/x\n+++ b/x\n'
        with pytest.raises(DiffParseError, match="quote"):
            run_diff_guard(diff)

    def test_decoded_control_character_still_rejected(self) -> None:
        # The decoder runs BEFORE canonical validation: a TAB decoded
        # from an escape still fails the printable rule. Decoding
        # widens the accepted alphabet, never the validation.
        diff = (
            'diff --git "a/src/caf\\t.py" "b/src/caf\\t.py"\n'
            "index 1111111..2222222 100644\n"
            '--- "a/src/caf\\t.py"\n'
            '+++ "b/src/caf\\t.py"\n'
            "@@ -1,1 +1,1 @@\n"
            " context\n"
        )
        with pytest.raises(DiffParseError, match="non-printable"):
            run_diff_guard(diff)


# --- live notes 4 + 6: verdict evidence binding and hard-event dilution -------


class TestLiveReviewIntegrityEvents:
    """Hard events bind the verdict and never dilute.

    ``render_verdict`` took no integrity events at all: a caller handing
    hard tamper signals alongside clean stage results got a PASS — the
    events flowed into the report while the verdict ignored them, and
    any number of softer passing signals outweighed them. Events now
    enter the render: hard → block, soft → needs_human (never a pass),
    info → cited only; and with the event channel engaged the verdict
    fails closed on stages that carry no evidence hashes.
    """

    def test_hard_event_blocks_despite_passing_stages(self) -> None:
        stages = [make_stage_result(), make_stage_result(stage="tests")]
        rendered = verdict.render_verdict(
            stages,
            REQUIRED,
            None,
            integrity_events=(make_integrity_event(),),
        )
        assert rendered.decision == "block"
        assert any("integrity event" in line for line in rendered.decision_trace)

    def test_soft_event_never_passes(self) -> None:
        rendered = verdict.render_verdict(
            [make_stage_result()],
            ("lint",),
            None,
            integrity_events=(make_integrity_event(event_class="soft", kind="tool_warning"),),
        )
        assert rendered.decision == "needs_human"

    def test_info_event_is_cited_and_does_not_block(self) -> None:
        rendered = verdict.render_verdict(
            [make_stage_result()],
            ("lint",),
            None,
            integrity_events=(make_integrity_event(event_class="info", kind="note"),),
        )
        assert rendered.decision == "pass"
        assert any("note" in line for line in rendered.decision_trace)

    def test_many_passing_stages_do_not_dilute_one_hard_event(self) -> None:
        stages = [make_stage_result(stage=f"s{index}") for index in range(10)]
        rendered = verdict.render_verdict(
            stages,
            tuple(f"s{index}" for index in range(10)),
            None,
            integrity_events=(make_integrity_event(),),
        )
        assert rendered.decision == "block"
        assert rendered.summary.total_stages == 10

    def test_events_follow_input_order_in_trace(self) -> None:
        rendered = verdict.render_verdict(
            [make_stage_result()],
            ("lint",),
            None,
            integrity_events=(
                make_integrity_event(kind="alpha"),
                make_integrity_event(kind="beta"),
            ),
        )
        alpha_index = next(
            index for index, line in enumerate(rendered.decision_trace) if "alpha" in line
        )
        beta_index = next(
            index for index, line in enumerate(rendered.decision_trace) if "beta" in line
        )
        assert alpha_index < beta_index

    def test_str_events_container_rejected(self) -> None:
        with pytest.raises(TypeError):
            verdict.render_verdict(
                [make_stage_result()],
                ("lint",),
                None,
                integrity_events="finding",  # type: ignore[arg-type]
            )

    def test_non_event_entry_rejected(self) -> None:
        with pytest.raises(TypeError, match="IntegrityEvent"):
            verdict.render_verdict(
                [make_stage_result()],
                ("lint",),
                None,
                integrity_events=(make_stage_result(),),  # type: ignore[arg-type]
            )

    def test_unevidenced_stage_fails_closed_when_events_engaged(self) -> None:
        rendered = verdict.render_verdict(
            [make_stage_result(evidence_hashes=())],
            ("lint",),
            None,
            integrity_events=(),
        )
        assert rendered.decision == "needs_human"
        assert any("no evidence" in line for line in rendered.decision_trace)

    def test_evidenced_stage_unaffected_by_empty_event_channel(self) -> None:
        rendered = verdict.render_verdict(
            [make_stage_result()],
            ("lint",),
            None,
            integrity_events=(),
        )
        assert rendered.decision == "pass"


class TestLiveReviewEvidenceDigest:
    """The verdict binds its evidence with a digest, fail closed.

    ``verdict_evidence_digest`` hashes the canonical snapshot of the
    validated inputs (stage results, required set, findings, events);
    ``render_verdict`` accepts the digest of a previously rendered run
    and recomputes it, failing closed on any mismatch — tampered or
    missing evidence can never silently re-render as a verdict.
    """

    def test_digest_is_deterministic_and_sha256_prefixed(self) -> None:
        stages = [make_stage_result()]
        findings: dict[str, tuple[Finding, ...]] = {"lint": (make_finding(),)}
        first = verdict.verdict_evidence_digest(stages, ("lint",), findings)
        second = verdict.verdict_evidence_digest(stages, ("lint",), findings)
        assert first == second
        assert first.startswith("sha256:")

    def test_digest_changes_when_evidence_changes(self) -> None:
        base = verdict.verdict_evidence_digest([make_stage_result()], ("lint",), None)
        changed = verdict.verdict_evidence_digest(
            [make_stage_result(outcome="failed")], ("lint",), None
        )
        assert base != changed

    def test_bound_digest_match_re_renders(self) -> None:
        stages = [make_stage_result()]
        bound = verdict.verdict_evidence_digest(stages, ("lint",), None)
        rendered = verdict.render_verdict(
            stages,
            ("lint",),
            None,
            bound_evidence_digest=bound,
        )
        assert rendered.decision == "pass"

    def test_bound_digest_mismatch_fails_closed(self) -> None:
        bound = verdict.verdict_evidence_digest([make_stage_result()], ("lint",), None)
        with pytest.raises(ValueError, match="digest"):
            verdict.render_verdict(
                [make_stage_result(stage="tests")],
                ("lint",),
                None,
                bound_evidence_digest=bound,
            )

    def test_tampered_findings_break_the_bound_digest(self) -> None:
        bound = verdict.verdict_evidence_digest(
            [make_stage_result()],
            ("lint",),
            {"lint": (make_finding(),)},
        )
        with pytest.raises(ValueError, match="digest"):
            verdict.render_verdict(
                [make_stage_result()],
                ("lint",),
                {"lint": (make_finding(severity="high"),)},
                bound_evidence_digest=bound,
            )


# --- live note 5: tool_digest binds version and executable identity ------------


class TestLiveReviewToolIdentity:
    """``tool_digest`` binds tool + version + executable identity.

    The digest used to be sha256 of the tool NAME alone: every ruff of
    every version produced the same digest, so the wire evidence never
    identified what actually ran. The caller that ran the tool now
    attests the observed version and executable; the digest binds all
    three through one canonical helper, verifiable by recomputation.
    Without an attestation the documented name-only digest stays — the
    adapter never invents facts it did not observe.
    """

    def test_identity_digest_binds_version_and_executable(self) -> None:
        result = run_static_analysis(
            ruff_json([]),
            tool="ruff",
            tool_version="0.17.7",
            tool_executable="/usr/local/bin/ruff",
        )
        assert result.stage_result.tool_digest == static_analysis.tool_identity_digest(
            "ruff", tool_version="0.17.7", tool_executable="/usr/local/bin/ruff"
        )

    def test_identity_digest_changes_with_version(self) -> None:
        first = run_static_analysis(ruff_json([]), tool="ruff", tool_version="0.17.7")
        second = run_static_analysis(ruff_json([]), tool="ruff", tool_version="0.18.0")
        assert first.stage_result.tool_digest != second.stage_result.tool_digest

    def test_identity_digest_changes_with_executable(self) -> None:
        first = run_static_analysis(ruff_json([]), tool="ruff", tool_executable="/bin/ruff")
        second = run_static_analysis(ruff_json([]), tool="ruff", tool_executable="/opt/ruff")
        assert first.stage_result.tool_digest != second.stage_result.tool_digest

    def test_identity_digest_is_deterministic(self) -> None:
        first = run_static_analysis(ruff_json([]), tool="ruff", tool_version="0.17.7")
        second = run_static_analysis(ruff_json([]), tool="ruff", tool_version="0.17.7")
        assert first.stage_result.tool_digest == second.stage_result.tool_digest

    def test_name_only_digest_without_attestation_unchanged(self) -> None:
        result = run_static_analysis(ruff_json([]), tool="ruff")
        assert result.stage_result.tool_digest == "sha256:" + hashlib.sha256(b"ruff").hexdigest()

    def test_blank_identity_attestation_rejected(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="identity"):
            run_static_analysis(ruff_json([]), tool="ruff", tool_version="   ")

    def test_non_printable_identity_attestation_rejected(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="identity"):
            run_static_analysis(ruff_json([]), tool="ruff", tool_executable="/bin/ruf\tf")


# --- live note 8: exit-code normalisation, consistently applied ----------------


class TestLiveReviewExitNormalisationTable:
    """One exit-code normalisation, consistently applied.

    Every tool routes through the same cross-check; only the documented
    per-tool semantics differ. Consistency pin: ruff and bandit share
    identical exit semantics (0 = clean, 1 = findings, mismatch fails).
    """

    def test_ruff_and_bandit_share_exit_semantics(self) -> None:
        for tool, payload in (("ruff", ruff_json([])), ("bandit", bandit_json([]))):
            clean = run_static_analysis(payload, tool=tool, tool_exit_code=0)
            assert clean.stage_result.outcome == "passed"
            with pytest.raises(StaticAnalysisParseError, match="exit"):
                run_static_analysis(payload, tool=tool, tool_exit_code=1)


# --- live notes 1/4/7/8 through the CLI ---------------------------------------


class TestLiveReviewRepoRootRelativisation:
    """Live note 1 (CLI): absolute tool paths relativise to the run root.

    Real pyright output carries absolute host paths; before the fix the
    stage rejected them (error outcome) or would have leaked them into
    the report. The CLI passes the repository root (``repo_root``, the
    working directory by default) to the adapter, so findings carry
    relative paths.
    """

    def test_absolute_static_paths_relativise_to_repo_root(self, tmp_path: Any) -> None:
        output = pyright_absolute_paths_output(str(tmp_path))
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"pyright={write(tmp_path, 'p.json', output)}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            repo_root=str(tmp_path),
        )
        # Round-5 (B4): warning findings are advisory info evidence —
        # the run passes with them cited in the report.
        assert outcome == 0
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        finding = document["findings_by_stage"]["static_analysis_pyright"][0]
        assert finding["path"] == "src/typed.py"
        assert not finding["path"].startswith("/")

    def test_default_repo_root_is_working_directory(self, tmp_path: Any, monkeypatch: Any) -> None:
        monkeypatch.chdir(tmp_path)
        output = pyright_absolute_paths_output(str(tmp_path))
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"pyright={write(tmp_path, 'p.json', output)}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
        )
        # Round-5 (B4): the warning findings are advisory — the run passes.
        assert outcome == 0
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        finding = document["findings_by_stage"]["static_analysis_pyright"][0]
        assert finding["path"] == "src/typed.py"


class TestLiveReviewVerdictWiring:
    """Live notes 4 + 6 (CLI): hard events reach the verdict.

    The CLI collected the stages' integrity events but embedded them
    only in the report — the verdict never saw them. The run now feeds
    them to ``render_verdict``, so a hard signal blocks and the trace
    records the event, while a clean run keeps passing.
    """

    def test_blocking_diff_trace_records_integrity_events(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff(".github/workflows/ci.yml")),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
        )
        assert outcome == 1
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        trace_text = "\n".join(document["verdict"]["decision_trace"])
        assert "integrity event" in trace_text
        assert document["integrity_events"][0]["event_class"] == "hard"

    def test_clean_run_still_passes_with_event_channel(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
        )
        assert outcome == 0


class TestLiveReviewBoundedStreaming:
    """Live note 7: limits are enforced WHILE streaming, not after.

    Evidence reads pull the stream through ``_read_bounded`` in bounded
    chunks and stop at the cap: an unbounded stream fails closed after
    at most cap+1 bytes, and no single read ever requests more than the
    chunk size — the run never buffers a huge read first and discovers
    the limit afterwards.
    """

    def test_bounded_reader_stops_within_the_cap(self) -> None:
        requested: list[int] = []

        def endless_read(size: int = -1) -> bytes:
            requested.append(size)
            return b"x" * size

        with pytest.raises(cli._EvidenceTooLargeError):
            cli._read_bounded(endless_read, max_bytes=1000, chunk_size=64, path="fake")
        assert sum(requested) <= 1001
        assert requested
        assert max(requested) <= 64

    def test_bounded_reader_returns_small_stream_whole(self) -> None:
        class _WholeStream:
            def __init__(self, data: bytes) -> None:
                self._data = data
                self._offset = 0

            def read(self, size: int = -1) -> bytes:
                if size < 0:
                    chunk = self._data[self._offset :]
                else:
                    chunk = self._data[self._offset : self._offset + size]
                self._offset += len(chunk)
                return chunk

        stream = _WholeStream(b"hello evidence")
        assert cli._read_bounded(stream.read, max_bytes=1024, chunk_size=2, path="fake") == (
            b"hello evidence"
        )

    def test_evidence_reads_use_the_bounded_reader(self, tmp_path: Any) -> None:
        # Small file: identical observable behaviour, now chunked.
        path = write(tmp_path, "d.diff", clean_diff())
        data = cli._read_evidence(path, max_bytes=1024 * 1024)
        assert data == clean_diff().encode("utf-8")


class TestLiveReviewConfigNormalisation:
    """Live note 8: configuration inputs normalise consistently.

    Tool names in ``--static`` specs are stripped and case-folded, spec
    paths are stripped, and the CLI's own ``--diff``/``--report`` path
    arguments are stripped the same way — so ``RUFF=`` and ``ruff=``
    name the same tool and the duplicate rule applies AFTER the
    normalisation. Exit codes are normalised through the adapter's
    per-tool table (pinned in the exit-normalisation cluster).
    """

    def test_uppercase_tool_spec_normalises(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"RUFF={write(tmp_path, 'r.json', clean_ruff())}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
        )
        assert outcome == 0

    def test_padded_spec_normalises(self, tmp_path: Any) -> None:
        path = write(tmp_path, "r.json", clean_ruff())
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"  ruff = {path} ",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
        )
        assert outcome == 0

    def test_duplicate_after_normalisation_rejected(self, tmp_path: Any) -> None:
        path = write(tmp_path, "r.json", clean_ruff())
        with pytest.raises(cli.GateArgumentError):
            cli.run_gate(
                diff_path=write(tmp_path, "d.diff", clean_diff()),
                static_paths=(f"RUFF={path}", f"ruff={path}"),
                report_path=str(tmp_path / "report.json"),
                now=FIXED_NOW,
            )

    def test_diff_and_report_paths_strip(self, tmp_path: Any) -> None:
        diff = write(tmp_path, "d.diff", clean_diff())
        outcome = cli.run_gate(
            diff_path=f"  {diff} ",
            report_path=f" {tmp_path / 'r.json'!s} ",
            now=FIXED_NOW,
        )
        assert outcome == 0
        assert (tmp_path / "r.json").exists()
