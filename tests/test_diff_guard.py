"""Tests for the M0 Session 2 Diff Guard.

Written BEFORE the implementation (test-first rule in AGENTS.md): the first
run of this suite was red (missing module ``gate_core.diff_guard``), then
green after ``src/gate_core/diff_guard.py`` was implemented.

Run: ``uv run pytest``
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from gate_core.contracts import Finding
from gate_core.diff_guard import (
    DiffGuardConfig,
    DiffGuardResult,
    DiffParseError,
    classify_path,
    parse_unified_diff,
    run_diff_guard,
)

START: datetime = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
END: datetime = START + timedelta(minutes=1)
EMPTY_SHA256: str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
DEFAULT_CONFIG_DIGEST: str = (
    "sha256:4b32a19959b20af1cc2e140d26e954e259dcb66fee6918b4ab8e2b8ea3e42bf1"
)
FILE_CLASSES: set[str] = {"policy", "workflow", "tool_config", "secret_like", "other"}
HEX64_RE: re.Pattern[str] = re.compile(r"[0-9a-f]{64}")

SAFE_PATHS: tuple[str, ...] = tuple(
    f"{directory}/{name}.py"
    for directory in ("src", "tests", "docs", "pkg", "lib")
    for name in ("core", "utils", "parser", "models", "engine", "helper")
)
SAFE_PATH_STRATEGY: st.SearchStrategy[str] = st.sampled_from(SAFE_PATHS)
HUNK_SPEC_STRATEGY: st.SearchStrategy[tuple[int, int, int]] = st.tuples(
    st.integers(min_value=0, max_value=4),
    st.integers(min_value=0, max_value=4),
    st.integers(min_value=0, max_value=4),
)
HUNK_SPECS_STRATEGY: st.SearchStrategy[list[tuple[int, int, int]]] = st.lists(
    HUNK_SPEC_STRATEGY, min_size=1, max_size=3
)
TRUNCATABLE_HUNK_SPECS: st.SearchStrategy[list[tuple[int, int, int]]] = st.lists(
    HUNK_SPEC_STRATEGY, min_size=1, max_size=3
).filter(lambda specs: any(specs[-1]))
HOSTILE_PATHS: tuple[str, ...] = (
    "../evil.py",
    "src/../evil.py",
    "/etc/evil.py",
    "C:\\evil.py",
    "..\\evil.py",
)
HOSTILE_PATH_STRATEGY: st.SearchStrategy[str] = st.sampled_from(HOSTILE_PATHS)
PATH_CHARS: str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./-_"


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


def copied_file(old: str, new: str, hunk: str) -> str:
    """Return a copy-detection section with content edits."""
    return (
        f"diff --git a/{old} b/{new}\n"
        "similarity index 90%\n"
        f"copy from {old}\n"
        f"copy to {new}\n"
        f"--- a/{old}\n"
        f"+++ b/{new}\n"
        f"{hunk}\n"
    )


def binary_file(path: str) -> str:
    """Return a binary-change section using the 'Binary files ... differ' form."""
    return (
        f"diff --git a/{path} b/{path}\n"
        "index 1111111..2222222 100644\n"
        f"Binary files a/{path} and b/{path} differ\n"
    )


def added_binary_file(path: str) -> str:
    """Return a section adding a binary file."""
    return (
        f"diff --git a/{path} b/{path}\n"
        "new file mode 100644\n"
        "index 0000000..2222222\n"
        f"Binary files /dev/null and b/{path} differ\n"
    )


def git_binary_patch_file(path: str) -> str:
    """Return a binary-change section using the 'GIT binary patch' form."""
    return (
        f"diff --git a/{path} b/{path}\n"
        "index 1111111..2222222 100644\n"
        "GIT binary patch\n"
        "literal 10\n"
        "zcmZQzKWFyIwQaG\n"
        "\n"
    )


def mode_only_file(path: str) -> str:
    """Return a mode-only change section (no content hunks)."""
    return f"diff --git a/{path} b/{path}\nold mode 100755\nnew mode 100644\n"


class TestParseUnifiedDiff:
    def test_empty_diff_returns_no_changes(self) -> None:
        assert parse_unified_diff("") == ()

    def test_single_modified_file(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(1, 1, 1)])
        changes = parse_unified_diff(diff)
        assert len(changes) == 1
        change = changes[0]
        assert change.old_path == "src/core.py"
        assert change.new_path == "src/core.py"
        assert change.change_type == "modified"
        assert change.is_binary is False
        assert change.additions == 1
        assert change.deletions == 1
        assert change.hunk_count == 1
        assert change.file_class == "other"

    def test_added_file(self) -> None:
        diff = added_file("src/new.py", build_hunk(0, 0, 2, old_start=0))
        change = parse_unified_diff(diff)[0]
        assert change.old_path is None
        assert change.new_path == "src/new.py"
        assert change.change_type == "added"
        assert change.additions == 2
        assert change.deletions == 0

    def test_deleted_file(self) -> None:
        diff = deleted_file("src/old.py", build_hunk(0, 2, 0, new_start=0))
        change = parse_unified_diff(diff)[0]
        assert change.old_path == "src/old.py"
        assert change.new_path is None
        assert change.change_type == "deleted"
        assert change.additions == 0
        assert change.deletions == 2

    def test_multiple_files_preserve_order(self) -> None:
        diff = modified_file("src/first.py", [build_hunk(1, 0, 0)]) + modified_file(
            "src/second.py", [build_hunk(0, 1, 1)]
        )
        changes = parse_unified_diff(diff)
        assert [c.new_path for c in changes] == ["src/first.py", "src/second.py"]

    def test_multiple_hunks_accumulate_counts(self) -> None:
        hunks = [build_hunk(1, 1, 1), build_hunk(2, 0, 2), build_hunk(0, 2, 0)]
        diff = modified_file("src/core.py", hunks)
        change = parse_unified_diff(diff)[0]
        assert change.hunk_count == 3
        assert change.additions == 3
        assert change.deletions == 3

    def test_no_newline_marker_is_not_counted(self) -> None:
        hunk = build_hunk(0, 1, 1) + "\n\\ No newline at end of file"
        diff = modified_file("src/core.py", [hunk])
        change = parse_unified_diff(diff)[0]
        assert change.additions == 1
        assert change.deletions == 1
        assert change.hunk_count == 1

    def test_hunk_header_with_implicit_count_of_one(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1 +1 @@\n"
            " same line\n"
        )
        change = parse_unified_diff(diff)[0]
        assert change.additions == 0
        assert change.deletions == 0

    def test_new_file_zero_old_count_header(self) -> None:
        diff = (
            "diff --git a/src/new.py b/src/new.py\n"
            "new file mode 100644\n"
            "index 0000000..2222222\n"
            "--- /dev/null\n"
            "+++ b/src/new.py\n"
            "@@ -0,0 +1,2 @@\n"
            "+first\n"
            "+second\n"
        )
        change = parse_unified_diff(diff)[0]
        assert change.change_type == "added"
        assert change.additions == 2

    def test_pure_rename(self) -> None:
        diff = renamed_file("src/old_name.py", "src/new_name.py")
        change = parse_unified_diff(diff)[0]
        assert change.old_path == "src/old_name.py"
        assert change.new_path == "src/new_name.py"
        assert change.change_type == "renamed"
        assert change.is_binary is False
        assert change.additions == 0
        assert change.deletions == 0
        assert change.hunk_count == 0

    def test_rename_with_edits(self) -> None:
        diff = renamed_file("src/old_name.py", "src/new_name.py", [build_hunk(0, 1, 1)])
        change = parse_unified_diff(diff)[0]
        assert change.change_type == "renamed"
        assert change.additions == 1
        assert change.deletions == 1

    def test_copied_file(self) -> None:
        diff = copied_file("src/original.py", "src/copy.py", build_hunk(0, 1, 1))
        change = parse_unified_diff(diff)[0]
        assert change.old_path == "src/original.py"
        assert change.new_path == "src/copy.py"
        assert change.change_type == "copied"
        assert change.additions == 1

    def test_mode_only_change(self) -> None:
        diff = mode_only_file("scripts/run.sh")
        change = parse_unified_diff(diff)[0]
        assert change.change_type == "modified"
        assert change.is_binary is False
        assert change.additions == 0
        assert change.deletions == 0
        assert change.hunk_count == 0

    def test_binary_files_differ_section(self) -> None:
        diff = binary_file("assets/logo.png")
        change = parse_unified_diff(diff)[0]
        assert change.is_binary is True
        assert change.change_type == "modified"
        assert change.additions == 0
        assert change.deletions == 0
        assert change.hunk_count == 0

    def test_git_binary_patch_skips_payload(self) -> None:
        diff = git_binary_patch_file("assets/logo.png") + modified_file(
            "src/core.py", [build_hunk(1, 0, 0)]
        )
        changes = parse_unified_diff(diff)
        assert len(changes) == 2
        assert changes[0].is_binary is True
        assert changes[0].new_path == "assets/logo.png"
        assert changes[1].is_binary is False
        assert changes[1].new_path == "src/core.py"

    def test_added_binary_file(self) -> None:
        diff = added_binary_file("assets/logo.png")
        change = parse_unified_diff(diff)[0]
        assert change.change_type == "added"
        assert change.is_binary is True
        assert change.old_path is None
        assert change.new_path == "assets/logo.png"

    def test_diff_without_trailing_newline_parses(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(1, 1, 1)])
        changes = parse_unified_diff(diff[:-1])
        assert changes[0].additions == 1
        assert changes[0].deletions == 1

    def test_parse_error_is_value_error(self) -> None:
        assert issubclass(DiffParseError, ValueError)

    def test_stray_content_raises(self) -> None:
        with pytest.raises(DiffParseError, match="diff --git"):
            parse_unified_diff("hello world\n")

    def test_truncated_hunk_raises(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1,2 +1,2 @@\n"
            "-removed\n"
            "+added\n"
        )
        with pytest.raises(DiffParseError, match="truncated"):
            parse_unified_diff(diff)

    def test_extra_line_after_hunk_raises(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(1, 1, 1)]) + " orphan line\n"
        with pytest.raises(DiffParseError, match="after hunk"):
            parse_unified_diff(diff)

    def test_unexpected_line_inside_hunk_raises(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1,2 +1,2 @@\n"
            "-removed\n"
            "garbage line\n"
        )
        with pytest.raises(DiffParseError, match="inside hunk"):
            parse_unified_diff(diff)

    def test_text_section_without_hunks_raises(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
        )
        with pytest.raises(DiffParseError, match="without hunks"):
            parse_unified_diff(diff)

    @pytest.mark.parametrize(
        "path",
        [
            "../evil.py",
            "src/../evil.py",
            "/etc/evil.py",
            "C:\\evil.py",
            "..\\evil.py",
        ],
    )
    def test_hostile_diff_git_path_raises(self, path: str) -> None:
        with pytest.raises(DiffParseError):
            parse_unified_diff(modified_file(path, [build_hunk(1, 1, 1)]))

    def test_rename_parent_directory_raises(self) -> None:
        diff = renamed_file("../outside.py", "src/inside.py")
        with pytest.raises(DiffParseError, match="parent-directory"):
            parse_unified_diff(diff)

    def test_new_file_with_dev_null_plus_raises(self) -> None:
        diff = (
            "diff --git a/src/new.py b/src/new.py\n"
            "new file mode 100644\n"
            "index 0000000..2222222\n"
            "--- a/src/new.py\n"
            "+++ /dev/null\n"
            "@@ -1 +0,0 @@\n"
            "-old\n"
        )
        with pytest.raises(DiffParseError, match="inconsistent"):
            parse_unified_diff(diff)

    def test_modified_paths_mismatch_raises(self) -> None:
        diff = (
            "diff --git a/src/one.py b/src/two.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/one.py\n"
            "+++ b/src/two.py\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="differ without rename"):
            parse_unified_diff(diff)


class TestClassifyPath:
    @pytest.mark.parametrize(
        "path",
        [
            "AGENTS.md",
            "CLAUDE.md",
            "GEMINI.md",
            "NOW.md",
            "REVIEW_REQUEST.md",
            "SECURITY.md",
        ],
    )
    def test_policy_root_basenames(self, path: str) -> None:
        assert classify_path(path) == "policy"

    def test_policy_nested_agents_md(self) -> None:
        assert classify_path("docs/AGENTS.md") == "policy"

    @pytest.mark.parametrize(
        "path",
        [
            ".github/CODEOWNERS",
            ".github/PULL_REQUEST_TEMPLATE.md",
            ".github/copilot-instructions.md",
        ],
    )
    def test_policy_exact_paths(self, path: str) -> None:
        assert classify_path(path) == "policy"

    @pytest.mark.parametrize(
        "path",
        [
            ".github/workflows/ci.yml",
            ".github/workflows/audit.yaml",
            ".github/workflows/deploy/prod.yml",
        ],
    )
    def test_workflow_paths(self, path: str) -> None:
        assert classify_path(path) == "workflow"

    def test_workflow_wins_over_secret_like_name(self) -> None:
        # Location under .github/workflows/ beats a secret-like basename.
        assert classify_path(".github/workflows/deploy-secrets.yml") == "workflow"

    @pytest.mark.parametrize(
        "path",
        [
            "pyproject.toml",
            "uv.lock",
            ".pre-commit-config.yaml",
            ".gitignore",
            ".github/dependabot.yml",
            ".devcontainer/devcontainer.json",
        ],
    )
    def test_tool_config_paths(self, path: str) -> None:
        assert classify_path(path) == "tool_config"

    def test_nested_tool_config_not_matched(self) -> None:
        assert classify_path("pkg/pyproject.toml") == "other"

    @pytest.mark.parametrize(
        "path",
        [
            ".env",
            ".env.local",
            ".env.production",
            ".env.staging",
        ],
    )
    def test_secret_env_family(self, path: str) -> None:
        assert classify_path(path) == "secret_like"

    @pytest.mark.parametrize(
        "path",
        [
            "secrets.json",
            "config/credentials.yaml",
            "app-password.txt",
            "db_passwd.cfg",
            "keys/private_key.bin",
            "id_rsa",
            "ssh/id_ed25519",
            "id_ecdsa",
        ],
    )
    def test_secret_name_tokens(self, path: str) -> None:
        assert classify_path(path) == "secret_like"

    @pytest.mark.parametrize(
        "path",
        [
            "certs/cert.pem",
            "server.key",
            "bundle.p12",
            "store.pfx",
            "trust.jks",
            "release.keystore",
        ],
    )
    def test_secret_extensions(self, path: str) -> None:
        assert classify_path(path) == "secret_like"

    @pytest.mark.parametrize(
        "path",
        [
            ".htpasswd",
            ".netrc",
            ".npmrc",
            ".pypirc",
        ],
    )
    def test_secret_exact_basenames(self, path: str) -> None:
        assert classify_path(path) == "secret_like"

    def test_secret_match_is_case_insensitive(self) -> None:
        assert classify_path("Config/SECRETS.JSON") == "secret_like"

    def test_readme_is_other(self) -> None:
        assert classify_path("README.md") == "other"

    @pytest.mark.parametrize(
        "path",
        [
            "src/gate_core/diff_guard.py",
            "tests/test_diff_guard.py",
            "docs/architecture.md",
        ],
    )
    def test_source_and_docs_are_other(self, path: str) -> None:
        assert classify_path(path) == "other"

    def test_tokenizer_source_is_not_secret(self) -> None:
        # 'token' is deliberately not a secret-like token (tokenizer.py etc.).
        assert classify_path("src/tokenizer.py") == "other"

    def test_secret_directory_component_is_not_inspected(self) -> None:
        # The heuristic inspects the basename only, not directory components.
        assert classify_path("secrets/config.yaml") == "other"


class TestRunDiffGuard:
    def test_empty_diff_passes_with_sha256_of_empty_input(self) -> None:
        result = run_diff_guard("")
        assert isinstance(result, DiffGuardResult)
        assert result.file_changes == ()
        assert result.findings == ()
        assert result.events == ()
        stage = result.stage_result
        assert stage.stage == "diff_guard"
        assert stage.required is True
        assert stage.outcome == "passed"
        assert stage.tool_digest is None
        assert stage.baseline_ref is None
        assert stage.started is None
        assert stage.ended is None
        assert stage.evidence_hashes == (EMPTY_SHA256,)

    def test_default_stage_config_digest_literal(self) -> None:
        result = run_diff_guard("")
        assert result.stage_result.stage_config_digest == DEFAULT_CONFIG_DIGEST
        assert result.stage_result.runtime_config_digest == DEFAULT_CONFIG_DIGEST

    def test_runtime_digest_equals_stage_digest_by_default(self) -> None:
        result = run_diff_guard(modified_file("src/core.py", [build_hunk(1, 0, 0)]))
        assert result.stage_result.runtime_config_digest == result.stage_result.stage_config_digest

    def test_runtime_digest_changes_with_custom_config(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(1, 0, 0)])
        result = run_diff_guard(diff, config=DiffGuardConfig(max_file_changes=10))
        assert result.stage_result.runtime_config_digest != result.stage_result.stage_config_digest

    def test_clean_source_change_passes(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(1, 1, 1)])
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "passed"
        assert result.findings == ()
        assert result.events == ()
        assert len(result.file_changes) == 1

    def test_policy_change_emits_hard_signal(self) -> None:
        diff = modified_file("AGENTS.md", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "failed"
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert isinstance(finding, Finding)
        assert finding.fingerprint == "GATE-DG-001:AGENTS.md"
        assert finding.rule_id == "GATE-DG-001"
        assert finding.severity == "high"
        assert finding.status == "new"
        assert finding.path == "AGENTS.md"
        assert finding.line == 1
        assert finding.message == "policy-governed path changed: AGENTS.md"
        assert len(result.events) == 1
        event = result.events[0]
        assert event.event_class == "hard"
        assert event.kind == "policy_path_changed"
        assert HEX64_RE.fullmatch(event.evidence_hash) is not None
        assert result.file_changes[0].file_class == "policy"

    def test_workflow_change_emits_hard_signal(self) -> None:
        diff = modified_file(".github/workflows/ci.yml", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-002"
        assert finding.severity == "high"
        assert finding.fingerprint == "GATE-DG-002:.github/workflows/ci.yml"
        assert finding.message == "CI workflow path changed: .github/workflows/ci.yml"
        assert result.events[0].kind == "workflow_path_changed"

    def test_tool_config_change_emits_hard_signal(self) -> None:
        diff = modified_file("pyproject.toml", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-003"
        assert finding.severity == "high"
        assert finding.message == "tool configuration changed: pyproject.toml"
        assert result.events[0].kind == "tool_config_path_changed"

    def test_uv_lock_change_is_tool_config(self) -> None:
        diff = modified_file("uv.lock", [build_hunk(0, 2, 2)])
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-003"]

    def test_secret_like_change_is_critical(self) -> None:
        diff = modified_file(".env.local", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-004"
        assert finding.severity == "critical"
        assert finding.message == "secret-like path changed: .env.local"
        assert result.events[0].kind == "secret_like_path_changed"

    def test_binary_change_emits_hard_signal(self) -> None:
        diff = binary_file("assets/logo.png")
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-005"]
        finding = result.findings[0]
        assert finding.severity == "high"
        assert finding.path == "assets/logo.png"
        assert finding.message == "binary file changed: assets/logo.png"
        assert result.events[0].kind == "binary_change"
        assert result.stage_result.outcome == "failed"

    def test_oversized_file_change_default_limit(self) -> None:
        diff = modified_file("src/big.py", [build_hunk(0, 0, 1001, old_start=0)])
        result = run_diff_guard(diff)
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-006"
        assert finding.severity == "high"
        assert finding.message == "oversized change: src/big.py has 1001 changed lines (limit 1000)"
        assert result.events[0].kind == "oversized_file_change"

    def test_oversized_file_change_at_limit_passes(self) -> None:
        diff = modified_file("src/big.py", [build_hunk(0, 0, 1000, old_start=0)])
        result = run_diff_guard(diff)
        assert result.findings == ()
        assert result.stage_result.outcome == "passed"

    def test_oversized_file_change_custom_config(self) -> None:
        diff = modified_file("src/small.py", [build_hunk(0, 2, 2)])
        result = run_diff_guard(diff, config=DiffGuardConfig(max_file_changes=3))
        assert [f.rule_id for f in result.findings] == ["GATE-DG-006"]
        assert "limit 3" in result.findings[0].message

    def test_oversized_diff_bytes_custom_config(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(1, 1, 1)])
        limit = 60
        result = run_diff_guard(diff, config=DiffGuardConfig(max_diff_bytes=limit))
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-007"
        assert finding.path == "diff"
        assert finding.fingerprint == "GATE-DG-007:diff"
        assert finding.severity == "high"
        byte_len = len(diff.encode("utf-8"))
        assert finding.message == f"oversized diff: total {byte_len} bytes (limit {limit})"
        assert result.events[0].kind == "oversized_diff"

    def test_oversized_diff_bytes_at_limit_passes(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(1, 0, 0)])
        result = run_diff_guard(diff, config=DiffGuardConfig(max_diff_bytes=len(diff.encode())))
        assert result.findings == ()
        assert result.stage_result.outcome == "passed"

    def test_renamed_policy_file_flagged_on_new_path(self) -> None:
        diff = renamed_file("docs/old_rules.md", "AGENTS.md")
        result = run_diff_guard(diff)
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-001"
        assert finding.path == "AGENTS.md"
        assert result.file_changes[0].change_type == "renamed"

    def test_deleted_tool_config_flagged(self) -> None:
        diff = deleted_file("uv.lock", build_hunk(0, 2, 0, new_start=0))
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-003"]
        assert result.findings[0].path == "uv.lock"

    def test_combined_diff_findings_ordered_and_deterministic(self) -> None:
        diff = (
            modified_file("src/clean.py", [build_hunk(1, 0, 0)])
            + modified_file("AGENTS.md", [build_hunk(0, 1, 1)])
            + modified_file(".env.local", [build_hunk(0, 1, 1)])
        )
        first = run_diff_guard(diff)
        second = run_diff_guard(diff)
        assert first == second
        assert [f.fingerprint for f in first.findings] == [
            "GATE-DG-001:AGENTS.md",
            "GATE-DG-004:.env.local",
        ]
        assert [e.kind for e in first.events] == [
            "policy_path_changed",
            "secret_like_path_changed",
        ]
        assert first.stage_result.outcome == "failed"
        assert len(first.file_changes) == 3

    def test_events_mirror_findings(self) -> None:
        diff = modified_file("AGENTS.md", [build_hunk(0, 1, 1)]) + binary_file("a.bin")
        result = run_diff_guard(diff)
        assert len(result.events) == len(result.findings)
        assert all(event.event_class == "hard" for event in result.events)

    def test_started_and_ended_passthrough(self) -> None:
        diff = modified_file("src/clean.py", [build_hunk(1, 0, 0)])
        result = run_diff_guard(diff, started=START, ended=END)
        assert result.stage_result.started == START
        assert result.stage_result.ended == END

    def test_ended_before_started_raises(self) -> None:
        diff = modified_file("src/clean.py", [build_hunk(1, 0, 0)])
        with pytest.raises(ValidationError, match="ended"):
            run_diff_guard(diff, started=START, ended=START - timedelta(seconds=1))

    def test_naive_datetime_raises(self) -> None:
        diff = modified_file("src/clean.py", [build_hunk(1, 0, 0)])
        with pytest.raises(ValidationError, match="imezone"):
            run_diff_guard(diff, started=datetime(2026, 1, 1, 12, 0, 0))

    def test_malformed_diff_raises(self) -> None:
        with pytest.raises(DiffParseError, match="diff --git"):
            run_diff_guard("not a diff\n")

    def test_config_rejects_non_positive_limits(self) -> None:
        with pytest.raises(ValueError, match="max_file_changes"):
            DiffGuardConfig(max_file_changes=0)
        with pytest.raises(ValueError, match="max_diff_bytes"):
            DiffGuardConfig(max_diff_bytes=-1)

    def test_config_rejects_bool_values(self) -> None:
        with pytest.raises(ValueError, match="max_file_changes"):
            DiffGuardConfig(max_file_changes=True)

    def test_config_is_immutable(self) -> None:
        config = DiffGuardConfig()
        field_name = "max_file_changes"
        with pytest.raises(FrozenInstanceError):
            setattr(config, field_name, 5)

    def test_evidence_hash_is_sha256_of_diff_text(self) -> None:
        diff = modified_file("src/clean.py", [build_hunk(1, 1, 1)])
        result = run_diff_guard(diff)
        expected = hashlib.sha256(diff.encode("utf-8")).hexdigest()
        assert result.stage_result.evidence_hashes == (expected,)

    def test_all_findings_have_status_new(self) -> None:
        diff = modified_file("AGENTS.md", [build_hunk(0, 1, 1)]) + binary_file("a.bin")
        result = run_diff_guard(diff)
        assert all(finding.status == "new" for finding in result.findings)


class TestProperties:
    @settings(deadline=None)
    @given(path=SAFE_PATH_STRATEGY, specs=HUNK_SPECS_STRATEGY)
    def test_parse_round_trip(self, path: str, specs: list[tuple[int, int, int]]) -> None:
        diff = modified_file(path, [build_hunk(ctx, minus, plus) for ctx, minus, plus in specs])
        changes = parse_unified_diff(diff)
        assert len(changes) == 1
        change = changes[0]
        assert change.old_path == path
        assert change.new_path == path
        assert change.change_type == "modified"
        assert change.is_binary is False
        assert change.additions == sum(plus for _, _, plus in specs)
        assert change.deletions == sum(minus for _, minus, _ in specs)
        assert change.hunk_count == len(specs)
        assert change.file_class == "other"

    @settings(deadline=None)
    @given(path=st.text(alphabet=PATH_CHARS, min_size=1, max_size=40))
    def test_classify_path_returns_valid_class(self, path: str) -> None:
        assert classify_path(path) in FILE_CLASSES

    @settings(deadline=None)
    @given(path=SAFE_PATH_STRATEGY, specs=HUNK_SPECS_STRATEGY)
    def test_clean_source_changes_pass(self, path: str, specs: list[tuple[int, int, int]]) -> None:
        diff = modified_file(path, [build_hunk(ctx, minus, plus) for ctx, minus, plus in specs])
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "passed"
        assert result.findings == ()
        assert result.events == ()
        expected = hashlib.sha256(diff.encode("utf-8")).hexdigest()
        assert result.stage_result.evidence_hashes == (expected,)

    @settings(deadline=None)
    @given(specs=HUNK_SPECS_STRATEGY)
    def test_policy_changes_always_fail(self, specs: list[tuple[int, int, int]]) -> None:
        hunks = [build_hunk(ctx, minus, plus) for ctx, minus, plus in specs]
        diff = modified_file("AGENTS.md", hunks)
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "failed"
        assert any(finding.rule_id == "GATE-DG-001" for finding in result.findings)

    @settings(deadline=None)
    @given(path=SAFE_PATH_STRATEGY, specs=HUNK_SPECS_STRATEGY)
    def test_run_diff_guard_is_deterministic(
        self, path: str, specs: list[tuple[int, int, int]]
    ) -> None:
        diff = modified_file(path, [build_hunk(ctx, minus, plus) for ctx, minus, plus in specs])
        assert run_diff_guard(diff) == run_diff_guard(diff)

    @settings(deadline=None)
    @given(path=SAFE_PATH_STRATEGY, specs=TRUNCATABLE_HUNK_SPECS)
    def test_dropping_last_hunk_line_raises(
        self, path: str, specs: list[tuple[int, int, int]]
    ) -> None:
        diff = modified_file(path, [build_hunk(ctx, minus, plus) for ctx, minus, plus in specs])
        truncated = "\n".join(diff.splitlines()[:-1])
        with pytest.raises(DiffParseError):
            parse_unified_diff(truncated)

    @settings(deadline=None)
    @given(hostile=HOSTILE_PATH_STRATEGY)
    def test_hostile_paths_rejected(self, hostile: str) -> None:
        diff = (
            f"diff --git a/{hostile} b/{hostile}\n"
            f"--- a/{hostile}\n"
            f"+++ b/{hostile}\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        )
        with pytest.raises(DiffParseError):
            parse_unified_diff(diff)
