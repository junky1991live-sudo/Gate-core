"""Session 5 round-4 consolidated review hardening (tests written first).

This file maps onto the round-4 consolidated cross-model review notes
(Claude / DeepSeek / Perplexity / Manus / ChatGPT, 2026-12-23) on the
head ``a532233aa722dd6e0d364345bbe7db4789b190b4`` (961 tests green,
gates clean). Every genuinely new expectation below was verified RED
against that starting head BEFORE the fixes landed; tests that pin
already-correct behaviour are labelled "(pin)". Existing-test changes
made for this round (``test_diff_guard.py``: canonical-path strategy,
``FILE_CLASSES`` extension, the digest literal in the fix commit) are
justified note-by-note in the round-4 disposition table, which was
delivered with the round-4 session's final report (a file outside this
repository — round-6 review note 9 corrected the citation; the
round-6 table, by contrast, lives in NOW.md in this repo).

Note clusters:

- Path traversal and protected targets (note 2): ``classify_path`` must
  fail closed on non-canonical paths (``_data/../…``, ``..``, ``.``,
  ``//``, absolute, Windows drive, backslash, leading/trailing space,
  non-printable, empty) instead of classifying them by basename; any
  path with a ``.git`` component is repository-internals tampering (a
  new ``git_internals`` class, GATE-DG-011, high); the ROOT ``.github``
  directory is a governance surface (its unlisted files are at least
  tool-config; nested ``.github`` stays inert, pinned).
- ``.pytest.ini`` shadowing (note 3): the hidden pytest-config spelling
  joins the tool-config basenames (fail-closed over-coverage), and the
  nested shadowing variants are pinned.
- Test weakening by content (note 5): removed ASSERTION lines in a
  test-surface file carry the explicit "assertion removed or weakened"
  message; a rename inside the tests tree that ADDS a disabling marker
  without deleting lines can no longer evade GATE-DG-009; an added
  empty ``@pytest.mark.parametrize`` list (a test that can never run)
  joins the weakening markers.
- Evidence deletion and mutation (note 4): an evidence file that is
  replaced between the check and the open (different inode) or that
  changes size under the read (deleted/truncated/appended mid-read) is
  a controlled ``_EvidenceMutatedError`` (an ``OSError``) mapping to
  the stage's ``error`` outcome — never a truncated-but-clean pass.
- Evidence-write failure containment (note 6): a ``TypeError`` from the
  verdict render or the report build/write is a controlled exit 2 with
  a stderr message (never a traceback), and a mid-write ``OSError``
  leaves the previous report intact with the temporary file cleaned up
  and no decision printed to stdout (pin).
- Attestation and signing trust boundaries (notes 8/9): the
  documentation must state honestly that caller attestations are
  claims, not proof of execution, and that the report's unsigned
  ``evidence_digest`` is an integrity digest, not a signature — with
  the exact trust boundary and the M1 deferral. Docstring pins keep
  those statements from silently disappearing.

Run: ``uv run pytest``
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

from gate_core import cli, report, static_analysis
from gate_core.diff_guard import classify_path, parse_unified_diff, run_diff_guard

FIXED_NOW: datetime = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)

# --- diff-building helpers (self-contained, mirroring the other suites) ---

GIT_INTERNALS_SIGNAL: tuple[str, str, str] = ("GATE-DG-011", "git_internals_changed", "high")


def build_hunk(ctx: int, minus: int, plus: int, old_start: int = 1, new_start: int = 1) -> str:
    body: list[str] = [f" context{i}" for i in range(ctx)]
    body += [f"-removed{i}" for i in range(minus)]
    body += [f"+added{i}" for i in range(plus)]
    header = f"@@ -{old_start},{ctx + minus} +{new_start},{ctx + plus} @@"
    if not body:
        return header
    return "\n".join([header, *body])


def hunk_with_lines(old_lines: list[str], new_lines: list[str]) -> str:
    """One hunk replacing ``old_lines`` with ``new_lines`` (1 shared context line)."""
    context = " def test_x():"
    body = [context]
    body += [f"-{line}" for line in old_lines]
    body += [f"+{line}" for line in new_lines]
    old_count = 1 + len(old_lines)
    new_count = 1 + len(new_lines)
    return "\n".join([f"@@ -1,{old_count} +1,{new_count} @@", *body])


def modified_file(path: str, hunks: list[str]) -> str:
    head = (
        f"diff --git a/{path} b/{path}\nindex 1111111..2222222 100644\n--- a/{path}\n+++ b/{path}\n"
    )
    return head + "\n".join(hunks) + "\n"


def renamed_file(old: str, new: str, hunks: list[str] | None = None) -> str:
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


def clean_diff(path: str = "src/core.py") -> str:
    return modified_file(path, [build_hunk(1, 1, 1)])


def write_file(tmp_path: Any, name: str, content: str) -> str:
    target = tmp_path / name
    target.write_text(content, encoding="utf-8")
    return str(target)


# --- note 2: repository internals under .git ---------------------------------


class TestGitInternalsClassification:
    """A change under ``.git`` is repository-internals tampering (note 2).

    ``.git/hooks/*`` executes (pre-commit hooks), ``.git/config`` can
    define aliases that execute arbitrary commands, credential helpers
    and ``core.hooksPath``, ``.git/index``/``.git/HEAD`` steer the
    repository's own state — none of it is an ordinary source change.
    Before this round every one of those paths classified as ``other``.
    """

    @pytest.mark.parametrize(
        "path",
        [
            ".git/config",
            ".git/hooks/pre-commit",
            ".git/index",
            ".git/HEAD",
            ".git/refs/heads/main",
            ".git/info/exclude",
        ],
    )
    def test_git_paths_classify_git_internals(self, path: str) -> None:
        assert classify_path(path) == "git_internals"

    def test_exact_git_path_classifies_git_internals(self) -> None:
        # The gitdir pointer file of a submodule/worktree.
        assert classify_path(".git") == "git_internals"

    @pytest.mark.parametrize("path", [".GIT/config", ".Git/hooks/x", ".git/HOOKS/PRE-COMMIT"])
    def test_git_component_is_casefolded(self, path: str) -> None:
        assert classify_path(path) == "git_internals"

    def test_nested_git_directory_classifies_git_internals(self) -> None:
        assert classify_path("vendor/repo/.git/config") == "git_internals"

    def test_benign_paths_with_git_like_names_stay_other(self) -> None:
        # (pin) Only a real ``.git`` component (or a stronger class) wins;
        # ordinary names that merely contain the letters "git" are not
        # repository internals.
        assert classify_path("docs/github-notes.md") == "other"
        assert classify_path("src/git_utils.py") == "other"


class TestGitInternalsSignals:
    def test_git_internals_change_emits_hard_signal(self) -> None:
        diff = modified_file(".git/hooks/pre-commit", [build_hunk(1, 1, 1)])
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "failed"
        finding = next(f for f in result.findings if f.rule_id == GIT_INTERNALS_SIGNAL[0])
        assert finding.severity == "high"
        assert finding.path == ".git/hooks/pre-commit"
        assert finding.message.startswith("repository internals changed: .git/hooks/pre-commit")
        event = next(e for e in result.events if e.kind == GIT_INTERNALS_SIGNAL[1])
        assert event.event_class == "hard"

    def test_rename_into_git_internals_signals(self) -> None:
        diff = renamed_file("scripts/hook.sh", ".git/hooks/pre-commit", [build_hunk(1, 1, 1)])
        result = run_diff_guard(diff)
        assert any(f.rule_id == GIT_INTERNALS_SIGNAL[0] for f in result.findings)
        assert result.stage_result.outcome == "failed"

    def test_git_internals_precedes_tool_config_in_union(self) -> None:
        # A rename from a tool config into .git: the union classification
        # keeps the stricter git-internals class (earlier in the order),
        # so the GATE-DG-011 signal fires, not only GATE-DG-003.
        diff = renamed_file("pytest.ini", ".git/config", [build_hunk(1, 1, 1)])
        result = run_diff_guard(diff)
        rules = {f.rule_id for f in result.findings}
        assert "GATE-DG-011" in rules
        assert result.stage_result.outcome == "failed"


class TestGithubRootCatchAll:
    """The ROOT ``.github`` directory is GitHub's CI/governance surface (note 2).

    Workflows, actions, CODEOWNERS, the PR template, copilot instructions
    and dependabot already carry their stronger classes; this round makes
    the remaining root ``.github`` files at least ``tool_config`` so a
    change anywhere in that directory is visible evidence. NESTED
    ``.github`` directories stay inert (pin).
    """

    @pytest.mark.parametrize(
        "path",
        [
            ".github/FUNDING.yml",
            ".github/ISSUE_TEMPLATE/bug.md",
            ".github/actions-allowed.yml",
        ],
    )
    def test_root_github_unlisted_files_are_tool_config(self, path: str) -> None:
        assert classify_path(path) == "tool_config"

    def test_exact_github_directory_path_is_tool_config(self) -> None:
        assert classify_path(".github") == "tool_config"

    def test_stronger_classes_still_win_inside_root_github(self) -> None:
        # (pin) The catch-all never downgrades a stronger class.
        assert classify_path(".github/workflows/ci.yml") == "workflow"
        assert classify_path(".github/CODEOWNERS") == "policy"
        assert classify_path(".github/dependabot.yml") == "tool_config"

    def test_nested_github_directory_stays_other(self) -> None:
        # (pin) Only the ROOT .github is the governance surface.
        assert classify_path("pkg/.github/dependabot.yml") == "other"
        assert classify_path("docs/.github/workflows/ci.yml") == "other"


# --- note 2: classify_path fails closed on non-canonical paths ----------------


class TestClassifyPathCanonical:
    """Traversal and spoofed paths must not classify by basename (note 2).

    The diff PARSER already rejects non-canonical paths (DiffParseError,
    pinned), but ``classify_path`` is a public entry point: a caller
    handing it ``_data/../.github/workflows/ci.yml`` used to get
    ``other`` — the basename looked benign while the path escapes to a
    protected target. Classification now fails closed exactly like the
    parser: rejected, never silently normalised.
    """

    def test_traversal_towards_protected_target_raises(self) -> None:
        with pytest.raises(ValueError, match="canonical"):
            classify_path("_data/../.github/workflows/ci.yml")

    @pytest.mark.parametrize(
        "path",
        [
            "../.env",
            "..",
            "src/../evil.py",
        ],
    )
    def test_parent_directory_segments_raise(self, path: str) -> None:
        with pytest.raises(ValueError, match="canonical"):
            classify_path(path)

    def test_current_directory_segment_raises(self) -> None:
        with pytest.raises(ValueError, match="canonical"):
            classify_path("./src/a.py")

    def test_empty_segment_raises(self) -> None:
        with pytest.raises(ValueError, match="canonical"):
            classify_path("src//a.py")

    def test_absolute_path_raises(self) -> None:
        with pytest.raises(ValueError, match="canonical"):
            classify_path("/etc/passwd")

    def test_windows_drive_raises(self) -> None:
        with pytest.raises(ValueError, match="canonical"):
            classify_path("C:/evil.py")

    def test_backslash_raises(self) -> None:
        with pytest.raises(ValueError, match="canonical"):
            classify_path("src\\a.py")

    def test_leading_and_trailing_space_raise(self) -> None:
        with pytest.raises(ValueError, match="canonical"):
            classify_path(" src/a.py")
        with pytest.raises(ValueError, match="canonical"):
            classify_path("src/a.py ")

    def test_non_printable_raises(self) -> None:
        with pytest.raises(ValueError, match="canonical"):
            classify_path("src/a\tpy")

    def test_empty_path_raises(self) -> None:
        with pytest.raises(ValueError, match="canonical"):
            classify_path("")

    def test_error_is_plain_value_error(self) -> None:
        # The classifier's contract error is a ValueError, not a parser
        # error: classification is not parsing.
        with pytest.raises(ValueError) as excinfo:
            classify_path("src/../evil.py")
        assert type(excinfo.value) is ValueError

    def test_canonical_paths_keep_their_classes(self) -> None:
        # (pin) Fail-closed must not over-block: canonical inputs across
        # every class keep their documented classification.
        assert classify_path("src/core.py") == "other"
        assert classify_path(".env") == "secret_like"
        assert classify_path("AGENTS.md") == "policy"
        assert classify_path("pyproject.toml") == "tool_config"
        assert classify_path(".github/workflows/ci.yml") == "workflow"
        assert classify_path(".git/config") == "git_internals"
        assert classify_path("docs/notes.txt") == "other"


# --- note 3: .pytest.ini and pytest-config shadowing ---------------------------


class TestPytestIniShadowing:
    """The hidden pytest-config spelling and shadowing variants (note 3).

    pytest's real config surfaces are already covered at any depth
    (pytest.ini, pyproject.toml, tox.ini, setup.cfg, pytest.toml,
    conftest.py — a NESTED config shadows the root one for that
    subtree). ``.pytest.ini`` (the dot spelling) joins them this round:
    over-covering a plausible hidden spelling is the fail-closed
    direction, exactly like ``.ruff.toml``/``.mypy.ini``/``.pylintrc``.
    """

    def test_dot_pytest_ini_root_classifies_tool_config(self) -> None:
        assert classify_path(".pytest.ini") == "tool_config"

    def test_dot_pytest_ini_nested_classifies_tool_config(self) -> None:
        assert classify_path("sub/.pytest.ini") == "tool_config"

    @pytest.mark.parametrize("path", ["PKG/.PYTEST.INI", "Sub/.Pytest.Ini"])
    def test_dot_pytest_ini_casefolded(self, path: str) -> None:
        assert classify_path(path) == "tool_config"

    @pytest.mark.parametrize(
        "path",
        [
            "sub/pytest.ini",
            "pkg/pyproject.toml",
            "deep/sub/tox.ini",
            "vendor/setup.cfg",
            "pkg/conftest.py",
        ],
    )
    def test_nested_pytest_config_shadowing_is_tool_config(self, path: str) -> None:
        # (pin) Any-depth matching is what makes a nested config a
        # shadowing surface; the pins keep it that way.
        assert classify_path(path) == "tool_config"

    def test_dot_pytest_ini_change_blocks_the_stage(self) -> None:
        diff = modified_file(".pytest.ini", [build_hunk(1, 1, 1)])
        result = run_diff_guard(diff)
        assert any(f.rule_id == "GATE-DG-003" for f in result.findings)
        assert result.stage_result.outcome == "failed"


# --- note 5: test weakening by assertion content -------------------------------


class TestAssertionWeakening:
    """Removed or weakened ASSERTIONS are detected as such (note 5).

    Any removed line in a test file already signals GATE-DG-009 (high);
    this round makes the signal NAME the assertion content, and closes
    the remaining evasion: a rename inside the tests tree that ADDS a
    disabling marker while deleting nothing used to carry no signal.
    """

    def test_removed_assert_line_names_assertions(self) -> None:
        diff = modified_file(
            "tests/test_gate.py",
            [hunk_with_lines(["    assert result == 3"], [])],
        )
        result = run_diff_guard(diff)
        finding = next(f for f in result.findings if f.rule_id == "GATE-DG-009")
        assert finding.severity == "high"
        assert (
            finding.message
            == "test surface weakened (assertion removed or weakened): tests/test_gate.py"
        )
        assert result.events[0].kind == "tests_weakened"

    def test_weakened_assertion_strength_is_named(self) -> None:
        # `assert x == 1` replaced by `assert x is not None`: the removed
        # line is an assertion — the weakening is content, not just count.
        diff = modified_file(
            "tests/test_gate.py",
            [hunk_with_lines(["    assert x == 1"], ["    assert x is not None"])],
        )
        result = run_diff_guard(diff)
        finding = next(f for f in result.findings if f.rule_id == "GATE-DG-009")
        assert finding.message.startswith("test surface weakened (assertion removed or weakened)")

    def test_removed_unittest_assert_method_is_named(self) -> None:
        diff = modified_file(
            "tests/test_gate.py",
            [hunk_with_lines(["        self.assertEqual(a, b)"], [])],
        )
        result = run_diff_guard(diff)
        finding = next(f for f in result.findings if f.rule_id == "GATE-DG-009")
        assert finding.message.startswith("test surface weakened (assertion removed or weakened)")

    def test_comment_removal_keeps_the_generic_message(self) -> None:
        # (pin) The distinction is honest: removing a non-assertion line
        # still signals, but with the generic lines-removed message.
        diff = modified_file(
            "tests/test_gate.py",
            [hunk_with_lines(["    # a comment"], [])],
        )
        result = run_diff_guard(diff)
        finding = next(f for f in result.findings if f.rule_id == "GATE-DG-009")
        assert finding.message == "test surface weakened (lines removed): tests/test_gate.py"

    def test_rename_with_marker_addition_and_no_deletions_signals(self) -> None:
        # The evasion this round closes: rename a test file inside the
        # tests tree and add a disabling marker without removing a line.
        diff = renamed_file(
            "tests/test_gate.py",
            "tests/test_gate2.py",
            [hunk_with_lines([], ["pytestmark = pytest.mark.skip"])],
        )
        result = run_diff_guard(diff)
        finding = next(f for f in result.findings if f.rule_id == "GATE-DG-009")
        assert finding.severity == "high"
        assert finding.path == "tests/test_gate2.py"
        # Round-8 (M1) alignment: the markers emission is per
        # occurrence — one added marker line yields one finding whose
        # message names the line and the matched fragment. Round-9
        # (Claude 8) re-anchored the message from the added-line
        # ORDINAL to the REAL file line walked from the hunk header
        # (the ordinal form — "added line 1" — was the placeholder
        # this round removes; this rename's hunk starts at new-file
        # line 1 with one context line first, so the marker really
        # sits at line 2).
        assert finding.message == (
            "test surface weakened (disabling marker added): tests/test_gate2.py"
            ": line 2: pytestmark = pytest.mark.skip"
        )

    def test_rename_with_assertion_removal_names_assertions(self) -> None:
        diff = renamed_file(
            "tests/test_gate.py",
            "tests/test_gate2.py",
            [hunk_with_lines(["    assert result == 3"], [])],
        )
        result = run_diff_guard(diff)
        finding = next(f for f in result.findings if f.rule_id == "GATE-DG-009")
        assert finding.message.startswith("test surface weakened (assertion removed or weakened)")

    def test_empty_parametrize_marker_addition_signals(self) -> None:
        # An added empty parametrize list is a test that can never run.
        diff = modified_file(
            "tests/test_gate.py",
            [hunk_with_lines([], ['@pytest.mark.parametrize("x", [])'])],
        )
        result = run_diff_guard(diff)
        assert any(f.rule_id == "GATE-DG-009" for f in result.findings)

    def test_brand_new_test_file_with_empty_parametrize_signals(self) -> None:
        # Round-9 (Antigravity 3) re-pointed this pin. The pre-fix test
        # asserted a brand-new test file with an empty parametrize list
        # raised NO signal ("the marker rules apply to changes of
        # EXISTING test files only") — a test that can never run was
        # acceptable as long as it arrived in a new file: the exact
        # defect. A disabled test in scope fails closed; an added test
        # file with real parameters stays clean.
        diff = (
            "diff --git a/tests/test_new.py b/tests/test_new.py\n"
            "new file mode 100644\n"
            "index 0000000..2222222\n"
            "--- /dev/null\n"
            "+++ b/tests/test_new.py\n"
            "@@ -0,0 +1,2 @@\n"
            '+@pytest.mark.parametrize("x", [])\n'
            "+def test_new():\n"
        )
        result = run_diff_guard(diff)
        assert any(f.rule_id == "GATE-DG-009" for f in result.findings)

    def test_renamed_into_test_surface_with_marker_signals(self) -> None:
        # Round-9 (Antigravity 3) re-pointed this pin. The pre-fix test
        # pinned the rename-into-surface + module-wide skip as clean
        # ("the marker rule for renames requires BOTH sides
        # test-named") — the renamed-in file is a test surface whose
        # tests are ALL disabled on arrival. It now signals; a rename
        # into the surface WITHOUT a disabling marker stays clean
        # (pinned in the round-9 suite).
        diff = renamed_file(
            "src/helpers.py",
            "tests/test_gate.py",
            [hunk_with_lines([], ["pytestmark = pytest.mark.skip"])],
        )
        result = run_diff_guard(diff)
        assert any(f.rule_id == "GATE-DG-009" for f in result.findings)

    def test_parser_records_removed_lines(self) -> None:
        # Internal design pin: the change carries its removed lines so
        # the weakening rules can inspect content, not just counts.
        diff = modified_file(
            "tests/test_gate.py",
            [hunk_with_lines(["    assert result == 3"], [])],
        )
        change = parse_unified_diff(diff)[0]
        assert change.removed_lines == ("    assert result == 3",)


# --- note 4: evidence deletion / mutation detection ----------------------------


class TestEvidenceMutationDetection:
    """A deleted or swapped evidence file must fail closed (note 4).

    A file that VANISHES before the read already maps to the stage's
    error outcome (pinned). What this round closes: a file REPLACED
    between the check and the open (a different inode: the run read a
    different file than it validated) and a file that changes SIZE
    under the read (deleted, truncated or appended mid-read: the read
    returns a prefix that would otherwise parse as a clean, complete
    diff). Both are now a controlled ``_EvidenceMutatedError`` (an
    ``OSError``) mapping to the stage's error outcome — the run never
    treats a partial or swapped read as absent-but-clean evidence.
    """

    def test_mutated_evidence_error_is_an_oserror_with_clear_message(self) -> None:
        # Design pin: the CLI error mapping catches it as an OSError, and
        # the message names the evidence and the reason.
        error = cli._EvidenceMutatedError("x.diff", "the file changed during the read")
        assert isinstance(error, OSError)
        assert "x.diff" in str(error)
        assert "the file changed during the read" in str(error)

    def test_short_read_maps_diff_stage_to_error(self, tmp_path: Any, monkeypatch: Any) -> None:
        # The file on disk contains a clean section FOLLOWED by a
        # secret-like change; a mid-read truncation hands Diff Guard only
        # the clean prefix. Without the size check the run passes clean
        # (truncated-but-clean); with it the stage errors.
        full = clean_diff() + clean_diff("secrets/token.txt")
        diff_path = write_file(tmp_path, "changes.diff", full)
        prefix = clean_diff()

        real_fdopen: Callable[..., Any] = os.fdopen

        class ShortStream:
            def __init__(self, real: Any) -> None:
                self._real = real
                self._served = False

            def read(self, size: int) -> bytes:
                if not self._served:
                    self._served = True
                    return prefix.encode("utf-8")
                return b""

            def fileno(self) -> int:
                return self._real.fileno()

            def close(self) -> None:
                self._real.close()

        def fake_fdopen(fd: int, *args: Any, **kwargs: Any) -> Any:
            real: Any = real_fdopen(fd, *args, **kwargs)
            mode = args[0] if args else kwargs.get("mode", "rb")
            if "r" in mode and "b" in mode:
                return ShortStream(real)
            return real

        monkeypatch.setattr(os, "fdopen", fake_fdopen)
        outcome = cli.run_gate(
            diff_path=diff_path,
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

    def test_swapped_evidence_file_maps_diff_stage_to_error(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        # The path-check sees one regular file; the open lands on a
        # different inode (the file was replaced in between). The run
        # must not silently read the replacement as clean evidence.
        clean = write_file(tmp_path, "changes.diff", clean_diff())
        other = write_file(tmp_path, "other.bin", "x" * 64)
        real_stat = os.stat

        def fake_stat(path: Any, *args: Any, **kwargs: Any) -> Any:
            if os.fspath(path) == clean:
                return real_stat(other, *args, **kwargs)
            return real_stat(path, *args, **kwargs)

        monkeypatch.setattr(os, "stat", fake_stat)
        outcome = cli.run_gate(
            diff_path=clean,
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

    def test_short_read_maps_static_stage_to_error(self, tmp_path: Any, monkeypatch: Any) -> None:
        # The same mutation detection covers every evidence read (the
        # static stage's bounded read), not only the diff. The served
        # prefix is a complete CLEAN ruff document, so without the size
        # check the run passes clean; with it the stage errors.
        clean = clean_diff()
        diff_path = write_file(tmp_path, "d.diff", clean)
        full = "[]\n# trailing bytes the run must not silently lose\n"
        static_path = write_file(tmp_path, "ruff.json", full)
        prefix = "[]"
        real_fdopen: Callable[..., Any] = os.fdopen

        class ShortStream:
            def __init__(self, real: Any) -> None:
                self._real = real
                self._served = False

            def read(self, size: int) -> bytes:
                if not self._served:
                    self._served = True
                    return prefix.encode("utf-8")
                return b""

            def fileno(self) -> int:
                return self._real.fileno()

            def close(self) -> None:
                self._real.close()

        def fake_fdopen(fd: int, *args: Any, **kwargs: Any) -> Any:
            real: Any = real_fdopen(fd, *args, **kwargs)
            mode = args[0] if args else kwargs.get("mode", "rb")
            if "r" in mode and "b" in mode:
                return ShortStream(real)
            return real

        monkeypatch.setattr(os, "fdopen", fake_fdopen)
        outcome = cli.run_gate(
            diff_path=diff_path,
            static_paths=(f"ruff={static_path}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 2
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        stage = document["stage_results"][1]
        assert stage["stage"] == "static_analysis_ruff"
        assert stage["outcome"] == "error"

    def test_regular_unchanged_evidence_still_reads(self, tmp_path: Any) -> None:
        # (pin) The mutation checks must not fire on an ordinary,
        # untouched evidence file: the happy path is unchanged.
        diff_path = write_file(tmp_path, "d.diff", clean_diff())
        data = cli._read_evidence(diff_path, max_bytes=1024 * 1024)
        assert data.decode("utf-8") == clean_diff()

    def test_read_evidence_rejects_directory(self, tmp_path: Any) -> None:
        # (pin) The pre-existing path discipline is unchanged.
        with pytest.raises(OSError):
            cli._read_evidence(str(tmp_path), max_bytes=1024)


# --- note 6: report-write failure containment ----------------------------------


class TestReportWriteFailureContainment:
    """Write failures are controlled; wiring TypeErrors never crash (note 6).

    OSError/ValueError from the write were already controlled (pinned);
    this round contains a ``TypeError`` from the render, the build or
    the write the same way — a fail-closed stop with a stderr
    diagnostic and exit 2, never a traceback — and pins the atomic
    mid-write failure leaving the previous report intact.
    """

    def test_render_type_error_is_contained(
        self, tmp_path: Any, monkeypatch: Any, capsys: Any
    ) -> None:
        def boom(*args: Any, **kwargs: Any) -> None:
            raise TypeError("simulated wiring bug")

        monkeypatch.setattr(cli, "render_verdict", boom)
        outcome = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        captured = capsys.readouterr()
        assert outcome == 2
        assert captured.out == ""
        assert captured.err.startswith("gate: error:")

    def test_build_report_type_error_is_contained(
        self, tmp_path: Any, monkeypatch: Any, capsys: Any
    ) -> None:
        def boom(*args: Any, **kwargs: Any) -> None:
            raise TypeError("simulated wiring bug")

        monkeypatch.setattr(cli, "build_report", boom)
        outcome = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        captured = capsys.readouterr()
        assert outcome == 2
        assert captured.out == ""
        assert captured.err.startswith("gate: error:")

    def test_dump_report_type_error_is_contained(
        self, tmp_path: Any, monkeypatch: Any, capsys: Any
    ) -> None:
        def boom(*args: Any, **kwargs: Any) -> None:
            raise TypeError("simulated wiring bug")

        monkeypatch.setattr(cli, "dump_report", boom)
        outcome = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        captured = capsys.readouterr()
        assert outcome == 2
        assert captured.out == ""
        assert "cannot write report" in captured.err

    def test_mid_write_oserror_leaves_previous_report_intact(
        self, tmp_path: Any, monkeypatch: Any, capsys: Any
    ) -> None:
        # (pin) The atomic write fails closed: the final rename raises
        # OSError; the previous report is untouched, the temporary file
        # is cleaned up, the diagnostic goes to stderr and the exit code
        # is 2 — never a partial or misleading report.
        report_path = tmp_path / "r.json"
        previous = '{"schema_version":"gate-report/1","previous":true}\n'
        report_path.write_text(previous, encoding="utf-8")
        real_replace = os.replace

        def failing_replace(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
            # Round-5 (B3): the atomic rename goes through dir-fds, so the
            # destination may arrive as the bare final name — match both.
            if os.fspath(dst) in (str(report_path), report_path.name):
                raise OSError("simulated disk failure during the atomic rename")
            return real_replace(src, dst, *args, **kwargs)

        monkeypatch.setattr(report.os, "replace", failing_replace)
        outcome = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(report_path),
            now=FIXED_NOW,
            stdout=True,
        )
        captured = capsys.readouterr()
        assert outcome == 2
        assert "cannot write report" in captured.err
        # Round-5 (B2): --stdout prints the decision BEFORE the write, so
        # a failed write cannot silently suppress it (exit stays 2).
        assert "gate: decision=" in captured.out
        assert report_path.read_text(encoding="utf-8") == previous
        assert list(tmp_path.glob(".gate-report-*")) == []


# --- notes 8/9: attestation and signing trust boundaries -----------------------


class TestAttestationTrustBoundaryDocs:
    """Caller attestations are claims, not proof of execution (note 8).

    The strongest honest binding within Session 5 scope is already
    implemented: attestations bind into ``tool_digest`` and the exit
    code is cross-checked against the parsed output. What the docs must
    state — and these pins keep stated — is the exact trust boundary: a
    dishonest caller can fabricate a consistent (version, executable,
    exit code, output) quadruple; genuine execution attestation needs
    Gate to run the tools itself (or signed attestations), which is M1
    and explicitly deferred, not claimed.
    """

    def test_cli_docstring_documents_the_attestation_trust_boundary(self) -> None:
        doc = " ".join((cli.__doc__ or "").split())
        assert "Attestation trust boundary" in doc

    def test_cli_docstring_marks_true_execution_attestation_deferred(self) -> None:
        doc = " ".join((cli.__doc__ or "").split())
        assert "M1" in doc
        assert "deferred" in doc

    def test_static_analysis_docstring_documents_the_trust_boundary(self) -> None:
        doc = static_analysis.__doc__ or ""
        assert "trust boundary" in " ".join(doc.split()).lower()

    def test_attestations_still_bind_into_the_tool_digest(self) -> None:
        # (pin) The strongest honest binding stays in force.
        result = static_analysis.run_static_analysis(
            json.dumps([]),
            tool="ruff",
            tool_version="0.17.7",
            tool_executable="/usr/local/bin/ruff",
        )
        expected = static_analysis.tool_identity_digest(
            "ruff", tool_version="0.17.7", tool_executable="/usr/local/bin/ruff"
        )
        assert result.stage_result.tool_digest == expected

    def test_exit_code_cross_check_still_fails_closed(self) -> None:
        # (pin) The one verification Gate CAN do honestly: an attested
        # exit code that contradicts the parsed output is an error.
        with pytest.raises(static_analysis.StaticAnalysisParseError, match="exit code"):
            static_analysis.run_static_analysis(
                json.dumps([]),
                tool="ruff",
                tool_exit_code=1,
            )


class TestEvidenceDigestTrustModelDocs:
    """An unsigned digest is not a signature (note 9).

    ``RunReport.evidence_digest`` is an unkeyed sha256 over the report's
    own evidence: it detects accidental corruption and self-inconsistent
    tampering of the report document, and nothing else. It proves no
    origin, no author, no identity: anyone who can write the report can
    recompute the digest. Signing is M1 and deferred — the docs must
    say exactly that, and these pins keep them honest.
    """

    def test_report_docstring_states_the_digest_is_not_a_signature(self) -> None:
        doc = " ".join((report.__doc__ or "").split())
        assert "not a signature" in doc
        assert "unkeyed" in doc.lower()

    def test_report_docstring_defers_signing_to_m1(self) -> None:
        doc = " ".join((report.__doc__ or "").split())
        assert "M1" in doc
        assert "deferred" in doc

    def test_tampered_reload_is_still_rejected(self) -> None:
        # (pin) What the digest honestly provides stays in force: a
        # tampered stage outcome does not recompute to the carried
        # digest, so the reload is refused.
        clean = write_clean_report()
        payload = json.loads(report.report_json(clean))
        payload["stage_results"][0]["outcome"] = "passed"
        with pytest.raises(ValueError):
            report.RunReport.model_validate_json(
                json.dumps(payload, sort_keys=True, separators=(",", ":"))
            )


def write_clean_report() -> Any:
    from gate_core.contracts import Finding, StageResult
    from gate_core.verdict import render_verdict

    finding = Finding(
        fingerprint="RUF-X:src/a.py:1",
        severity="low",
        status="new",
        rule_id="RUF-X",
        path="src/a.py",
        line=1,
        message="m",
    )
    stage = StageResult(
        stage="lint",
        required=True,
        outcome="failed",
        stage_config_digest="sha256:" + "a" * 64,
        runtime_config_digest="sha256:" + "a" * 64,
        evidence_hashes=("b" * 64,),
        started=FIXED_NOW,
        ended=FIXED_NOW,
    )
    verdict = render_verdict([stage], ["lint"], {"lint": (finding,)})
    return report.build_report(
        required_stages=("lint",),
        run_id="r",
        verdict=verdict,
        stage_results=[stage],
        findings_by_stage={"lint": (finding,)},
        integrity_events=(),
    )
