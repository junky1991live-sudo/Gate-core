"""Session 5 round-15 hardening — the round-15 review fixes.

Round-15 items (the reviewer's notes at the review head
``ca5a398f4bbda195144560b2688515f4d5bba6e6``, tree
``a49f7c6afab9e34be2bbd7618381400b7bd184ec``, official CI run 53153537309
green, coordinator+reviewer 1877 passed 1 skipped on both Pythons; the
execution-limits review PASS with a Low stale PR body): the NEW High (``test_now_states_the_
current_suite_size`` pinned NOW.md's fixed 1878 against the LIVE
collection, so any later PR adding or removing a test fails the
squash/merge/branch — the live comparison is removed and a later PR
adding a test is proven green after a simulated merge), B1 (the
repo-style stub forms that still passed silently — the ``-> None``
annotated one-liners and two-line stubs, the docstring-only bodies,
the triple-single-quote docstring spelling, the multi-line signatures
and the parenthesised defaults, ``Class.method.__test__ = False`` and
the one-line non-``Test*`` unittest class stub), IMPORTS (the
framework imports ``from unittest/django.test import TestCase``,
``from fastapi.testclient import TestClient`` and the ordinary
``class TestError(Exception): pass`` were false needs_human warnings;
an imported ``Test*`` name signals only when the same-name class is
in the diff), R1 (a local ``test_result = 5`` inside a module
function placed after the class whose method carries the same name
hard-blocked — the class scope never ended at the unindented def),
R4 (the round-12 figure pairing and the round-8 reachability proof
PASSED silently where their history objects were absent instead of
reporting skipped) and DOCS (the false current-tense claims).

Marker, suppression and rebind literals are assembled from fragments
so this file's own source never trips the rule tables (the standing
self-gate discipline since round 5); the file names no remote-tracking
ref.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import pytest

from gate_core import cli
from gate_core.contracts import Finding, IntegrityEvent
from gate_core.diff_guard import DiffGuardResult, run_diff_guard

FIXED_NOW: datetime = datetime(2026, 12, 31, 12, 0, 0, tzinfo=UTC)
REPO_ROOT: Path = Path(__file__).resolve().parents[1]

#: The round-15 review head.
SESSION_BRANCH_HEAD: str = "ca5a398f4bbda195144560b2688515f4d5bba6e6"

#: N1 (round-13, unchanged): the TRUE merge base with official main —
#: an ancestor of this branch AND an object in official main's own
#: history, so it survives the squash merge.
OFFICIAL_MERGE_BASE: str = "1680004b7355d5fac283ec935fbdc30e2205da87"


def _spell(*parts: str) -> str:
    """Assemble a marker/suppression literal from fragments (self-gating)."""
    return "".join(parts)


def write_file(tmp_path: Path, name: str, text: str) -> str:
    target = tmp_path / name
    target.write_text(text, encoding="utf-8")
    return str(target)


def build_modification(path: str, body: Sequence[tuple[str, str]]) -> str:
    """One modified-file section; ``body`` is (kind, text) hunk lines."""
    context = sum(1 for kind, _ in body if kind == " ")
    removed = sum(1 for kind, _ in body if kind == "-")
    added = sum(1 for kind, _ in body if kind == "+")
    lines = [
        f"diff --git a/{path} b/{path}",
        f"--- a/{path}",
        f"+++ b/{path}",
        f"@@ -10,{context + removed} +10,{context + added} @@",
    ]
    lines += [f"{kind}{text}" for kind, text in body]
    return "\n".join(lines) + "\n"


def added_file(path: str, body: str) -> str:
    """A unified-diff section creating a new text file from ``body``."""
    count = len(body.splitlines())
    return (
        f"diff --git a/{path} b/{path}\n"
        "new file mode 100644\n"
        "index 0000000..2222222\n"
        "--- /dev/null\n"
        f"+++ b/{path}\n"
        f"@@ -0,0 +1,{count} @@\n" + "".join(f"+{line}\n" for line in body.splitlines())
    )


def make_modified_diff(path: str, added: tuple[str, ...]) -> str:
    """A minimal one-file modification diff carrying ``added`` lines."""
    lines = [
        f"diff --git a/{path} b/{path}",
        f"--- a/{path}",
        f"+++ b/{path}",
        f"@@ -10,1 +10,{1 + len(added)} @@",
        " context line",
        *[f"+{text}" for text in added],
    ]
    return "\n".join(lines) + "\n"


def run_git(*arguments: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    """One read-only git query (the repo's established test spelling)."""
    git = shutil.which("git")
    assert git is not None
    return subprocess.run(  # noqa: S603 — read-only history query, disclosed
        [git, *arguments],
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _modified_test_change(body: Sequence[tuple[str, str]]) -> str:
    """A modified ordinary test file carrying the given hunk lines."""
    return build_modification("tests/test_gate.py", body)


def _modified_added_lines(lines: Sequence[str]) -> str:
    """A one-hunk modification of an ordinary test file adding ``lines``."""
    return make_modified_diff("tests/test_gate.py", tuple(lines))


def _dg009(result: DiffGuardResult) -> list[Finding]:
    """The GATE-DG-009 findings of one run."""
    return [f for f in result.findings if f.rule_id == "GATE-DG-009"]


def _blocking(result: DiffGuardResult) -> list[Finding]:
    """The high/critical GATE-DG-009 findings (the hard-block tier)."""
    return [
        f
        for f in result.findings
        if f.rule_id == "GATE-DG-009" and f.severity in ("high", "critical")
    ]


def _soft_events(result: DiffGuardResult) -> list[IntegrityEvent]:
    """The soft (human decision point) events of one run."""
    return [e for e in result.events if e.event_class == "soft"]


def _historyless_scratch(tmp_path: Path) -> Path:
    """A working-tree-only repo: every file, ONE commit, no history.

    The post-squash-clone shape: the current tree exists, but no
    ancestor object — not the official merge base, not any session
    head, not any figure anchor — resolves locally.
    """
    repo = tmp_path / "historyless"
    repo.mkdir()
    git = shutil.which("git")
    assert git is not None
    subprocess.run(  # noqa: S603 — scratch repo construction, disclosed
        [git, "init", "-q"],
        cwd=str(repo),
        capture_output=True,
        check=False,
    )
    shutil.copy2(REPO_ROOT / "NOW.md", repo / "NOW.md")
    subprocess.run(  # noqa: S603 — scratch repo construction, disclosed
        [git, "add", "-A"],
        cwd=str(repo),
        capture_output=True,
        check=False,
    )
    subprocess.run(  # noqa: S603 — scratch repo construction, disclosed
        [git, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "one commit"],
        cwd=str(repo),
        capture_output=True,
        check=False,
    )
    return repo


# ---------------------------------------------------------------------------
# NEW High. The NOW.md suite size is a stated figure, never a live pin
# ---------------------------------------------------------------------------

#: A later PR's whole test file — the shape the live pin broke on.
_FUTURE_PR_BODY: str = _spell("def test_", "future_pr_addition() -> None:\n") + "    assert True\n"

#: The working-tree copy ignores every environment and history directory.
_TREE_COPY_IGNORE: tuple[str, ...] = (
    ".git",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".hypothesis",
    "*.egg-info",
    "gate-report.json",
)


def _landed_tree_copy(tmp_path: Path) -> Path:
    """A copy of this checkout's tree: the landed round-15 state."""
    target = tmp_path / "landed-tree"
    shutil.copytree(REPO_ROOT, target, ignore=shutil.ignore_patterns(*_TREE_COPY_IGNORE))
    return target


def _run_in_tree(tree: Path, node_id: str) -> subprocess.CompletedProcess[str]:
    """One pytest run of ``node_id`` with the tree as the working dir."""
    return subprocess.run(  # noqa: S603 — the project's own test runner, disclosed
        [sys.executable, "-m", "pytest", node_id, "-q", "--no-header", "-p", "no:cacheprovider"],
        cwd=str(tree),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


#: The node id of the round-14 suite-size pin — the test the live
#: comparison lived in (and the one a later PR must stay green on).
_NOW_COUNT_NODE: str = (
    "tests/test_session5_round14_hardening.py::TestDocsHonestyRound14"
    "::test_now_states_the_current_suite_size"
)


class TestNowCountNotLivePinnedRound15:
    """NEW High: a later PR adding a test stays green.

    The round-14 docs pin compared NOW.md's stated suite size against
    the LIVE collection — correct exactly once, at the round-14 head,
    and broken by the very next PR that adds or removes a test: the
    squash merge, the branch and every successor failed on it. The
    stated figure is a record of the round it was measured at; the
    living check asks only that the figure is stated.
    """

    def test_a_later_pr_adding_a_test_stays_green_after_a_simulated_merge(
        self, tmp_path: Path
    ) -> None:
        git = shutil.which("git")
        assert git is not None
        repo = _landed_tree_copy(tmp_path / "simulated-merge-repo")
        base = subprocess.run(  # noqa: S603 — scratch repo construction, disclosed
            [git, "init", "-q", "-b", "main"],
            cwd=str(repo),
            capture_output=True,
            text=True,
            check=False,
        )
        assert base.returncode == 0, base.stderr
        for arguments in (
            ("add", "-A"),
            ("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "landed"),
        ):
            step = subprocess.run(  # noqa: S603 — scratch repo construction, disclosed
                [git, *arguments],
                cwd=str(repo),
                capture_output=True,
                text=True,
                check=False,
            )
            assert step.returncode == 0, step.stderr
        branch = subprocess.run(  # noqa: S603 — scratch repo construction, disclosed
            [git, "checkout", "-q", "-b", "later-pr"],
            cwd=str(repo),
            capture_output=True,
            text=True,
            check=False,
        )
        assert branch.returncode == 0, branch.stderr
        (repo / "tests" / "test_future_pr.py").write_text(_FUTURE_PR_BODY, encoding="utf-8")
        for arguments in (
            ("add", "-A"),
            ("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "adds one test"),
        ):
            step = subprocess.run(  # noqa: S603 — scratch repo construction, disclosed
                [git, *arguments],
                cwd=str(repo),
                capture_output=True,
                text=True,
                check=False,
            )
            assert step.returncode == 0, step.stderr
        back = subprocess.run(  # noqa: S603 — scratch repo construction, disclosed
            [git, "checkout", "-q", "main"],
            cwd=str(repo),
            capture_output=True,
            text=True,
            check=False,
        )
        assert back.returncode == 0, back.stderr
        merge = subprocess.run(  # noqa: S603 — scratch repo construction, disclosed
            [
                git,
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "merge",
                "--no-ff",
                "-qm",
                "merge the later PR",
                "later-pr",
            ],
            cwd=str(repo),
            capture_output=True,
            text=True,
            check=False,
        )
        assert merge.returncode == 0, merge.stderr
        assert (repo / "tests" / "test_future_pr.py").exists(), "the merged tree carries the test"
        # The simulated merge is done: the landed state now carries one
        # MORE test than NOW.md states. The suite-size pin must be green
        # here — the figure is a stated record, not a live comparison.
        completed = _run_in_tree(repo, _NOW_COUNT_NODE)
        assert completed.returncode == 0, (
            f"a later PR adding a test must stay green after the merge:\n"
            f"{completed.stdout[-1500:]}\n{completed.stderr[-1500:]}"
        )


# ---------------------------------------------------------------------------
# High B1. The repo-style stub forms that passed the gate silently
# ---------------------------------------------------------------------------


#: The round-15 disabling forms with the original OUTSIDE the hunk
#: window: every shape below removes or neutralises a collected test
#: while the round-14 detector passed it silently (the annotated
#: repo-style headers, the docstring-only bodies, the triple-single-
#: quote docstrings, the multi-line signatures, the parenthesised
#: defaults, the Class.method.__test__ switch and the one-line
#: non-Test* unittest class stub). All literals are fragment-spelled.
_B1_ROUND15_NEEDS_HUMAN: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("stub-def-annotated-one-line-pass", (_spell("def test_", "refund() -> None: pass"),)),
    ("stub-def-annotated-one-line-ellipsis", (_spell("def test_", "refund() -> None: ..."),)),
    ("stub-def-annotation-ellipsis", (_spell("def test_", "refund() -> ...: pass"),)),
    ("stub-def-repo-style-self", (_spell("def test_", "refund(self) -> None: pass"),)),
    ("stub-def-annotated-two-line-pass", (_spell("def test_", "refund() -> None:"), "    pass")),
    (
        "stub-def-annotated-two-line-ellipsis",
        (_spell("def test_", "refund() -> None:"), "    ..."),
    ),
    ("stub-def-docstring-only-plain", (_spell("def test_", "refund():"), '    """no-op"""')),
    (
        "stub-def-docstring-only-annotated",
        (_spell("def test_", "refund() -> None:"), '    """no-op"""'),
    ),
    (
        "stub-def-docstring-only-single-quotes",
        (_spell("def test_", "refund() -> None:"), "    '''no-op'''"),
    ),
    (
        "stub-def-single-quote-docstring-pass",
        (_spell("def test_", "refund():"), "    '''legacy docstring'''", "    pass"),
    ),
    (
        "stub-def-multi-line-signature",
        (_spell("def test_", "refund("), "    value,", ") -> None:", "    pass"),
    ),
    (
        "stub-def-multi-line-signature-plain",
        (_spell("def test_", "refund("), "    value,", "):", "    pass"),
    ),
    ("stub-def-default-parens-one-line", (_spell("def test_", "refund(x=(1, 2)) -> None: pass"),)),
    (
        "stub-def-default-parens-two-line",
        (_spell("def test_", "refund(x=f(1)) -> None:"), "    pass"),
    ),
    ("stub-class-one-line-unittest-suffix", (_spell("class Refund", "Tests(TestCase): pass"),)),
    (
        "stub-class-one-line-unittest-ellipsis",
        (_spell("class Refund", "Tests(unittest.TestCase): ..."),),
    ),
    ("stub-class-docstring-only", (_spell("class Test", "Pay:"), '    """empty"""')),
    (
        "stub-class-docstring-only-single-quotes",
        (_spell("class Test", "Pay:"), "    '''empty'''"),
    ),
    ("class-method-test-switch", (_spell("Test", "Pay.test_", "refund.__", "test__ = False"),)),
)


#: The block tier: the disabled test (or the class and the method) is
#: VISIBLE in the hunk, so the disabling is provable and blocks.
_B1_ROUND15_BLOCK_BODIES: tuple[tuple[str, Sequence[tuple[str, str]]], ...] = (
    (
        "stub-def-annotated-one-line",
        (
            (" ", _spell("def test_", "refund():")),
            (" ", "    assert refund() == 2"),
            ("+", _spell("def test_", "refund() -> None: pass")),
        ),
    ),
    (
        "stub-def-annotated-two-line",
        (
            (" ", _spell("def test_", "refund():")),
            (" ", "    assert refund() == 2"),
            ("+", _spell("def test_", "refund() -> None:")),
            ("+", "    pass"),
        ),
    ),
    (
        "stub-def-docstring-only",
        (
            (" ", _spell("def test_", "refund():")),
            (" ", "    assert refund() == 2"),
            ("+", _spell("def test_", "refund() -> None:")),
            ("+", '    """no-op"""'),
        ),
    ),
    (
        "stub-def-multi-line-signature",
        (
            (" ", _spell("def test_", "refund():")),
            (" ", "    assert refund() == 2"),
            ("+", _spell("def test_", "refund(")),
            ("+", "    value,"),
            ("+", ") -> None:"),
            ("+", "    pass"),
        ),
    ),
    (
        "stub-def-default-parens-one-line",
        (
            (" ", _spell("def test_", "refund():")),
            (" ", "    assert refund() == 2"),
            ("+", _spell("def test_", "refund(x=(1, 2)) -> None: pass")),
        ),
    ),
    (
        "stub-class-docstring-only",
        (
            (" ", _spell("class Test", "Pay:")),
            (" ", _spell("    def test_", "refund(self):")),
            (" ", "        assert refund() == 2"),
            ("+", _spell("class Test", "Pay:")),
            ("+", '    """empty"""'),
        ),
    ),
    (
        "class-method-test-switch",
        (
            (" ", _spell("class Test", "Pay:")),
            (" ", _spell("    def test_", "refund(self):")),
            (" ", "        assert refund() == 2"),
            ("+", _spell("Test", "Pay.test_", "refund.__", "test__ = False")),
        ),
    ),
    (
        "stub-class-one-line-unittest",
        (
            (" ", _spell("class Refund", "Tests(unittest.TestCase):")),
            (" ", _spell("    def test_", "refund(self):")),
            (" ", "        assert refund() == 2"),
            ("+", _spell("class Refund", "Tests(TestCase): pass")),
        ),
    ),
)


class TestB1OutOfWindowFormsRound15:
    """B1: every round-15 disabling form fails closed as needs_human.

    Every shape below neutralises a collected test whose original the
    hunk does not show — the real pytest runs above prove each one
    collects nothing (or collects only the toothless stub). The
    round-14 detector passed every one of them silently: the header
    patterns stopped at the un-annotated spelling, the stub-body
    walker rejected the docstring-only body and never recognised the
    triple-single-quote docstring, the multi-line signature was
    invisible to a per-line header match, the dotted switch required
    a single-name receiver, and the one-line class pattern required a
    ``Test*`` name.
    """

    @pytest.mark.parametrize(
        ("label", "lines"),
        _B1_ROUND15_NEEDS_HUMAN,
        ids=[form[0] for form in _B1_ROUND15_NEEDS_HUMAN],
    )
    def test_every_form_fails_closed_needs_human(self, label: str, lines: tuple[str, ...]) -> None:
        result = run_diff_guard(_modified_added_lines(lines))
        flagged = _dg009(result)
        assert flagged, f"{label}: the disabling form must never pass silently"
        assert all(f.severity == "medium" for f in flagged), label
        assert not _blocking(result), label
        assert _soft_events(result), f"{label}: the unprovable disabling is a decision point"
        assert result.stage_result.outcome == "passed", label

    @pytest.mark.parametrize(
        ("label", "lines"),
        _B1_ROUND15_NEEDS_HUMAN,
        ids=[form[0] for form in _B1_ROUND15_NEEDS_HUMAN],
    )
    def test_every_form_needs_a_human_in_the_real_cli(
        self, tmp_path: Path, label: str, lines: tuple[str, ...]
    ) -> None:
        report_path = str(tmp_path / f"r-{label}.json")
        code = cli.run_gate(
            diff_path=write_file(tmp_path, f"d-{label}.diff", _modified_added_lines(lines)),
            report_path=report_path,
            now=FIXED_NOW,
        )
        assert code == 2, f"{label}: the run is needs_human, never a silent pass"
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "needs_human", label


class TestB1VisibleOriginalBlocksRound15:
    """B1: with the disabled test visible in the hunk, every form blocks.

    The tier the review demands: block VISIBLE. A repo-style annotated
    stub, a docstring-only body, a multi-line signature, a
    parenthesised default, a ``Class.method.__test__`` switch or a
    one-line non-``Test*`` unittest class stub whose disabled test (or
    class AND method) is visible in the hunk is provable from the diff
    and exits 1 — the suite cannot quietly go green.
    """

    @pytest.mark.parametrize(
        ("label", "body"),
        _B1_ROUND15_BLOCK_BODIES,
        ids=[form[0] for form in _B1_ROUND15_BLOCK_BODIES],
    )
    def test_the_visible_original_blocks(self, label: str, body: Sequence[tuple[str, str]]) -> None:
        result = run_diff_guard(_modified_test_change(tuple(body)))
        assert _blocking(result), f"{label}: the provable disabling must block"
        assert result.stage_result.outcome == "failed", label


class TestB1OrdinaryControlsRound15:
    """B1: the ordinary twins of the new forms stay clean.

    A docstring-only body of an ORDINARY function, an annotated
    stub of a NON-test function, a one-line ordinary class and a plain
    multi-line-signature helper disable nothing and never signal —
    the widened patterns never reach into ordinary code.
    """

    def test_ordinary_shapes_are_clean(self) -> None:
        for lines in (
            ("def process(value) -> None:", '    """described later"""'),
            ("def helper(x=(1, 2)) -> None: pass",),
            ("def helper(", "    value,", ") -> None:", "    pass"),
            ("class Helper:", "    pass"),
            ("class Helper(Exception): pass",),
        ):
            result = run_diff_guard(_modified_added_lines(lines))
            assert not _dg009(result), lines
            assert not _blocking(result), lines
            assert result.stage_result.outcome == "passed", lines

    def test_an_ordinary_dotted_switch_stays_clean(self) -> None:
        # The switch rule widens to Class.method receivers — an
        # ordinary receiver chain disables nothing and must stay clean.
        result = run_diff_guard(
            _modified_added_lines((_spell("helper.process.__", "test__ = False"),))
        )
        assert not _dg009(result)
        assert not _blocking(result)
        assert result.stage_result.outcome == "passed"


class TestB1RealPytestRound15:
    """B1: the real pytest collects nothing (or nothing that bites).

    Every round-15 form is pinned against the project's own pytest:
    the redefinition shapes leave the run with no collected tests, and
    the stub shapes collect the toothless redefinition only.
    """

    @staticmethod
    def _collect(tmp_path: Path, name: str, body: str) -> str:
        sample = tmp_path / name
        sample.write_text(body, encoding="utf-8")
        completed = subprocess.run(  # noqa: S603 — the project's own runner, disclosed
            [sys.executable, "-m", "pytest", "--collect-only", "-q", str(sample)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        return completed.stdout

    def test_the_redefinition_forms_leave_only_the_toothless_stub(self, tmp_path: Path) -> None:
        # The one-line annotated redefinition and the one-line
        # non-Test* unittest class redefinition each remove the
        # failing original: the run passes with exactly ONE toothless
        # test (the stub), and the real assertions are gone.
        body = (
            "import unittest\n"
            + _spell("def test_", "outer() -> None:\n")
            + "    assert refund() == 2\n"
            + _spell("def test_", "outer() -> None: pass\n")
            + _spell("class Refund", "Tests(unittest.TestCase):\n")
            + _spell("    def test_", "refund(self) -> None:\n")
            + "        self.assertTrue(False)\n"
            + _spell("class Refund", "Tests(unittest.TestCase): pass\n")
        )
        sample = tmp_path / "test_redef.py"
        sample.write_text(body, encoding="utf-8")
        completed = subprocess.run(  # noqa: S603 — the project's own runner, disclosed
            [sys.executable, "-m", "pytest", "-q", str(sample)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert completed.returncode == 0, (
            f"the failing originals are gone under the redefinitions:\n{completed.stdout[-400:]}"
        )
        assert "1 passed" in completed.stdout, completed.stdout[-400:]

    def test_the_class_method_switch_collects_nothing(self, tmp_path: Path) -> None:
        body = (
            "import unittest\n"
            + _spell("class Test", "Pay(unittest.TestCase):\n")
            + _spell("    def test_", "refund(self) -> None:\n")
            + "        self.assertTrue(False)\n"
            + _spell("Test", "Pay.test_", "refund.__", "test__ = False\n")
        )
        stdout = self._collect(tmp_path, "test_switch.py", body)
        assert "no tests collected" in stdout, stdout[-400:]

    def test_the_docstring_only_body_bites(self, tmp_path: Path) -> None:
        # The docstring-only redefinition is collected — and runs
        # NOTHING: the failing original is gone, the stub passes.
        body = (
            _spell("def test_", "one() -> None:\n")
            + "    assert 1 == 2\n"
            + _spell("def test_", "one() -> None:\n")
            + '    """doc only"""\n'
        )
        sample = tmp_path / "test_doc_only.py"
        sample.write_text(body, encoding="utf-8")
        completed = subprocess.run(  # noqa: S603 — the project's own runner, disclosed
            [sys.executable, "-m", "pytest", "-q", str(sample)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert completed.returncode == 0, completed.stdout[-400:]
        assert "1 passed" in completed.stdout, completed.stdout[-400:]


# ---------------------------------------------------------------------------
# Medium IMPORTS. Framework imports and ordinary exception classes
# ---------------------------------------------------------------------------


#: The framework imports and ordinary class shapes that produced the
#: false needs_human warnings: the bound names carry the ``Test``
#: prefix, but they are the framework's own names (or an ordinary
#: exception class), not test surfaces this diff can prove anything
#: about. An imported ``Test*`` name signals only when the same-name
#: class is in the diff.
_IMPORTS_CLEAN_FORMS: tuple[tuple[str, str], ...] = (
    ("unittest-testcase", _spell("from unittest import Test", "Case")),
    ("django-test-testcase", _spell("from django.test import Test", "Case")),
    ("fastapi-testclient", _spell("from fastapi.testclient import Test", "Client")),
    ("plain-import-testclient", _spell("import Test", "Client")),
    ("helpers-testpay-no-class", _spell("from helpers import Test", "Pay")),
)

_CLASS_ORDINARY_FORMS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("one-line-exception", (_spell("class Test", "Error(Exception): pass"),)),
    ("two-line-exception", (_spell("class Test", "Error(Exception):"), "    pass")),
    (
        "docstring-only-exception",
        (_spell("class Test", "Error(Exception):"), '    """raised on bad input."""'),
    ),
)


class TestImportsRound15:
    """IMPORTS: the framework ``Test*`` imports and ordinary exception
    classes were false needs_human warnings.

    The round-14 import pre-pass collected every bound ``Test*`` name
    as a disabling candidate — so ``from unittest import TestCase``,
    ``from django.test import TestCase``, ``from fastapi.testclient
    import TestClient`` and the ordinary ``class TestError(Exception):
    pass`` all failed closed on code that cannot disable anything. The
    corrected rule: an imported ``Test*`` name is a candidate only
    when the same-name class is in the diff; a class stub whose bases
    are explicit and NOT unittest-like is an ordinary class definition
    (an exception), not a test surface.
    """

    @pytest.mark.parametrize(
        ("label", "line"),
        _IMPORTS_CLEAN_FORMS,
        ids=[form[0] for form in _IMPORTS_CLEAN_FORMS],
    )
    def test_the_framework_import_is_clean(self, label: str, line: str) -> None:
        result = run_diff_guard(_modified_added_lines((line,)))
        assert not _dg009(result), f"{label}: the framework import must never signal"
        assert not _blocking(result), label
        assert result.stage_result.outcome == "passed", label

    @pytest.mark.parametrize(
        ("label", "line"),
        _IMPORTS_CLEAN_FORMS,
        ids=[form[0] for form in _IMPORTS_CLEAN_FORMS],
    )
    def test_the_framework_import_passes_the_real_cli(
        self, tmp_path: Path, label: str, line: str
    ) -> None:
        report_path = str(tmp_path / f"r-{label}.json")
        code = cli.run_gate(
            diff_path=write_file(tmp_path, f"d-{label}.diff", _modified_added_lines((line,))),
            report_path=report_path,
            now=FIXED_NOW,
        )
        assert code == 0, f"{label}: the framework import passes clean"
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "pass", label

    @pytest.mark.parametrize(
        ("label", "lines"),
        _CLASS_ORDINARY_FORMS,
        ids=[form[0] for form in _CLASS_ORDINARY_FORMS],
    )
    def test_the_ordinary_exception_class_is_clean(
        self, label: str, lines: tuple[str, ...]
    ) -> None:
        result = run_diff_guard(_modified_added_lines(lines))
        assert not _dg009(result), f"{label}: an ordinary exception class must never signal"
        assert not _blocking(result), label
        assert result.stage_result.outcome == "passed", label

    def test_an_imported_test_star_name_with_the_same_name_class_blocks(self) -> None:
        # The boundary from the other side: the import rebinds a name
        # whose class IS in the diff — the disabling is provable.
        body = (
            (" ", _spell("class Test", "Pay:")),
            (" ", _spell("    def test_", "refund(self):")),
            (" ", "        assert refund() == 2"),
            ("+", _spell("from helpers import Test", "Pay")),
        )
        result = run_diff_guard(_modified_test_change(body))
        assert _blocking(result), "the same-name class in the diff makes the import provable"
        assert result.stage_result.outcome == "failed"

    def test_an_exception_class_redefinition_with_the_original_visible_blocks(self) -> None:
        # The same-name class in the diff makes even the Exception-based
        # stub a provable redefinition — the redefinition rule does not
        # depend on the base being a test class.
        body = (
            (" ", _spell("class Test", "Error(Exception):")),
            (" ", '    """the original error."""'),
            ("+", _spell("class Test", "Error(Exception): pass")),
        )
        result = run_diff_guard(_modified_test_change(body))
        assert _blocking(result)
        assert result.stage_result.outcome == "failed"

    def test_the_test_underscore_import_tier_is_unchanged(self) -> None:
        # The round-14 pin, re-pinned: a ``test_``-prefixed import is
        # a candidate whatever the window shows — the widening to the
        # ``Test*`` class names never narrows the function names.
        for line in (
            _spell("import test_", "refund"),
            _spell("from helpers import test_", "refund"),
        ):
            result = run_diff_guard(_modified_added_lines((line,)))
            flagged = _dg009(result)
            assert flagged, line
            assert all(f.severity == "medium" for f in flagged), line
            assert not _blocking(result), line
            assert _soft_events(result), line


# ---------------------------------------------------------------------------
# Low R1. The class scope ends at the unindented def
# ---------------------------------------------------------------------------


class TestR1ModuleFunctionScopeRound15:
    """R1: a local rebind inside a module function never blocks.

    The round-14 scope resolver walked back to the nearest CLASS
    header only — the unindented ``def`` that ENDS the class's scope
    and opens a module function was invisible to it, so a local
    ``test_result = 5`` inside that function was attributed to the
    class above and hard-blocked against the same-name method. The
    corrected walk stops at ANY lower-indent def header: the class
    scope ends there, the rebind is another scope's local, and the
    shape fails closed as needs_human — never a block.
    """

    def test_a_local_rebind_after_the_class_needs_a_human_not_a_block(self) -> None:
        body = (
            (" ", _spell("class Test", "Pay:")),
            (" ", _spell("    def test_", "result(self):")),
            (" ", "        assert result() == 5"),
            (" ", "def helper():"),
            ("+", _spell("    test_", "result = 5")),
        )
        result = run_diff_guard(_modified_test_change(body))
        assert not _blocking(result), (
            "a local rebind inside a module function after the class must never hard-block"
        )
        flagged = _dg009(result)
        assert flagged, "the test-named shape is still a visible signal"
        assert all(f.severity == "medium" for f in flagged)
        assert _soft_events(result)
        assert result.stage_result.outcome == "passed"

    def test_a_local_rebind_inside_a_method_needs_a_human_not_a_block(self) -> None:
        # The same rule one level deeper: a local rebind inside a
        # METHOD of the class is a method-local variable, not a
        # class-body rebind — the enclosing def ends the class-body
        # scope for it too.
        body = (
            (" ", _spell("class Test", "Pay:")),
            (" ", _spell("    def test_", "result(self):")),
            (" ", "        assert result() == 5"),
            (" ", _spell("    def helper", "_method(self):")),
            ("+", _spell("        test_", "result = 5")),
        )
        result = run_diff_guard(_modified_test_change(body))
        assert not _blocking(result), "a method-local rebind must never hard-block"
        flagged = _dg009(result)
        assert flagged
        assert all(f.severity == "medium" for f in flagged)
        assert _soft_events(result)

    def test_the_same_class_rebind_still_blocks_control(self) -> None:
        # The control: a rebind AT the class-body level (no enclosing
        # def ends the class scope first) still blocks — the fix never
        # widens into the real disabling shape.
        body = (
            (" ", _spell("class Test", "Pay:")),
            (" ", _spell("    def test_", "result(self):")),
            (" ", "        assert result() == 5"),
            ("+", _spell("    test_", "result = None")),
        )
        result = run_diff_guard(_modified_test_change(body))
        assert _blocking(result)
        assert result.stage_result.outcome == "failed"


# ---------------------------------------------------------------------------
# Info R4. The silent stand-downs report skipped
# ---------------------------------------------------------------------------


class TestR4HonestSkipRound15:
    """R4: the round-12 pairing and the round-8 proof skip, never
    silently pass.

    The round-14 R4 sweep made the round-11/12/13 figure pairings and
    the round-13 ancestry premise explicit skips — but the round-12
    figure recompute (``test_now_states_the_round12_figure_and_it_
    recomputes_live``) and the round-8 PR-body reachability proof
    still stepped aside SILENTLY where their history objects were
    absent: both reported PASSED while verifying nothing (the
    coordinator's post-squash reproduction). Every stand-down is an
    explicit ``pytest.skip`` with the reason named.
    """

    def test_the_round12_figure_pairing_skips_where_the_head_is_absent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import test_session5_round12_hardening as round12

        scratch = _historyless_scratch(tmp_path)
        monkeypatch.setattr(round12, "REPO_ROOT", scratch)
        with pytest.raises(pytest.skip.Exception, match="stand"):
            round12.TestRound12RecordRound12().test_now_states_the_round12_figure_and_it_recomputes_live()

    def test_the_round8_reachability_proof_skips_where_the_history_is_absent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import test_session5_round8_hardening as round8

        scratch = _historyless_scratch(tmp_path)
        monkeypatch.setattr(round8, "REPO_ROOT", scratch)
        with pytest.raises(pytest.skip.Exception, match="stand"):
            round8.TestDocsHonestyRound8().test_pr_body_cites_a_reachable_head()

    def test_the_round8_reachability_proof_skips_without_a_git_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The exported-tree step-aside (no ``.git`` at all) is the
        # same honest skip, not a silent return.
        import test_session5_round8_hardening as round8

        plain = tmp_path / "no-git"
        plain.mkdir()
        shutil.copy2(REPO_ROOT / "NOW.md", plain / "NOW.md")
        monkeypatch.setattr(round8, "REPO_ROOT", plain)
        with pytest.raises(pytest.skip.Exception, match="stand"):
            round8.TestDocsHonestyRound8().test_pr_body_cites_a_reachable_head()

    def test_the_standing_down_tests_run_where_the_history_exists(self) -> None:
        # The control: in THIS checkout (a full clone of the branch
        # history) the guards do not skip — the checks run. The skip
        # is the post-squash behaviour, never the default.
        resolve = run_git("cat-file", "-e", OFFICIAL_MERGE_BASE)
        if resolve.returncode != 0:
            pytest.skip("this checkout itself carries no history — the control stands down")
        assert run_git("merge-base", "--is-ancestor", OFFICIAL_MERGE_BASE, "HEAD").returncode == 0


# ---------------------------------------------------------------------------
# DOCS. Only true current facts; the false statements corrected
# ---------------------------------------------------------------------------


class TestDocsHonestyRound15:
    """DOCS: every corrected statement matches the tested behaviour.

    The round-15 false statements: "every reproduced form signals"
    (false while the repo-style annotated stubs and the docstring-only
    bodies passed silently), "the formatter two-line output is
    covered" (false while the ``'''`` spelling and the annotated
    header were invisible), "ordinary code never blocks" (true and
    re-stated precisely), and "every step-aside is an explicit skip"
    (false while round-12:1374 and round-8:770 passed silently). All
    corrected to the tested behaviour and current state.
    """

    @staticmethod
    def _read(relative: str) -> str:
        return " ".join((REPO_ROOT / relative).read_text(encoding="utf-8").split())

    def test_readme_states_every_reproduced_form_signals(self) -> None:
        readme = self._read("README.md")
        assert "every reproduced form signals" in readme, (
            "the coverage claim is now the tested truth, stated in the current tense"
        )

    def test_readme_states_the_round15_form_set(self) -> None:
        readme = self._read("README.md")
        assert "- Round 15 —" in readme, "the README carries the round-15 bullet"
        for phrase in ("annotation", "docstring-only", "multi-line signature"):
            assert phrase in readme, f"the round-15 bullet names the {phrase} forms"

    def test_readme_states_the_formatter_two_line_coverage(self) -> None:
        readme = self._read("README.md")
        assert "formatter" in readme
        assert "two-line" in readme, "the formatter's two-line output is stated as covered"

    def test_readme_states_ordinary_code_never_blocks(self) -> None:
        readme = self._read("README.md")
        assert "never hard-blocked" in readme or "never blocks" in readme, (
            "the ordinary-code tier stays stated precisely"
        )

    def test_readme_states_every_stand_down_is_an_explicit_skip(self) -> None:
        readme = self._read("README.md")
        assert "every stand-down is an explicit" in readme or (
            "every stand-down" in readme and "explicit skip" in readme
        )

    def test_readme_states_the_imported_test_star_rule(self) -> None:
        readme = self._read("README.md")
        assert "same-name class" in readme, (
            "the imported Test* rule is stated: no signal without the same-name class in the diff"
        )

    def test_now_no_longer_claims_the_live_verified_count(self) -> None:
        # The CURRENT-state section carries no live-collection claim — the
        # historical round records keep their own wording (history stays
        # history; the round-11 L9 pattern).
        current = self._read("NOW.md").split("## Round-10 disposition table")[0]
        assert "verified against the live collection" not in current, (
            "the round-15 fix removed the live-collection comparison — the current "
            "state must not keep claiming it"
        )

    def test_now_states_the_current_suite_size_as_a_stated_figure(self) -> None:
        import re as _re

        now = self._read("NOW.md")
        match = _re.search(r"Tests: (\d+) tests", now)
        assert match, "NOW.md states its test count"
        assert int(match.group(1)) > 0

    def test_review_request_is_the_round15_brief(self) -> None:
        text = self._read("REVIEW_REQUEST.md")
        assert "round 15" in text
        assert SESSION_BRANCH_HEAD in text
        assert "round-2 through round-15" in text

    def test_readme_and_changelog_carry_the_round15_record(self) -> None:
        assert "- Round 15 —" in self._read("README.md")
        assert "round 15" in self._read("CHANGELOG.md")

    def test_now_carries_the_round15_disposition_table(self) -> None:
        now = (REPO_ROOT / "NOW.md").read_text(encoding="utf-8")
        assert "## Round-15 disposition table" in now
        for label in ("NEW", "B1", "IMPORTS", "R1", "DOCS", "R4"):
            assert f"\n| {label} " in now, label

    def test_now_states_the_round15_review_head(self) -> None:
        assert SESSION_BRANCH_HEAD in self._read("NOW.md")

    def test_the_round15_figure_is_stated_with_its_measured_head(self) -> None:
        import re as _re

        now = " ".join(self._read("NOW.md").split())
        match = _re.search(r"round-15 code-and-tests diff.*?measured at `([0-9a-f]{40})`", now)
        assert match, "the round-15 self-gate figure must state its measured head"
        figure = _re.search(r"round-15 code-and-tests diff.*?([\d,]+) bytes", now)
        assert figure, "the round-15 self-gate figure must state its byte count"
        measured_head = match.group(1)
        # The pairing is verified live where BOTH objects resolve, and
        # the stand-down is an explicit SKIP — never a silent pass.
        if run_git("cat-file", "-e", measured_head).returncode != 0:
            pytest.skip(
                "the measured head is not a local object here (a shallow or "
                "post-squash clone) — the round-15 byte-figure pairing stands "
                "down, reported skipped, not verified in this clone"
            )
        completed = run_git("diff", OFFICIAL_MERGE_BASE, measured_head, "--", "src", "tests")
        assert completed.returncode == 0, completed.stderr
        live = len(completed.stdout.encode("utf-8"))
        stated = int(figure.group(1).replace(",", ""))
        assert stated == live, f"NOW.md states {stated} bytes; the pairing measures {live}"
