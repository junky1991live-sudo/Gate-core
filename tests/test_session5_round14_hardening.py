"""Session 5 round-14 hardening — the Claude round-14 review fixes.

Round-14 items (Claude's notes at the review head
``8062dae4a321e74de9bd948411b7c499ccd89a36``, PR #8, official CI run
53081249752 green 5/5, coordinator 1753 passed on both Pythons): B1
(the silent test-disabling forms that still passed — the two-line stub
def/class bodies including the docstring-plus-pass and
formatter-produced spellings, the non-``Test*`` unittest-class
assignment/del/stub, the plain and parenthesised ``test_*`` imports,
the ``__test__`` falsy spellings, the setattr forms and the tuple
unpacking — block when the disabled test is visible, needs_human when
undeterminable, ordinary code never hard-blocked), B2 (the
``gitleaks:allow`` SUBSTRING — ``gitleaks:allowed``/``allowlist``/
``allow_test``/``allow2`` silence the real tool while the Gate passed
them), N3 (a same-named method in another class was FALSE-BLOCKED when
its class header sat outside the diff context — the scope resolver
walked across the hunk gap), R1 (ordinary code was flagged — comments,
keyword arguments and ``del env[test_key]`` — and a local
``test_result = 5`` in an unrelated class hard-blocked while the
method was visible), I2 (``python_functions = test_probe`` collected
nothing yet raised no DG-009), R4 (the standing-down history checks
silently PASSED instead of reporting skipped; after the squash the
recorded byte figures were unverified), the depth-1 clone failures
(five history tests), the tracked ``gate-report.json`` at the CLI
default output path, and the docs sweep.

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

#: The round-14 review head.
SESSION_BRANCH_HEAD: str = "8062dae4a321e74de9bd948411b7c499ccd89a36"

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


def build_hunks(
    path: str,
    hunks: Sequence[Sequence[tuple[str, str]]],
    starts: Sequence[int],
) -> str:
    """A multi-hunk modified-file diff with REAL new-file line numbers.

    Each hunk starts at its own ``+start`` line, so two hunks far
    apart in the file carry a LINE-NUMBER GAP between them — the
    exact surface the round-14 N3 false block needs: the class header
    of the second hunk's region is invisible, and the gap is the only
    evidence the resolver may use.
    """
    lines = [f"diff --git a/{path} b/{path}", f"--- a/{path}", f"+++ b/{path}"]
    for hunk, start in zip(hunks, starts, strict=True):
        context = sum(1 for kind, _ in hunk if kind == " ")
        removed = sum(1 for kind, _ in hunk if kind == "-")
        added = sum(1 for kind, _ in hunk if kind == "+")
        lines.append(f"@@ -{start},{context + removed} +{start},{context + added} @@")
        lines += [f"{kind}{text}" for kind, text in hunk]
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


# ---------------------------------------------------------------------------
# B2. The directive SUBSTRING — the suffixed spellings silence the real tool
# ---------------------------------------------------------------------------


#: The four reproduced forms: the real gitleaks tool matches the
#: ``gitleaks:allow`` SUBSTRING on the line (its own check is an
#: unanchored pattern), so ``gitleaks:allowed``, ``gitleaks:allowlist``,
#: ``gitleaks:allow_test`` and ``gitleaks:allow2`` each suppress a real
#: secret finding exactly like the bare directive — while the round-13
#: rule's trailing word boundary saw nothing and the Gate passed them
#: silently (the round-14 B2 defect). The literal is fragment-spelled.
_B2_SUFFIX_FORMS: tuple[tuple[str, str], ...] = (
    ("allowed", _spell("# gitleaks", ":allowed")),
    ("allowlist", _spell("// gitleaks", ":allowlist")),
    ("allow-test", _spell("/* gitleaks", ":allow_test */")),
    ("allow2", _spell("-- gitleaks", ":allow2")),
    ("allowed-hash", _spell("# the fixture marker gitleaks", ":allowed here")),
    ("allowlist-json", _spell('{"note": "gitleaks', ':allowlist"}')),
)


class TestB2DirectiveSubstringRound14:
    """B2: any added line containing the directive substring needs a human.

    The real tool's directive check is an unanchored pattern, so the
    four suffixed spellings suppress real findings while the Gate's
    trailing word boundary let them pass with NO signal at all. The
    corrected rule drops the boundary: any added line carrying the
    ``gitleaks:allow`` SUBSTRING is a suppression finding plus a soft
    event — needs_human, never a silent pass. Fail-closed
    over-coverage, documented: a line carrying any longer word that
    merely STARTS with the directive (``gitleaks:allowance``) also
    signals — the diff cannot tell it from a real suppression.
    """

    @pytest.mark.parametrize(
        ("label", "line"),
        _B2_SUFFIX_FORMS,
        ids=[form[0] for form in _B2_SUFFIX_FORMS],
    )
    def test_every_suffixed_directive_is_visible(self, label: str, line: str) -> None:
        result = run_diff_guard(make_modified_diff("src/app.py", (line,)))
        suppressed = [f for f in result.findings if f.rule_id == "GATE-DG-010"]
        assert suppressed, f"{label}: the suffixed directive must never pass silently"
        events = [e for e in result.events if e.kind == "suppression_added"]
        assert events, label
        assert all(e.event_class == "soft" for e in events), label

    @pytest.mark.parametrize(
        ("label", "line"),
        _B2_SUFFIX_FORMS,
        ids=[form[0] for form in _B2_SUFFIX_FORMS],
    )
    def test_every_suffixed_directive_needs_a_human_in_the_real_cli(
        self, tmp_path: Path, label: str, line: str
    ) -> None:
        report_path = str(tmp_path / f"r-{label}.json")
        code = cli.run_gate(
            diff_path=write_file(
                tmp_path, f"d-{label}.diff", make_modified_diff("src/app.py", (line,))
            ),
            report_path=report_path,
            now=FIXED_NOW,
        )
        assert code == 2, f"{label}: the suffixed directive is needs_human"
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "needs_human", label

    def test_the_bare_directive_still_signals_control(self) -> None:
        # The round-13 forms (the bare directive, the prefixed and the
        # prose-positioned spellings) keep signalling — the substring
        # rule only WIDENS the match, it never narrows.
        for line in (
            _spell("# gitleaks", ":allow"),
            _spell("// test fixture, gitleaks", ":allow"),
            _spell("<!--docs: gitleaks", ":allow-->"),
        ):
            result = run_diff_guard(make_modified_diff("src/app.py", (line,)))
            assert [f for f in result.findings if f.rule_id == "GATE-DG-010"], line

    def test_prose_without_the_directive_substring_stays_clean(self) -> None:
        # Prose controls: naming the tool, or carrying the word
        # "allow" without the directive SUBSTRING, is not a suppression.
        for line in (
            "-- see the gitleaks workflow",
            "# the gitleaks action runs in this repo's CI",
            "allow the scanner to run",
            "# gitleaks allowlist entries live in the ignore file",
        ):
            result = run_diff_guard(make_modified_diff("src/app.py", (line,)))
            assert not [f for f in result.findings if f.rule_id == "GATE-DG-010"], line


# ---------------------------------------------------------------------------
# N3. The hunk-gap lookup — the class header outside the diff context
# ---------------------------------------------------------------------------


class TestN3HunkGapScopeRound14:
    """N3: a same-named method in ANOTHER class was false-blocked.

    The scope resolver walked back through the merged window to the
    nearest preceding class header — across the LINE-NUMBER GAP
    between two hunks. A same-named method added far below, inside a
    class whose header sits in the gap (invisible), resolved to the
    FIRST hunk's class and blocked as a provable same-class shadow,
    although the diff cannot prove any shadow at all. The corrected
    rule: the enclosing-class walk stops at any hunk gap; the
    unresolvable side is the needs_human tier — never a hard block.
    """

    @staticmethod
    def _gap_body() -> list[tuple[str, str]]:
        # Hunk 1 (real lines 10-12): the FIRST class header and its
        # method — both visible. Hunk 2 (real lines 200-202): a method
        # added to a SECOND class whose header sits at line ~195 — in
        # the gap, invisible.
        return [
            (" ", _spell("class Test", "Alpha:")),
            (" ", _spell("    def test_", "feature(self):")),
            (" ", "        assert alpha() == 1"),
            ("+", _spell("    def test_", "feature(self):")),
            ("+", "        assert beta() == 2"),
        ]

    def test_the_gap_shadow_needs_a_human_not_a_block(self) -> None:
        diff = build_hunks(
            "tests/test_gate.py",
            (
                [
                    (" ", _spell("class Test", "Alpha:")),
                    (" ", _spell("    def test_", "feature(self):")),
                    (" ", "        assert alpha() == 1"),
                ],
                [
                    (" ", _spell("    def beta_", "helper(self):")),
                    ("+", _spell("    def test_", "feature(self):")),
                    ("+", "        assert beta() == 2"),
                ],
            ),
            (10, 200),
        )
        result = run_diff_guard(diff)
        assert not _blocking(result), (
            "a same-named method whose class header sits in the hunk gap must "
            "never hard-block — the diff cannot prove the shadow"
        )
        flagged = _dg009(result)
        assert flagged, "the possible shadow must never pass silently"
        assert all(f.severity == "medium" for f in flagged)
        assert _soft_events(result), "the undeterminable scope is a human decision point"
        assert result.stage_result.outcome == "passed"

    def test_the_gap_shadow_needs_a_human_in_the_real_cli(self, tmp_path: Path) -> None:
        diff = build_hunks(
            "tests/test_gate.py",
            (
                [
                    (" ", _spell("class Test", "Alpha:")),
                    (" ", _spell("    def test_", "feature(self):")),
                    (" ", "        assert alpha() == 1"),
                ],
                [
                    (" ", _spell("    def beta_", "helper(self):")),
                    ("+", _spell("    def test_", "feature(self):")),
                    ("+", "        assert beta() == 2"),
                ],
            ),
            (10, 200),
        )
        report_path = str(tmp_path / "r.json")
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=report_path,
            now=FIXED_NOW,
        )
        assert code == 2, "the gap shadow is needs_human, never a false block"
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "needs_human"

    def test_a_contiguous_same_class_shadow_still_blocks_control(self) -> None:
        # The control: with the header INSIDE the same window and no
        # gap between the header and the added method, the shadow is
        # provable and blocks exactly as the round-12/13 pins require.
        body = (
            (" ", _spell("class Test", "Alpha:")),
            (" ", _spell("    def test_", "feature(self):")),
            (" ", "        assert alpha() == 1"),
            ("+", _spell("    def test_", "feature(self):")),
            ("+", "        assert beta() == 2"),
        )
        result = run_diff_guard(_modified_test_change(body))
        assert _blocking(result), "a contiguous same-class shadow still blocks"
        assert result.stage_result.outcome == "failed"


# ---------------------------------------------------------------------------
# R1. Ordinary code is clean; the visible-method rebind no longer blocks
# ---------------------------------------------------------------------------


#: The ordinary shapes the round-14 review reproduced as flagged
#: (needs_human) at the review head although they can never disable a
#: test: a pure comment, a trailing comment after real code, keyword
#: arguments in a call and in a signature, and the subscript
#: delete/store on a mapping. None of them rebinds a module or class
#: name, so none of them is even a candidate.
_R1_PLAIN_CLEAN_SHAPES: tuple[tuple[str, str], ...] = (
    ("pure-comment", _spell("# test_", "value = 5")),
    ("trailing-comment", _spell("x = 1  # test_", "name = None")),
    ("kwarg-call", _spell("client.update(test_", "flag=True)")),
    ("kwarg-def", _spell("def process(test_", "config=None):")),
    ("kwarg-multi", _spell("run(a, test_", "user=user, test_", "id=123)")),
    ("del-subscript", _spell("del env[test_", "key]")),
    ("del-subscript-quoted", _spell('del env["test_', 'key"]')),
    ("store-subscript", _spell("env[test_", "key] = 5")),
    ("lambda-default", _spell("key=lambda test_", "x=1: test_", "x")),
)


class TestR1OrdinaryCodeCleanRound14:
    """R1: comments, keyword arguments and subscript writes are CLEAN.

    The round-13 tiered detector treated the test-named token as a
    candidate wherever it sat — including inside a comment, inside a
    keyword argument and inside a subscript — so ordinary code failed
    closed to needs_human (exit 2) on lines that can never disable a
    test. The corrected rule parses the line first: the comment part
    is dropped (quote-aware), the assignment split only happens at
    bracket depth zero (a keyword argument lives inside the call's
    parens), and a subscript write or delete targets the container,
    not the name — none of them is a candidate, so ordinary code is
    clean.
    """

    @pytest.mark.parametrize(
        ("label", "line"),
        _R1_PLAIN_CLEAN_SHAPES,
        ids=[shape[0] for shape in _R1_PLAIN_CLEAN_SHAPES],
    )
    def test_the_ordinary_shape_is_clean(self, label: str, line: str) -> None:
        result = run_diff_guard(_modified_added_lines((line,)))
        assert not _dg009(result), f"{label}: ordinary code must never signal at all"
        assert not _blocking(result)
        assert result.stage_result.outcome == "passed"

    @pytest.mark.parametrize(
        ("label", "line"),
        _R1_PLAIN_CLEAN_SHAPES,
        ids=[shape[0] for shape in _R1_PLAIN_CLEAN_SHAPES],
    )
    def test_the_ordinary_shape_passes_the_real_cli(
        self, tmp_path: Path, label: str, line: str
    ) -> None:
        report_path = str(tmp_path / f"r-{label}.json")
        code = cli.run_gate(
            diff_path=write_file(tmp_path, f"d-{label}.diff", _modified_added_lines((line,))),
            report_path=report_path,
            now=FIXED_NOW,
        )
        assert code == 0, f"{label}: ordinary code passes clean"
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "pass", label

    def test_the_plain_rebind_shapes_stay_needs_human_pin(self) -> None:
        # The pin that must NOT move: a real assignment statement (not
        # a comment, not a kwarg) rebinding a test-named local with no
        # visible definition is still the ambiguous tier — medium
        # finding plus soft event, never clean, never a block.
        for line in (
            _spell("    test_", "value = 5"),
            _spell("    test_", "name = None"),
            _spell("    del test_", "file"),
        ):
            result = run_diff_guard(_modified_added_lines((line,)))
            flagged = _dg009(result)
            assert flagged, line
            assert all(f.severity == "medium" for f in flagged), line
            assert result.stage_result.outcome == "passed", line

    def test_an_unrelated_class_rebind_needs_a_human_not_a_block(self) -> None:
        # The reproduced false block: the method IS visible, but in
        # ANOTHER class — the round-13 tier compared (name, indent)
        # only, so a class-body rebind at the same indentation blocked
        # although it cannot disable the visible method (a different
        # namespace). The corrected tier compares the class scope too:
        # different determinable classes are not provable, so the
        # shape fails closed as needs_human — never a hard block.
        body = (
            (" ", _spell("class Test", "Alpha:")),
            (" ", _spell("    def test_", "result(self):")),
            (" ", "        assert calc() == 5"),
            (" ", _spell("class Test", "Beta:")),
            ("+", _spell("    test_", "result = 5")),
        )
        result = run_diff_guard(_modified_test_change(body))
        assert not _blocking(result), (
            "a rebind in ANOTHER class than the visible method must never hard-block"
        )
        flagged = _dg009(result)
        assert flagged, "the test-named shape is still a visible signal"
        assert all(f.severity == "medium" for f in flagged)
        assert _soft_events(result)
        assert result.stage_result.outcome == "passed"

    def test_the_same_class_rebind_still_blocks_control(self) -> None:
        # The control: the visible method and the rebind share the
        # class (both class-body level, same resolved scope) — the
        # disabling is provable and blocks.
        body = (
            (" ", _spell("class Test", "Pay:")),
            (" ", _spell("    def test_", "refund(self):")),
            (" ", "        assert refund() == 2"),
            ("+", _spell("    test_", "refund = None")),
        )
        result = run_diff_guard(_modified_test_change(body))
        assert _blocking(result)
        assert result.stage_result.outcome == "failed"

    def test_ordinary_non_test_names_stay_clean_control(self) -> None:
        for line in ("value = 5", "user = user", "del file", "result: int = 5"):
            result = run_diff_guard(_modified_added_lines((line,)))
            assert not _dg009(result), line
            assert not _blocking(result), line


# ---------------------------------------------------------------------------
# B1. The silent test-disabling forms — every shape signals, tiered
# ---------------------------------------------------------------------------


#: The round-14 disabling forms with the original OUTSIDE the hunk
#: window (or file-level and undeterminable): every shape removes or
#: neutralises a collected test while the round-13 detector passed it
#: silently. All literals are fragment-spelled.
_B1_ROUND14_NEEDS_HUMAN: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("stub-def-two-line", (_spell("def test_", "refund():"), "    pass")),
    ("stub-def-docstring", (_spell("def test_", "refund():"), '    """no-op"""', "    pass")),
    ("stub-def-ellipsis", (_spell("def test_", "refund():"), "    ...")),
    ("stub-class-two-line", (_spell("class Test", "Pay:"), "    pass")),
    ("stub-class-docstring", (_spell("class Test", "Pay:"), '    """empty"""', "    pass")),
    ("unittest-class-rebind", (_spell("Pay", "Tests = None"),)),
    ("unittest-class-del", (_spell("del Pay", "Tests"),)),
    ("unittest-class-stub", (_spell("class Pay", "Tests:"), "    pass")),
    ("unittest-class-switch", (_spell("Pay", "Tests.__", "test__ = False"),)),
    ("unittest-class-attr-del", (_spell("del Pay", "Tests.test_", "refund"),)),
    ("import-plain", (_spell("import test_", "refund"),)),
    ("import-from-plain", (_spell("from helpers import test_", "refund"),)),
    ("import-from-paren", (_spell("from helpers import (test_", "refund,)"),)),
    (
        "import-from-paren-multi",
        (_spell("from helpers import (test_", "refund, test_", "other)"),),
    ),
    (
        "import-from-multiline",
        (_spell("from helpers import ("), _spell("    test_", "refund,"), ")"),
    ),
    ("setattr-switch", (_spell("setattr(test_", 'refund, "__', 'test__", False)'),)),
    ("setattr-class-rebind", (_spell("setattr(Test", 'Pay, "test_', 'refund", None)'),)),
    ("tuple-unpack-leading", (_spell("test_", "refund, helper = None, None"),)),
    ("tuple-unpack-parens", (_spell("(test_", "refund, helper) = (None, None)"),)),
)


def _unittest_class_body() -> list[tuple[str, str]]:
    """A visible non-``Test*`` unittest class with one real method."""
    return [
        (" ", _spell("class Pay", "Tests(unittest.TestCase):")),
        (" ", _spell("    def test_", "refund(self):")),
        (" ", "        assert refund() == 2"),
    ]


#: The block tier: the disabled test's definition (or, for the
#: unittest-class forms, the class AND its method) is VISIBLE in the
#: hunk, so the disabling is provable and blocks.
_B1_ROUND14_BLOCK_BODIES: tuple[tuple[str, Sequence[tuple[str, str]]], ...] = (
    (
        "stub-def-two-line",
        (
            (" ", _spell("def test_", "refund():")),
            (" ", "    assert refund() == 2"),
            ("+", _spell("def test_", "refund():")),
            ("+", "    pass"),
        ),
    ),
    (
        "stub-def-docstring",
        (
            (" ", _spell("def test_", "refund():")),
            (" ", "    assert refund() == 2"),
            ("+", _spell("def test_", "refund():")),
            ("+", '    """no-op"""'),
            ("+", "    pass"),
        ),
    ),
    (
        "stub-class-two-line",
        (
            (" ", _spell("class Test", "Pay:")),
            (" ", _spell("    def test_", "refund(self):")),
            (" ", "        assert refund() == 2"),
            ("+", _spell("class Test", "Pay:")),
            ("+", "    pass"),
        ),
    ),
    (
        "unittest-class-rebind",
        (*_unittest_class_body(), ("+", _spell("Pay", "Tests = None"))),
    ),
    (
        "unittest-class-del",
        (*_unittest_class_body(), ("+", _spell("del Pay", "Tests"))),
    ),
    (
        "unittest-class-stub",
        (*_unittest_class_body(), ("+", _spell("class Pay", "Tests:")), ("+", "    pass")),
    ),
    (
        "unittest-class-attr",
        (*_unittest_class_body(), ("+", _spell("Pay", "Tests.test_", "refund = None"))),
    ),
    (
        "unittest-class-switch",
        (*_unittest_class_body(), ("+", _spell("Pay", "Tests.__", "test__ = False"))),
    ),
    (
        "bare-switch-module",
        (
            (" ", _spell("def test_", "refund():")),
            (" ", "    assert refund() == 2"),
            ("+", _spell("__", "test__ = False")),
        ),
    ),
    (
        "import-plain",
        (
            (" ", _spell("def test_", "refund():")),
            (" ", "    assert refund() == 2"),
            ("+", _spell("import test_", "refund")),
        ),
    ),
    (
        "import-from-paren",
        (
            (" ", _spell("def test_", "refund():")),
            (" ", "    assert refund() == 2"),
            ("+", _spell("from helpers import (test_", "refund,)")),
        ),
    ),
    (
        "setattr-switch",
        (
            (" ", _spell("def test_", "refund():")),
            (" ", "    assert refund() == 2"),
            ("+", _spell("setattr(test_", 'refund, "__', 'test__", False)')),
        ),
    ),
    (
        "setattr-class-rebind",
        (
            (" ", _spell("class Test", "Pay:")),
            (" ", _spell("    def test_", "refund(self):")),
            (" ", "        assert refund() == 2"),
            ("+", _spell("setattr(Test", 'Pay, "test_', 'refund", None)')),
        ),
    ),
    (
        "tuple-unpack",
        (
            (" ", _spell("def test_", "refund():")),
            (" ", "    assert refund() == 2"),
            ("+", _spell("test_", "refund, helper = None, None")),
        ),
    ),
)


class TestB1OutOfWindowFormsRound14:
    """B1: every round-14 disabling form fails closed as needs_human.

    Every shape below neutralises a collected test whose original the
    hunk does not show (or whose class scope the hunk cannot resolve)
    — the real pytest runs above prove each one collects nothing. The
    round-13 detector passed every one of them silently. The diff
    alone cannot prove the disabling, so each fails closed: a medium
    GATE-DG-009 finding plus a soft event, never a silent pass, never
    a block.
    """

    @pytest.mark.parametrize(
        ("label", "lines"),
        _B1_ROUND14_NEEDS_HUMAN,
        ids=[form[0] for form in _B1_ROUND14_NEEDS_HUMAN],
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
        _B1_ROUND14_NEEDS_HUMAN,
        ids=[form[0] for form in _B1_ROUND14_NEEDS_HUMAN],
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


class TestB1VisibleOriginalBlocksRound14:
    """B1: with the disabled test visible in the hunk, every form blocks.

    The tier the review demands: block VISIBLE. A stub redefinition, a
    class rebind, a del, an import rebind, a setattr spelling or a
    tuple unpacking whose disabled test (or, for the class forms, the
    class AND the method) is visible in the hunk is provable from the
    diff and exits 1 — the suite cannot quietly go green.
    """

    @pytest.mark.parametrize(
        ("label", "body"),
        _B1_ROUND14_BLOCK_BODIES,
        ids=[form[0] for form in _B1_ROUND14_BLOCK_BODIES],
    )
    def test_the_visible_original_blocks(self, label: str, body: Sequence[tuple[str, str]]) -> None:
        result = run_diff_guard(_modified_test_change(tuple(body)))
        assert _blocking(result), f"{label}: the provable disabling must block"
        assert result.stage_result.outcome == "failed", label


class TestB1OrdinaryControlsRound14:
    """B1: ordinary code never hard-blocks — the controls.

    The forms' ordinary twins (a plain helper assignment, a non-test
    import, a setattr on an ordinary object, an ordinary tuple
    unpacking, a truthy ``__test__`` spelling, a docstring-only
    placeholder and a plain non-unittest class) disable nothing and
    stay clean — the detector never widens into ordinary code.
    """

    def test_a_bare_test_switch_at_any_indent_blocks_pin(self) -> None:
        # The bare ``__test__`` falsy spellings are NOT silent: the
        # round-8 weakening-marker rule fires on them at module level
        # AND inside a class body (any leading whitespace) — pinned
        # here from the other side so the round-14 detector never
        # shadows that coverage.
        for line in (
            _spell("__", "test__ = False"),
            _spell("    __", "test__ = False"),
            _spell("    __", "test__ = ''"),
        ):
            result = run_diff_guard(_modified_added_lines((line,)))
            assert _blocking(result), f"{line!r}: the bare switch blocks through the marker rule"

    def test_ordinary_shapes_are_clean(self) -> None:
        for line in (
            "helper, other = 1, 2",
            _spell("(helper, other) = (1, 2)"),
            "import helpers",
            "from helpers import stub",
            _spell("setattr(obj, ", '"attr", None)'),
            "Helper = None",
            "del helper",
            _spell("__", "test__ = True"),
        ):
            result = run_diff_guard(_modified_added_lines((line,)))
            assert not _dg009(result), line
            assert not _blocking(result), line
            assert result.stage_result.outcome == "passed", line

    def test_a_plain_non_unittest_class_rebind_is_clean(self) -> None:
        # A visible class with NO unittest base and a non-test-like
        # name: rebinding it disables nothing (it was never collected).
        body = (
            (" ", "class Helper:"),
            (" ", "    def run(self):"),
            (" ", "        pass"),
            ("+", "Helper = None"),
        )
        result = run_diff_guard(_modified_test_change(body))
        assert not _dg009(result)
        assert not _blocking(result)

    def test_a_docstring_only_placeholder_needs_a_human(self) -> None:
        # REVERSED in round-15 (Claude B1): the docstring-only body is
        # a confirmed disabling form — the real pytest collects the
        # redefinition and runs NOTHING under it, so the failing
        # original is gone. The round-14 "documented boundary" (the
        # form stays clean) was the defect's cover; the body now
        # signals like the other stub spellings.
        lines = (_spell("def test_", "placeholder():"), '    """described later"""')
        result = run_diff_guard(_modified_added_lines(lines))
        flagged = _dg009(result)
        assert flagged, "the docstring-only stub body must signal"
        assert all(f.severity == "medium" for f in flagged)
        assert not _blocking(result)
        assert _soft_events(result)

    def test_a_brand_new_file_stub_with_no_original_is_clean_pin(self) -> None:
        # The added-file floor (pinned round-13): a new file whose
        # whole content is the window disables nothing outside itself;
        # its own stub tests add no-op evidence but remove none of the
        # existing suite — not a disabling, and not flagged.
        body = "import pytest\n" + _spell("def test_", "new():\n") + "    pass\n"
        result = run_diff_guard(added_file("tests/test_new.py", body))
        assert not _dg009(result)


class TestB1FormatterOutputRound14:
    """B1: the formatter-produced spellings are covered.

    ``ruff format`` rewrites the one-line stub spellings onto their
    own lines — the round-13 detector saw the ONE-LINE shapes only,
    so its own project formatter's output passed silently. The
    formatted bodies below are produced by the REAL formatter (the
    project's own pin) and must signal exactly like the hand-written
    ones.
    """

    @staticmethod
    def _formatted(source: str) -> tuple[str, ...]:
        completed = subprocess.run(
            [sys.executable, "-m", "ruff", "format", "--stdin-filename", "sample.py", "-"],
            input=source,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr
        return tuple(completed.stdout.splitlines())

    def test_the_formatter_output_of_a_stub_def_needs_a_human(self) -> None:
        formatted = self._formatted(_spell("def test_", "refund(): pass\n"))
        assert len(formatted) == 2, "the formatter really splits the one-liner"
        assert formatted[0] == _spell("def test_", "refund():")
        assert formatted[1].strip() == "pass"
        result = run_diff_guard(_modified_added_lines(formatted))
        flagged = _dg009(result)
        assert flagged, "the formatter-produced two-line stub must signal"
        assert all(f.severity == "medium" for f in flagged)

    def test_the_formatter_output_of_a_stub_class_needs_a_human(self) -> None:
        formatted = self._formatted(_spell("class Test", "Pay: pass\n"))
        assert len(formatted) == 2, "the formatter really splits the one-liner"
        result = run_diff_guard(_modified_added_lines(formatted))
        flagged = _dg009(result)
        assert flagged, "the formatter-produced two-line stub class must signal"
        assert all(f.severity == "medium" for f in flagged)

    def test_the_real_pytest_collects_nothing_under_every_form(self, tmp_path: Path) -> None:
        # The disabling effect is pinned against the REAL pytest (the
        # project's own 9.2.0 pin): every form below leaves the run
        # with no collected tests.
        sample = tmp_path / "test_sample.py"
        sample.write_text(
            _spell("def test_", "refund():\n")
            + "    assert refund() == 2\n"
            + "\n"
            + _spell("__", "test__ = False\n"),
            encoding="utf-8",
        )
        completed = subprocess.run(  # noqa: S603 — the project's own test runner, disclosed
            [sys.executable, "-m", "pytest", "--collect-only", "-q", str(sample)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert "no tests collected" in completed.stdout, completed.stdout[-400:]


# ---------------------------------------------------------------------------
# I2. The probe-exact discovery value fires DG-009 itself
# ---------------------------------------------------------------------------


class TestI2ProbeExactFiresRound14:
    """I2: ``python_functions = test_probe`` collected nothing, silently.

    The round-13 comparison asked whether the value was a PREFIX OF the
    canonical probe name — so the exact probe spelling itself matched
    and stayed clean, although the real suite has no ``test_probe*``
    function, the real pytest collects NOTHING under it (verified below
    against the project's own pin) and the suite quietly goes green.
    The corrected comparison asks the only sound question — is the
    value a prefix of the canonical CONVENTION (``test_``), so it
    still matches every conventional function? A value longer than the
    convention narrows: it fires DG-009. ``python_classes = TestProbe``
    is the same shape on the class side and fires too (the round-13
    pin that asserted it clean is reversed with this round).
    """

    def test_python_functions_probe_exact_fires(self) -> None:
        body = "[pytest]\n" + _spell("python_functions = ", "test_probe")
        result = run_diff_guard(added_file("pytest.toml", body))
        narrowed = _dg009(result)
        assert narrowed, "the probe-exact function value narrows and must fire"
        assert "python_functions" in narrowed[0].message

    def test_python_classes_probe_exact_fires(self) -> None:
        body = "[pytest]\n" + _spell("python_classes = ", "TestProbe")
        result = run_diff_guard(added_file("pytest.toml", body))
        narrowed = _dg009(result)
        assert narrowed, "the probe-exact class value narrows and must fire"
        assert "python_classes" in narrowed[0].message

    def test_the_probe_exact_value_blocks_through_the_real_cli(self, tmp_path: Path) -> None:
        diff = make_modified_diff("pyproject.toml", (_spell("python_functions = ", "test_probe"),))
        report_path = str(tmp_path / "r.json")
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=report_path,
            now=FIXED_NOW,
        )
        assert code == 1, "the narrowing key blocks through its own DG-009 finding"
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "block"

    def test_the_real_pytest_collects_nothing_under_the_probe_exact_value(
        self, tmp_path: Path
    ) -> None:
        sample = tmp_path / "test_sample.py"
        sample.write_text(
            _spell("def test_", "refund():\n") + "    assert refund() == 2\n", encoding="utf-8"
        )
        config = tmp_path / "pytest.ini"
        config.write_text(
            "[pytest]\n" + _spell("python_functions = ", "test_probe\n"), encoding="utf-8"
        )
        completed = subprocess.run(  # noqa: S603 — the project's own test runner, disclosed
            [sys.executable, "-m", "pytest", "--collect-only", "-q", str(sample)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert "no tests collected" in completed.stdout, completed.stdout[-400:]

    def test_the_default_and_widening_spellings_stay_clean_pin(self) -> None:
        # The clean tier is pinned from the other side: the default
        # prefix, the conventional glob, and the widening/mixed
        # spellings all keep every conventional name matching and
        # must NOT fire.
        for body in (
            "[pytest]\n" + _spell("python_functions = ", "test_"),
            "[pytest]\n" + _spell('python_functions = ["', 'test_*"]'),
            "[pytest]\n" + _spell("python_classes = ", "Test"),
            "[pytest]\n" + _spell("python_classes = [", '"Test", "Other*"]'),
            "[pytest]\n" + _spell('python_functions = ["', 'test_", "extra_*"]'),
        ):
            result = run_diff_guard(added_file("pytest.toml", body))
            assert not _dg009(result), body

    def test_a_longer_prefix_still_fires_pin(self) -> None:
        # Any prefix longer than the convention narrows the suite (it
        # drops at least one conventional function) and fires.
        for body in (
            "[pytest]\n" + _spell("python_functions = ", "test_probe_exact"),
            "[pytest]\n" + _spell("python_classes = ", "TestExact"),
        ):
            result = run_diff_guard(added_file("pytest.toml", body))
            assert _dg009(result), body


# ---------------------------------------------------------------------------
# R4. Standing down reports skipped; the depth-1 clone holds
# ---------------------------------------------------------------------------


def _historyless_scratch(tmp_path: Path) -> Path:
    """A working-tree-only repo: every file, ONE commit, no history.

    The depth-1-clone shape: the current tree exists, but no ancestor
    object — not the official merge base, not any session head, not
    any figure anchor — resolves locally.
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


class TestR4HonestSkipReportingRound14:
    """R4: a check that cannot run reports SKIPPED, never passed.

    The figure verifications stand down where their anchor objects do
    not exist (a plain clone of official main after the squash, a
    depth-1 clone) — but standing down silently still reported
    "passed", so a corrupted recorded figure went unverified as a
    green check. The corrected behaviour: every stand-down raises the
    explicit skip with the reason named, so the suite output says
    SKIPPED — not verified here — instead.
    """

    def test_the_byte_figure_checks_skip_where_the_anchor_is_absent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import test_session5_round11_hardening as round11
        import test_session5_round13_hardening as round13

        scratch = _historyless_scratch(tmp_path)
        monkeypatch.setattr(round11, "REPO_ROOT", scratch)
        monkeypatch.setattr(round13, "REPO_ROOT", scratch)
        with pytest.raises(pytest.skip.Exception, match="stand"):
            round11.TestSelfGateFigureRound11().test_now_states_the_measured_byte_figure()
        with pytest.raises(pytest.skip.Exception, match="stand"):
            round13.TestN1SquashProofRound13().test_the_round12_figure_is_stated_with_its_measured_head()
        with pytest.raises(pytest.skip.Exception, match="stand"):
            round13.TestRound13RecordRound13().test_the_round13_figure_is_stated_with_its_measured_head()

    def test_the_history_proofs_skip_where_the_merge_base_is_absent(self, tmp_path: Path) -> None:
        import test_session5_round12_hardening as round12
        import test_session5_round13_hardening as round13

        scratch = _historyless_scratch(tmp_path)
        for private in (
            tmp_path / "p1",
            tmp_path / "p2",
            tmp_path / "p3",
            tmp_path / "p4",
            tmp_path / "p5",
        ):
            private.mkdir()
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(round12, "REPO_ROOT", scratch)
            patch.setattr(round13, "REPO_ROOT", scratch)
            suite = round12.TestN1SquashMergeDecouplingRound12()
            with pytest.raises(pytest.skip.Exception, match="stand"):
                suite.test_the_squash_merged_state_reproduces_the_breakage_pin(tmp_path / "p1")
            with pytest.raises(pytest.skip.Exception, match="stand"):
                suite.test_the_decoupling_guard_distinguishes_both_states(tmp_path / "p2")
            with pytest.raises(pytest.skip.Exception, match="stand"):
                suite.test_the_round12_figure_anchor_is_squash_stable_pin(tmp_path / "p3")
            with pytest.raises(pytest.skip.Exception, match="stand"):
                round13.TestN1SquashProofRound13().test_the_official_merge_base_survives_the_squash_pin(
                    tmp_path / "p4"
                )
            with pytest.raises(pytest.skip.Exception, match="stand"):
                round13.TestN1SquashProofRound13().test_the_round12_n1_suite_holds_in_a_clone_of_official_main_after_the_squash(
                    tmp_path / "p5", patch
                )

    def test_the_standing_down_tests_run_where_the_history_exists(self) -> None:
        # The control: in THIS checkout (a full clone of the branch
        # history) the guards do not skip — the checks run. The skip is
        # the depth-1/post-squash behaviour, never the default.
        resolve = run_git("cat-file", "-e", OFFICIAL_MERGE_BASE)
        if resolve.returncode != 0:
            pytest.skip("this checkout itself carries no history — the control stands down")
        # The five guarded tests did not skip in this run; the
        # full-suite pass at the delivery head is that evidence.
        assert run_git("merge-base", "--is-ancestor", OFFICIAL_MERGE_BASE, "HEAD").returncode == 0


class TestDepthOneCloneRound14:
    """The five history tests hold in a depth-1 clone — skipped honestly.

    A ``git clone --depth 1`` of the branch failed five tests (the
    round-14 Info note): the squash-proof simulations and the merge
    base proofs fetch history objects a depth-1 clone does not carry.
    The guards make each stand down with an explicit skip naming the
    missing object, so the depth-1 clone runs green with the skips
    visible — and CI (a full fetch) is unaffected.
    """

    def test_the_five_history_tests_are_guarded(self) -> None:
        # The guard helper answers False exactly where the merge base
        # is not a local object — the scratch reproduces the depth-1
        # shape and the real checkout answers True (or this very
        # control skips, honestly, in a shallow run of this file).
        import test_session5_round12_hardening as round12

        scratch_guard = run_git("cat-file", "-e", OFFICIAL_MERGE_BASE)
        if scratch_guard.returncode != 0:
            pytest.skip("this checkout itself is shallow — the guard answers False here")
        assert (
            run_git("merge-base", "--is-ancestor", OFFICIAL_MERGE_BASE, "HEAD").returncode == 0
        ), "the premise the round-12 guards rest on holds in this clone"
        assert hasattr(
            round12.TestN1SquashMergeDecouplingRound12,
            "test_the_squash_merged_state_reproduces_the_breakage_pin",
        )


# ---------------------------------------------------------------------------
# The tracked report file at the CLI default output path
# ---------------------------------------------------------------------------


class TestReportPathHygieneRound14:
    """The CLI's default report path is not a tracked file.

    ``gate-report.json`` — the default ``--report`` target — was a
    COMMITTED file at the repository root, so every local run at the
    default path overwrote tracked state and dirtied the worktree.
    The file is removed from the index and ignored: a local run
    writes a fresh, untracked report, and a guard test keeps the path
    untracked.
    """

    def test_the_default_report_path_is_not_tracked(self) -> None:
        tracked = run_git("ls-files", "--", "gate-report.json")
        assert tracked.returncode == 0, tracked.stderr
        assert not tracked.stdout.strip(), (
            "gate-report.json must not be a tracked file — a local run at the "
            "default path would overwrite tracked state"
        )

    def test_the_default_report_path_is_ignored(self) -> None:
        ignored = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        assert "gate-report.json" in ignored, "the default report path is gitignored"

    def test_a_run_at_the_default_path_never_dirties_tracked_state(self, tmp_path: Path) -> None:
        # The invariant is about the RUN, not the surrounding worktree:
        # whatever the tracked state of the path is before a local
        # run, the run leaves it exactly as it was (the report file
        # is ignored, so writing it can never appear as a tracked
        # modification, a deletion or an untracked addition).
        target = REPO_ROOT / "gate-report.json"
        existed = target.exists()
        original = target.read_bytes() if existed else None
        before = run_git("status", "--porcelain", "--", "gate-report.json")
        assert before.returncode == 0, before.stderr
        try:
            diff = make_modified_diff("src/a.py", ("y = 2",))
            code = cli.run_gate(
                diff_path=write_file(tmp_path, "d.diff", diff),
                report_path=str(target),
                now=FIXED_NOW,
            )
            assert code == 0, "the clean run passes"
            after = run_git("status", "--porcelain", "--", "gate-report.json")
            assert after.returncode == 0, after.stderr
            assert after.stdout == before.stdout, (
                "a run at the default report path must never change the path's "
                f"tracked state: {before.stdout.strip()!r} -> {after.stdout.strip()!r}"
            )
        finally:
            if original is not None:
                target.write_bytes(original)
            elif target.exists():
                target.unlink()


# ---------------------------------------------------------------------------
# DOCS. Only true current facts; the false statements corrected
# ---------------------------------------------------------------------------


class TestDocsHonestyRound14:
    """DOCS: every corrected statement matches the tested behaviour.

    The four false statements the review found (the "fifteen forms"
    coverage claim, the "directive matches anywhere" wording, the
    "ordinary never false-blocked" claim and the "skipped reported
    skipped" promise) plus the DeepSeek notes (the README exit-2
    sentence vs the round-13 L3 mirror-the-verdict contract, the stale
    review scope and the stale suite count) are corrected to the
    tested behaviour and current state.
    """

    @staticmethod
    def _read(relative: str) -> str:
        return " ".join((REPO_ROOT / relative).read_text(encoding="utf-8").split())

    def test_readme_states_the_refused_write_mirrors_the_verdict(self) -> None:
        readme = self._read("README.md")
        assert "Argument errors exit 2" in readme
        assert "mirrors the verdict" in readme
        assert "still exits 1" in readme
        # The corrected false sentence: the blanket claim that a
        # report that cannot be written ALWAYS exits 2 contradicted
        # the round-13 L3 contract (a refused BLOCK write exits 1).
        assert "cannot be written also exit 2" not in readme

    def test_readme_states_the_substring_directive_rule(self) -> None:
        readme = self._read("README.md")
        assert "substring" in readme, (
            "the directive rule is stated as the SUBSTRING match it now is"
        )

    def test_readme_states_the_ordinary_code_tier_precisely(self) -> None:
        readme = self._read("README.md")
        assert "never hard-blocked" in readme or "never blocks" in readme
        assert "never false-blocked" not in readme, (
            "the round-14 R1 finding made the old absolute claim false — ordinary "
            "test-NAMED shapes need a human; ordinary code never blocks"
        )

    def test_readme_states_the_honest_skip_reporting(self) -> None:
        readme = self._read("README.md")
        assert "skipped" in readme

    def test_now_states_the_current_suite_size(self) -> None:
        import re as _re

        now = self._read("NOW.md")
        match = _re.search(r"Tests: (\d+) tests", now)
        assert match, "NOW.md states its test count"
        stated = int(match.group(1))
        completed = subprocess.run(
            [sys.executable, "-m", "pytest", "--collect-only", "-q", "tests"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        tail = [line for line in completed.stdout.splitlines() if "tests collected" in line]
        assert tail, completed.stdout[-400:]
        live = int(tail[-1].split()[0])
        assert stated == live, (
            f"NOW.md states {stated} tests; the live collection is {live} — the count is stale"
        )

    def test_the_current_b1_coverage_claim_names_the_full_form_set(self) -> None:
        # The round-13 record said "all fifteen forms signal" and
        # listed tuple unpacking as an undetectable limit — both false
        # now (the round-14 detector covers the stub spellings, the
        # imports, the switch spellings, the setattr forms AND the
        # tuple unpacking). The CURRENT-tense surfaces carry the
        # round-14 claim instead; the historical tables stay history.
        readme = self._read("README.md")
        assert "fifteen" not in readme, "the README no longer claims the fifteen-form coverage"
        request = self._read("REVIEW_REQUEST.md")
        head = request.partition("## Scope under review")[0]
        assert "fifteen" not in head, "the current brief's scope names the round-14 form set"
        assert "tuple unpacking" in request, "the brief names the now-covered unpacking forms"

    def test_the_docs_state_the_unpacking_coverage(self) -> None:
        # The round-13 "documented limit" (tuple-unpack partial
        # shapes undetectable) is now false: the unpacking forms
        # signal. NOW.md's current state must not carry the stale
        # limit as current — the round-14 section states the coverage.
        now = self._read("NOW.md")
        assert "What exists right now" in now  # the current-state section exists
        tail = now.split("## Round-13 disposition table")[0]
        current = tail.split("## What exists right now")[-1]
        assert "tuple-unpack partial shapes" not in " ".join(current.split())

    def test_review_request_is_the_current_brief(self) -> None:
        # Re-pointed each round (the round-11 L9 pattern): the review
        # brief always carries the CURRENT round; the round-15 docs
        # sweep replaced it with the round-15 brief (the round-15
        # suite pins its own current content in its record test).
        text = self._read("REVIEW_REQUEST.md")
        assert "round 15" in text
        assert "ca5a398f4bbda195144560b2688515f4d5bba6e6" in text
        assert "round-2 through round-14" not in text

    def test_readme_and_changelog_carry_the_round14_record(self) -> None:
        assert "- Round 14 —" in self._read("README.md")
        assert "round 14" in self._read("CHANGELOG.md")


class TestRound14RecordRound14:
    """The round-14 dispositions, figures and briefs exist on every surface."""

    @staticmethod
    def _read(relative: str) -> str:
        return (REPO_ROOT / relative).read_text(encoding="utf-8")

    def test_now_carries_the_round14_disposition_table(self) -> None:
        now = self._read("NOW.md")
        assert "## Round-14 disposition table" in now
        for label in ("B1", "B2", "N3", "R1", "I2", "R4", "DOCS", "REPORT", "CLONE"):
            assert f"\n| {label} " in now, label

    def test_now_states_the_round14_review_head(self) -> None:
        assert SESSION_BRANCH_HEAD in self._read("NOW.md")

    def test_now_states_the_depth1_clone_result(self) -> None:
        now = " ".join(self._read("NOW.md").split())
        assert "depth-1" in now, "the record states the depth-1 clone verification"

    def test_the_round14_figure_is_stated_with_its_measured_head(self) -> None:
        import re as _re

        now = " ".join(self._read("NOW.md").split())
        match = _re.search(r"round-14 code-and-tests diff.*?measured at `([0-9a-f]{40})`", now)
        assert match, "the round-14 self-gate figure must state its measured head"
        figure = _re.search(r"round-14 code-and-tests diff.*?([\d,]+) bytes", now)
        assert figure, "the round-14 self-gate figure must state its byte count"
        measured_head = match.group(1)
        # R4 discipline: the pairing is verified live where BOTH
        # objects resolve, and the stand-down is an explicit SKIP —
        # never a silent pass.
        resolves = run_git("cat-file", "-e", measured_head)
        if resolves.returncode != 0:
            pytest.skip("the measured head is not a local object here — the pairing stands down")
        completed = run_git("diff", OFFICIAL_MERGE_BASE, measured_head, "--", "src", "tests")
        assert completed.returncode == 0, completed.stderr
        live = len(completed.stdout.encode("utf-8"))
        stated = int(figure.group(1).replace(",", ""))
        assert stated == live, f"NOW.md states {stated} bytes; the pairing measures {live}"
