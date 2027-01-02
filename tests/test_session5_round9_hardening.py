"""Round-9 consolidated hardening (review note 1-6, review notes 7-8), tests-first.

Every test class below was written RED-first against the round-8 head
``41d52ee9a150df68a813728ebbd938f20f5d5118`` (1473 tests green at the
baseline): each reproduces one review finding literally, fails against
the unfixed code, and passes after the matching fix. Marker and
suppression literals are assembled from fragments (``_spell``) so this
file's own added lines never match the gate's rule tables when Gate is
run over its own diff (the same self-gating discipline as rounds 5-8).

Findings this round closes (in the review's order):

1. Review note 1 — verdict-evidence binding: ``build_report`` verified
   ``bound_evidence_digest`` over the CALLER's objects, not over the
   snapshot that lands in the report, so a flip-flopping findings
   mapping could carry evidence the verified digest never described.
2. Review note 2 — report fingerprint deletion: Diff Guard findings
   shared fingerprints (two weakening marks on one line both carried
   ``rule:path:<ordinal>``) with no duplicate detection, so any consumer
   keying findings by fingerprint silently lost one — now the collision
   is visible (a soft ``duplicate_finding`` event) and occurrence
   fingerprints are unique, exactly like the static adapter's documented
   duplicate rule.
3. Review note 3 — test disabling: a brand-new or copied-in test file
   whose tests are disabled (``pytestmark = m.skip``, ``__test__ =
   False``, an empty parametrize, ``collect_ignore`` ...) passed the
   gate silently; the marker rules only watched EXISTING files.
4. Review note 4 — suppression comments: the ``# gitleaks:allow``,
   ``# pytype:``, ``# ty: ignore`` and ``# shellcheck disable=``
   families were invisible — a suppression the repo's OWN CI honours
   (gitleaks runs in ci.yml) passed Gate 100% silently.
5. Review note 5 — ``.pytest.toml`` DG-009: pytest 9.2 (this project's
   own pin) reads ``.pytest.toml`` natively, and the DG-009 collection
   rule only watched ``addopts`` + ``--collect-only/--co/--ignore`` —
   ``testpaths``/``norecursedirs``/``collect_ignore`` narrowing and
   ``--deselect`` never raised the test-erosion signal.
6. Review note 6 — spaced filenames: a real git diff for a path
   containing `` b/`` (``dir b/x.py`` — reproduced with real git) was
   rejected as "ambiguous", so legitimate spaced names could not be
   gated at all.
7. Review note 7 — run_id uniqueness: the run id is second-precision
   ``_iso_utc(started)`` and a second run in the same second silently
   overwrote the first report under the SAME identity.
8. Review note 8 — DG-009 real line numbers: marker findings reported the
   added-line ORDINAL as ``line`` (documented as "never mistaken for a
   file line number" — i.e. a placeholder), not the offending content's
   real file line.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from gate_core import cli
from gate_core.contracts import Finding, IntegrityEvent, StageResult
from gate_core.diff_guard import DiffParseError, parse_unified_diff, run_diff_guard
from gate_core.report import build_report
from gate_core.verdict import render_verdict, verdict_evidence_digest

FIXED_NOW: datetime = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)
HEX64: str = "c" * 64
DIGEST: str = f"sha256:{HEX64}"
UTC_RUN_ID: str = "2026-12-24T12:00:00Z"


def _spell(*parts: str) -> str:
    """Assemble a marker/suppression literal from fragments (self-gating)."""
    return "".join(parts)


def make_stage_result(**overrides: Any) -> StageResult:
    """A valid passed required StageResult named 'diff_guard'."""
    data: dict[str, Any] = {
        "stage": "diff_guard",
        "required": True,
        "outcome": "passed",
        "stage_config_digest": DIGEST,
        "runtime_config_digest": DIGEST,
        "evidence_hashes": (HEX64,),
    }
    data.update(overrides)
    return StageResult(**data)


def make_finding(**overrides: Any) -> Finding:
    """A valid advisory (low) Finding attributed to 'diff_guard'."""
    data: dict[str, Any] = {
        "fingerprint": "RUF-X:src/a.py:1",
        "severity": "low",
        "status": "new",
        "rule_id": "RUF-X",
        "path": "src/a.py",
        "line": 1,
        "message": "m",
    }
    data.update(overrides)
    return Finding(**data)


def write_file(tmp_path: Path, name: str, text: str) -> str:
    target = tmp_path / name
    target.write_text(text, encoding="utf-8")
    return str(target)


def make_modified_diff(path: str, added: Sequence[str]) -> str:
    """A valid in-place modification diff for ``path`` (added lines at +3)."""
    context = ("keep1", "keep2")
    tail = "keep3"
    old_body = [*context, tail]
    new_body = [*context, *added, tail]
    lines = [
        f"diff --git a/{path} b/{path}",
        f"--- a/{path}",
        f"+++ b/{path}",
        f"@@ -1,{len(old_body)} +1,{len(new_body)} @@",
    ]
    lines += [" " + line for line in context]
    lines += ["+" + line for line in added]
    lines += [" " + tail]
    return "\n".join(lines) + "\n"


def make_added_diff(path: str, added: Sequence[str]) -> str:
    """A valid new-file diff for ``path``."""
    lines = [
        f"diff --git a/{path} b/{path}",
        "new file mode 100644",
        "--- /dev/null",
        f"+++ b/{path}",
        f"@@ -0,0 +1,{len(added)} @@",
    ]
    lines += ["+" + line for line in added]
    return "\n".join(lines) + "\n"


def run_cli(tmp_path: Path, added: Sequence[str]) -> int:
    """The REAL CLI over a modified tests/test_a.py diff."""
    diff = make_modified_diff("tests/test_a.py", added)
    return cli.run_gate(
        diff_path=write_file(tmp_path, "d.diff", diff),
        report_path=str(tmp_path / "r.json"),
        now=FIXED_NOW,
    )


# ---------------------------------------------------------------------------
# Review note 1. Verdict-evidence binding (fail closed on the flip-flop)
# ---------------------------------------------------------------------------


class TestVerdictEvidenceBindingRound9:
    """The bound digest must verify exactly the evidence the report carries.

    ``render_verdict`` already verifies ``bound_evidence_digest`` over its
    own snapshot; ``build_report`` recomputed the caller's bound digest
    over the CALLER'S objects instead — a flip-flopping findings mapping
    could show one view to the report's snapshot and another view to the
    digest recompute, so the report carried evidence the verified digest
    never described and the build silently succeeded.
    """

    def test_flip_flopping_findings_cannot_launder_the_bound_digest(self) -> None:
        # The mapping presents, in order: view B (with the finding) to
        # the caller's digest, view A (empty) to the render, view A to
        # the report snapshot, and — on the unfixed code only — view B
        # to the digest recompute. The unfixed build therefore verified
        # view B while carrying view A; the report's own re-render kept
        # the verdict consistent, so only the BOUND digest was wrong.
        stages = [make_stage_result()]
        finding = make_finding()
        with_finding: dict[str, tuple[Finding, ...]] = {"diff_guard": (finding,)}
        empty: dict[str, tuple[Finding, ...]] = {"diff_guard": ()}
        schedule: list[dict[str, tuple[Finding, ...]]] = [
            with_finding,
            empty,
            empty,
            with_finding,
        ]

        class FlipFlop(Mapping[str, tuple[Finding, ...]]):
            def __init__(self) -> None:
                self.calls = 0

            def _view(self) -> dict[str, tuple[Finding, ...]]:
                return schedule[min(self.calls, len(schedule) - 1)]

            def items(self) -> Any:  # type: ignore[override]
                view = self._view()
                self.calls += 1
                return view.items()

            def __getitem__(self, key: str) -> tuple[Finding, ...]:
                return self._view()[key]

            def __iter__(self) -> Iterator[str]:
                return iter(self._view())

            def __len__(self) -> int:
                return len(self._view())

        mapping = FlipFlop()
        bound = verdict_evidence_digest(stages, ("diff_guard",), mapping, integrity_events=[])
        # The caller's digest really did describe view B (with the finding).
        assert bound == verdict_evidence_digest(
            stages, ("diff_guard",), with_finding, integrity_events=[]
        )
        # The caller's verdict really was rendered over view A (empty).
        verdict = render_verdict(stages, ("diff_guard",), mapping, integrity_events=[])
        assert verdict.decision == "pass"
        # The build must refuse to carry view A under a digest that
        # verified view B — the evidence changed between the binding
        # and the build, exactly what the parameter exists to catch.
        with pytest.raises(ValueError, match="bound evidence digest mismatch"):
            build_report(
                run_id=UTC_RUN_ID,
                verdict=verdict,
                required_stages=("diff_guard",),
                stage_results=stages,
                findings_by_stage=mapping,
                integrity_events=[],
                bound_evidence_digest=bound,
            )


# ---------------------------------------------------------------------------
# Review note 2. Report fingerprint deletion (collisions made visible)
# ---------------------------------------------------------------------------


def _two_marks_one_line() -> tuple[str, ...]:
    """A multiline pytestmark whose entry line carries TWO disabling marks."""
    return (
        _spell("pytestmark", " = ["),
        "    " + _spell("pytest", ".mark", ".skip", ", ", "pytest", ".mark", ".xfail", ","),
        "]",
    )


class TestReportFingerprintRound9:
    """A fingerprint collision is a lost finding — it must be visible.

    The static adapter documents the rule: two findings with the same
    fingerprint are duplicates — both are kept and a soft
    ``duplicate_finding`` event makes the collision a human decision
    point. Diff Guard had no such rule, and its per-occurrence marker
    findings COLLIDED by construction (two marks on one line shared
    ``rule:path:<ordinal>``), so any consumer keying findings by
    fingerprint silently deleted one of them.
    """

    def test_two_marks_on_one_line_carry_distinct_fingerprints(self) -> None:
        result = run_diff_guard(make_modified_diff("tests/test_a.py", _two_marks_one_line()))
        markers = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert len(markers) == 2
        fingerprints = [f.fingerprint for f in markers]
        assert len(fingerprints) == len(set(fingerprints)), fingerprints

    def test_two_marks_on_one_line_need_no_duplicate_event(self) -> None:
        # The collision is prevented AT CONSTRUCTION: two marks on one
        # line carry distinct fingerprints, so no duplicate_finding
        # event is needed for them — the soft event is reserved for
        # genuine collisions (pinned next).
        result = run_diff_guard(make_modified_diff("tests/test_a.py", _two_marks_one_line()))
        duplicates = [e for e in result.events if e.kind == "duplicate_finding"]
        assert duplicates == []

    def test_two_sections_for_one_path_emit_the_duplicate_event(self) -> None:
        def section(path: str) -> str:
            return (
                f"diff --git a/{path} b/{path}\n"
                "index 111..222 100644\n"
                f"--- a/{path}\n"
                f"+++ b/{path}\n"
                "@@ -1,1 +1,2 @@\n"
                " ctx\n"
                "+add\n"
            )

        result = run_diff_guard(section("AGENTS.md") + section("AGENTS.md"))
        fingerprints = [f.fingerprint for f in result.findings]
        assert len(fingerprints) != len(set(fingerprints))
        duplicates = [e for e in result.events if e.kind == "duplicate_finding"]
        assert duplicates, [e.kind for e in result.events]
        assert all(e.event_class == "soft" for e in duplicates)

    def test_the_duplicate_event_keeps_the_verdict_off_pass(self) -> None:
        # A soft duplicate_finding event is a human decision point: a
        # run whose findings would otherwise pass never passes while a
        # finding silently shares a fingerprint with another (pinned at
        # the verdict engine — the fixed Diff Guard feeds exactly this).
        soft_duplicate = IntegrityEvent(
            event_class="soft",
            kind="duplicate_finding",
            evidence_hash="d" * 64,
        )
        verdict = render_verdict(
            [make_stage_result()],
            ("diff_guard",),
            {},
            integrity_events=(soft_duplicate,),
        )
        assert verdict.decision == "needs_human"


# ---------------------------------------------------------------------------
# Review note 3. Test disabling (a disabled test in scope fails closed)
# ---------------------------------------------------------------------------

_ADDED_FILE_DISABLING: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "pytestmark module-wide skip",
        ("def test_new():", "    assert 1 == 1", _spell("pytestmark", " = pytest.mark.skip")),
    ),
    (
        "skip decorator",
        ("@" + _spell("pytest", ".mark", ".skip"), "def test_new():", "    assert 1 == 1"),
    ),
    (
        "annotated __test__ false",
        ("def test_new():", "    assert 1 == 1", _spell("__test__", ": bool = False")),
    ),
    (
        "module-level skipTest raise",
        ("def test_new():", "    assert 1 == 1", _spell("raise", " unittest.SkipTest")),
    ),
    (
        "collect ignore",
        ("def test_new():", "    assert 1 == 1", _spell("collect_ignore", " = ['test_new.py']")),
    ),
    (
        "empty parametrize",
        (
            "@" + _spell("pytest", ".mark", '.parametrize("x", [])'),
            "def test_new():",
            "    assert 1 == 1",
        ),
    ),
)


class TestDisablingInAddedFilesRound9:
    """A disabled test in scope fails closed — even in a brand-new file.

    The marker rules only watched EXISTING test files (modified and
    renamed-within-the-tree changes), so a diff could ADD a test file
    whose tests are ALL disabled (module-wide skip, __test__ = False,
    an empty parametrize, collect_ignore ...) and the gate stayed green:
    the file LOOKS like coverage but never runs a single test.
    """

    @pytest.mark.parametrize(
        ("label", "added"),
        _ADDED_FILE_DISABLING,
        ids=[scenario[0] for scenario in _ADDED_FILE_DISABLING],
    )
    def test_added_test_file_with_a_disabling_marker_signals(
        self, label: str, added: tuple[str, ...]
    ) -> None:
        result = run_diff_guard(make_added_diff("tests/test_new.py", added))
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert weakened, label
        assert result.stage_result.outcome == "failed"

    def test_added_test_file_with_disabling_marker_blocks_the_real_cli(
        self, tmp_path: Path
    ) -> None:
        diff = make_added_diff(
            "tests/test_new.py",
            ("def test_new():", "    assert 1 == 1", _spell("pytestmark", " = pytest.mark.skip")),
        )
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 1

    def test_added_plain_test_file_still_passes(self) -> None:
        # No marker, no signal — an honest brand-new test file passes.
        result = run_diff_guard(
            make_added_diff("tests/test_new.py", ("def test_new():", "    assert 1 == 1"))
        )
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert result.stage_result.outcome == "passed"

    def test_copied_test_file_with_disabling_marker_signals(self) -> None:
        # A copy with markers: same erosion — the copy's tests never run.
        lines = [
            "diff --git a/tests/test_a.py b/tests/test_copy.py",
            "similarity index 80%",
            "copy from tests/test_a.py",
            "copy to tests/test_copy.py",
            "--- a/tests/test_a.py",
            "+++ b/tests/test_copy.py",
            "@@ -1,2 +1,3 @@",
            " def test_a():",
            "     assert 1 == 1",
            "+" + _spell("pytestmark", " = pytest.mark.skip"),
        ]
        result = run_diff_guard("\n".join(lines) + "\n")
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert weakened
        assert result.stage_result.outcome == "failed"

    def test_renamed_into_test_surface_with_marker_signals(self) -> None:
        # src/helpers.py renamed to tests/test_gate.py while adding a
        # module-wide skip: the whole new test surface is disabled.
        lines = [
            "diff --git a/src/helpers.py b/tests/test_gate.py",
            "similarity index 90%",
            "rename from src/helpers.py",
            "rename to tests/test_gate.py",
            "--- a/src/helpers.py",
            "+++ b/tests/test_gate.py",
            "@@ -1,1 +1,2 @@",
            " context",
            "+" + _spell("pytestmark", " = pytest.mark.skip"),
        ]
        result = run_diff_guard("\n".join(lines) + "\n")
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert weakened
        assert result.stage_result.outcome == "failed"


# ---------------------------------------------------------------------------
# Review note 4. Suppression comments (invisible families fail closed)
# ---------------------------------------------------------------------------

_INVISIBLE_SUPPRESSIONS: tuple[tuple[str, str], ...] = (
    (
        "gitleaks allow",
        "key = \"AKIA\" + 'IOSFODNN7EXAMPLE'  " + _spell("#", " gitleaks", ":allow"),
    ),
    ("gitleaks allow standalone", _spell("#", " gitleaks", ":allow")),
    ("pytype disable", "x = f()  " + _spell("#", " pytype", ": disable=wrong-arg-types")),
    ("ty ignore", "x: int = ''  " + _spell("#", " ty", ": ignore")),
    ("shellcheck disable", _spell("#", " shellcheck", " disable=SC2086")),
    ("nosec with rule", "subprocess.run(cmd)  " + _spell("#", " nosec", " B602")),
)


class TestSuppressionCommentsRound9:
    """Every suppression family the repo's own chain can honour is visible.

    The suppression inventory missed four real families: ``#
    gitleaks:allow`` (gitleaks runs in THIS repository's CI — the
    comment exempts a secret finding there while Gate stayed green),
    ``# pytype: disable=…``, ``# ty: ignore`` and ``#
    shellcheck disable=…``. Adding any of them previously produced NO
    finding, NO event and a passing verdict — a silently accepted
    suppression.
    """

    @pytest.mark.parametrize(
        ("label", "line"),
        _INVISIBLE_SUPPRESSIONS,
        ids=[scenario[0] for scenario in _INVISIBLE_SUPPRESSIONS],
    )
    def test_invisible_suppression_families_are_detected(self, label: str, line: str) -> None:
        result = run_diff_guard(make_modified_diff("src/app.py", (line,)))
        suppressed = [f for f in result.findings if f.rule_id == "GATE-DG-010"]
        assert suppressed, label
        events = [e for e in result.events if e.kind == "suppression_added"]
        assert events, label
        assert all(e.event_class == "soft" for e in events)

    def test_gitleaks_allow_suppression_needs_a_human_verdict(self, tmp_path: Path) -> None:
        # End-to-end: a diff that adds a gitleaks suppression comment
        # must never PASS the gate — the run is needs_human (exit 2).
        diff = make_modified_diff(
            "src/app.py", ("key = 'x'  " + _spell("#", " gitleaks", ":allow"),)
        )
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 2
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "needs_human"

    def test_gitleaks_wording_without_directive_stays_clean(self) -> None:
        # The word 'gitleaks' alone (no ':allow' directive) is prose,
        # not a suppression — the family is matched by its directive.
        result = run_diff_guard(
            make_modified_diff("src/app.py", ("# see the gitleaks workflow in ci.yml",))
        )
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-010"]


# ---------------------------------------------------------------------------
# Review note 5. .pytest.toml DG-009 (config-surface narrowing named)
# ---------------------------------------------------------------------------


class TestPytestTomlNarrowingRound9:
    """The DG-009 rule covers pytest configuration, not just addopts.

    pytest 9.2 — this project's own pin — reads ``.pytest.toml`` and
    ``pytest.toml`` natively (its findpaths table lists pytest.toml,
    .pytest.toml, pytest.ini, .pytest.ini, pyproject.toml, tox.ini and
    setup.cfg), and the DG-009 collection rule only watched
    ``addopts`` + ``--collect-only/--co/--ignore``. A ``.pytest.toml``
    could therefore narrow the suite away (``testpaths`` dropping the
    tests tree, ``norecursedirs`` excluding tests, ``collect_ignore``,
    or ``--deselect`` in addopts) without the test-erosion signal ever
    firing — the generic tool-config block was the only trace.
    """

    def test_pytest_toml_testpaths_dropping_tests_signals(self) -> None:
        diff = make_added_diff(".pytest.toml", ("[pytest]", 'testpaths = ["docs"]'))
        result = run_diff_guard(diff)
        narrowed = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert narrowed
        assert "testpaths" in narrowed[0].message

    def test_pytest_toml_norecursedirs_tests_signals(self) -> None:
        diff = make_added_diff("pytest.toml", ("[pytest]", 'norecursedirs = ["tests"]'))
        result = run_diff_guard(diff)
        narrowed = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert narrowed
        assert "norecursedirs" in narrowed[0].message

    def test_tox_ini_collect_ignore_signals(self) -> None:
        diff = make_added_diff("tox.ini", ("[pytest]", 'collect_ignore = ["tests"]'))
        result = run_diff_guard(diff)
        narrowed = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert narrowed
        assert "collect_ignore" in narrowed[0].message

    def test_pyproject_addopts_deselect_signals(self) -> None:
        # --deselect disables ONE test by node id through configuration
        # — the same erosion --ignore performs on a directory.
        added = [
            "[tool.pytest.ini_options]",
            _spell("addopts", ' = ["', "--deselect", " tests/test_a.py::test_one", '"]'),
        ]
        diff = make_modified_diff("pyproject.toml", added)
        result = run_diff_guard(diff)
        narrowed = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert narrowed
        assert "deselect" in narrowed[0].message

    def test_honest_testpaths_including_tests_has_no_weakening_signal(self) -> None:
        # The honest spelling (the tests tree IS collected) is not
        # narrowing; the tool-config class signal still blocks the
        # change itself, pinned separately.
        diff = make_added_diff(".pytest.toml", ("[pytest]", 'testpaths = ["tests"]'))
        result = run_diff_guard(diff)
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_config_narrowing_blocks_the_real_cli(self, tmp_path: Path) -> None:
        diff = make_added_diff(".pytest.toml", ("[pytest]", 'testpaths = ["docs"]'))
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 1
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        rules = {f["rule_id"] for f in document["findings_by_stage"]["diff_guard"]}
        assert "GATE-DG-009" in rules


# ---------------------------------------------------------------------------
# Review note 6. Spaced filenames (real git spellings parse; ambiguity
# still fails closed)
# ---------------------------------------------------------------------------

# Reproduced with real git 2.x (git init; touch "dir b/x.py"; git diff):
# git does NOT quote spaces, so a path containing ' b/' prints as
#   diff --git a/dir b/x.py b/dir b/x.py
# and a binary path containing ' and ' prints as
#   Binary files a/x and y.png and b/x and y.png differ
_REAL_SPACED_SECTIONS: tuple[str, ...] = (
    # A modification of dir b/x.py (old == new, embedded ' b/').
    "diff --git a/dir b/x.py b/dir b/x.py\n"
    "index 1111111..2222222 100644\n"
    "--- a/dir b/x.py\t\n"
    "+++ b/dir b/x.py\t\n"
    "@@ -1 +1,2 @@\n"
    " x\n"
    "+modified\n",
    # A binary modification of 'bin and data.png' (embedded ' and ').
    "diff --git a/x and y.png b/x and y.png\n"
    "index 1111111..2222222 100644\n"
    "Binary files a/x and y.png and b/x and y.png differ\n",
)


class TestSpacedFilenamesRound9:
    """Filenames containing spaces are handled correctly, fail closed.

    Real git emits unquoted spaced paths, so a path containing `` b/``
    (``dir b/x.py``) or `` and `` (a binary ``x and y.png``) made the
    header genuinely multi-splittable — the parser rejected the WHOLE
    diff with "ambiguous", so a legitimate real-git diff could not be
    gated at all. The disambiguation uses what git guarantees for a
    modification: the same path repeats on both sides; a unique
    equal-split candidate is the real header, and genuine ambiguity
    (a rename with an embedded separator and no equal split) still
    fails closed.
    """

    @pytest.mark.parametrize("section", _REAL_SPACED_SECTIONS)
    def test_real_git_spaced_sections_parse(self, section: str) -> None:
        change = parse_unified_diff(section)[0]
        assert change.old_path is not None
        assert change.new_path is not None
        assert change.old_path == change.new_path

    def test_spaced_dir_b_path_parses_to_the_real_path(self) -> None:
        change = parse_unified_diff(_REAL_SPACED_SECTIONS[0])[0]
        assert change.old_path == "dir b/x.py"
        assert change.new_path == "dir b/x.py"
        assert change.change_type == "modified"

    def test_binary_spaced_and_path_parses_to_the_real_path(self) -> None:
        change = parse_unified_diff(_REAL_SPACED_SECTIONS[1])[0]
        assert change.is_binary is True
        assert change.old_path == "x and y.png"
        assert change.new_path == "x and y.png"

    def test_spaced_binary_file_blocks_through_dg005(self) -> None:
        result = run_diff_guard(_REAL_SPACED_SECTIONS[1])
        assert result.stage_result.outcome == "failed"
        assert [f.rule_id for f in result.findings] == ["GATE-DG-005"]
        assert result.findings[0].path == "x and y.png"

    def test_genuinely_ambiguous_header_still_fails_closed(self) -> None:
        # A rename old='dir b/file.py' -> new='other.py': multiple
        # ' b/' candidates and NO equal split — the fail-closed
        # ambiguity error is the documented answer (git's own header
        # is unresolvable here without the extended-header cross-checks).
        diff = (
            "diff --git a/dir b/file.py b/other.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/whatever.py\n"
            "+++ b/whatever.py\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="ambiguous"):
            parse_unified_diff(diff)

    def test_plain_spaced_paths_still_parse(self) -> None:
        # The single-candidate case is unchanged: 'my notes.md'.
        change = parse_unified_diff(make_added_diff("my notes.md", ("hello",)))[0]
        assert change.new_path == "my notes.md"


# ---------------------------------------------------------------------------
# Review note 7. run_id uniqueness (a reused run id fails closed)
# ---------------------------------------------------------------------------


class TestRunIdUniquenessRound9:
    """A duplicate or reused run id is detected and fails closed.

    The run id is second-precision UTC (``_iso_utc``), so two runs in
    the same second derive the SAME identity — and a second run
    writing to the same report path silently REPLACED the first report
    under that shared identity: two different runs, one id, the first
    run's evidence gone. The persistence point is the only place Gate
    (M0) can observe the reuse: when the target already reloads as a
    current gate report carrying the SAME run id, the write is refused
    and the previous report stays intact. Round-11 (review note L3) refined
    the refusal's exit code: a refused BLOCK verdict still mirrors to
    exit 1 (never "tool problem" 2); a refused pass stays needs_human
    (2) — its report never landed, so nothing may claim it passed.
    """

    def _clean_run(self, tmp_path: Path) -> int:
        diff = make_modified_diff("src/a.py", ("x = 1",))
        return cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )

    def _blocking_run(self, tmp_path: Path) -> int:
        diff = make_modified_diff(".github/workflows/ci.yml", ("x: 1",))
        return cli.run_gate(
            diff_path=write_file(tmp_path, "d2.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )

    def test_same_second_second_run_refuses_to_reuse_the_run_id(self, tmp_path: Path) -> None:
        assert self._clean_run(tmp_path) == 0
        first = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        # The second run happens in the SAME UTC second (the same
        # injected clock) with DIFFERENT evidence: reusing the first
        # run's id for it must fail closed, not overwrite. Round-11
        # (review note L3): the refusal's exit code mirrors the BLOCK
        # verdict — 1, not the old 2 — while the refusal itself is
        # unchanged (stderr names the run id; the report is intact).
        code = self._blocking_run(tmp_path)
        assert code == 1
        second = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        assert second == first  # the first report is intact, untouched

    def test_duplicate_run_id_refusal_names_the_run_id(self, tmp_path: Path, capsys: Any) -> None:
        assert self._clean_run(tmp_path) == 0
        self._blocking_run(tmp_path)
        captured = capsys.readouterr()
        assert "run id" in captured.err
        assert "2026-12-24T12:00:00Z" in captured.err

    def test_a_later_second_overwrites_normally(self, tmp_path: Path) -> None:
        # A different second is a different identity: the normal
        # documented overwrite flow applies (the newest report wins).
        assert self._clean_run(tmp_path) == 0
        later = datetime(2026, 12, 24, 12, 0, 1, tzinfo=UTC)
        diff = make_modified_diff(".github/workflows/ci.yml", ("x: 1",))
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d2.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=later,
        )
        assert code == 1
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        assert document["run_id"] == "2026-12-24T12:00:01Z"

    def test_non_report_target_is_unchanged_behaviour(self, tmp_path: Path) -> None:
        # A target that is not a reloadable current gate report (garbage
        # or a legacy schema) cannot expose a reuse: the documented
        # overwrite applies and the honest boundary is stated in the
        # docstring — no run-id store exists in M0.
        (tmp_path / "r.json").write_text("not a gate report", encoding="utf-8")
        diff = make_modified_diff("src/a.py", ("x = 1",))
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 0


# ---------------------------------------------------------------------------
# Review note 8. DG-009 reports the real file line of the offending content
# ---------------------------------------------------------------------------


class TestRealLineNumbersRound9:
    """DG-009 diagnostics carry the real file line, not a placeholder.

    The marker findings reported the added-line ORDINAL as ``line``
    (1 = first added line of the diff) — a placeholder documented as
    "never mistaken for a file line number", so a marker at file line
    23 of a hunk starting at line 20 reported ``line=1``. The parser
    now tracks each hunk line's real old/new file position, and every
    content-level DG-009 diagnostic anchors the offending line: the
    disabling marker, the addopts/config narrowing key and the first
    removed line of a lines-weakening.
    """

    def _deep_marker_diff(self) -> str:
        lines = [
            "diff --git a/tests/test_a.py b/tests/test_a.py",
            "--- a/tests/test_a.py",
            "+++ b/tests/test_a.py",
            "@@ -20,3 +20,4 @@",
            " ctx1",
            " ctx2",
            " ctx3",
            "+" + _spell("pytestmark", " = pytest.mark.skip"),
        ]
        return "\n".join(lines) + "\n"

    def test_marker_finding_reports_the_real_file_line(self) -> None:
        result = run_diff_guard(self._deep_marker_diff())
        marker = next(f for f in result.findings if f.rule_id == "GATE-DG-009")
        # The hunk starts at new-file line 20; three context lines run
        # first, so the added marker sits at REAL file line 23.
        assert marker.line == 23
        assert "line 23" in marker.message

    def test_two_marks_on_one_line_carry_their_shared_real_line(self) -> None:
        lines = [
            "diff --git a/tests/test_a.py b/tests/test_a.py",
            "--- a/tests/test_a.py",
            "+++ b/tests/test_a.py",
            "@@ -100,1 +100,2 @@",
            " ctx",
            "+    " + _spell("pytest", ".mark", ".skip", ", ", "pytest", ".mark", ".xfail", ","),
        ]
        result = run_diff_guard("\n".join(lines) + "\n")
        markers = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert len(markers) == 2
        assert {marker.line for marker in markers} == {101}

    def test_addopts_narrowing_reports_the_real_config_line(self) -> None:
        lines = [
            "diff --git a/pytest.ini b/pytest.ini",
            "--- a/pytest.ini",
            "+++ b/pytest.ini",
            "@@ -5,1 +5,2 @@",
            " [pytest]",
            "+" + _spell("addopts", " = --collect-only"),
        ]
        result = run_diff_guard("\n".join(lines) + "\n")
        narrowed = next(
            f for f in result.findings if f.message.startswith("test collection narrowed")
        )
        # The hunk starts at line 5; one context line runs first, so the
        # addopts line is REAL file line 6.
        assert narrowed.line == 6

    def test_config_surface_narrowing_reports_the_real_config_line(self) -> None:
        lines = [
            "diff --git a/.pytest.toml b/.pytest.toml",
            "--- a/.pytest.toml",
            "+++ b/.pytest.toml",
            "@@ -9,1 +9,2 @@",
            " [pytest]",
            "+" + 'testpaths = ["docs"]',
        ]
        result = run_diff_guard("\n".join(lines) + "\n")
        narrowed = next(
            f for f in result.findings if f.rule_id == "GATE-DG-009" and "config" in f.message
        )
        assert narrowed.line == 10

    def test_removed_lines_weakening_reports_the_first_removed_line(self) -> None:
        lines = [
            "diff --git a/tests/test_a.py b/tests/test_a.py",
            "--- a/tests/test_a.py",
            "+++ b/tests/test_a.py",
            "@@ -40,3 +40,1 @@",
            " ctx1",
            "-assert 1 == 1",
            "-x = 2",
        ]
        result = run_diff_guard("\n".join(lines) + "\n")
        weakened = next(f for f in result.findings if f.rule_id == "GATE-DG-009")
        # The hunk's old side starts at line 40; one context line runs
        # first, so the first removed line is REAL old-file line 41.
        assert weakened.line == 41
