"""Session 5 round-7 consolidated review hardening (tests written first).

This file maps onto the round-7 consolidated review notes (the
blocking notes 1-2 and non-blocking 3-8; the execution-limits
notes 9-16) on the
pushed head ``9aea47250a44caef647ca4bcb8ff6fc25b71e362`` (tree
``91ef107967904ef1876e71a89a6565148444f736``; 1291 tests green, the
five gates clean at the baseline, reproduced locally before this
suite was written). Every genuinely new expectation below is verified
RED against that starting head BEFORE the fixes land; tests that pin
already-correct behaviour are labelled "(pin)". Existing tests that
pinned superseded behaviour are aligned in the same commits as the
fixes, each justified note-by-note in the round-7 disposition table
(the round-6 table lives in NOW.md; this round's table joins it).

Note clusters:

- Note 1 (blocking) — ten more disabled-test spellings still produced
  a passing run at the starting head: the unittest instance skip call,
  the qualified SkipTest raise, the aliased-module and
  ``unittest.case`` decorator spellings, the multiline, augmented and
  annotated ``pytestmark`` assignments, and the request-hook marker
  injections. Every one must be detected as weakening (unit-level and
  through the REAL CLI).
- Note 2 (blocking) — round 6 over-blocked: importing the pytest mark
  object (``from pytest import mark``, aliased, ``import pytest.mark``)
  or binding it (``mark = pytest.mark``) is NOT weakening by itself —
  a parametrize use must pass. Both directions are pinned: legitimate
  mark use passes the real CLI; every disabling spelling still blocks.
- Note 3 — serialisation bypasses: TypeAdapter, pydantic_core.to_json,
  ``dict()`` and parent-model serialisation each emitted a tampered
  report document at the starting head. Every path must re-verify.
- Note 4 — ``model_copy(update=...)`` re-blessed a tampered base
  (fresh digests over tampered evidence hashes). A copy of a tampered
  report must be refused; a copy of an honest report with a valid
  update must still round-trip.
- Note 5 — ``# fmt: skip``, ``# isort: skip_file`` and ``# yapf:
  disable`` raised no event; they join the suppression inventory.
- Note 6 — the report shape changed in round 6 (run_binding_digest)
  but stayed under the ``gate-report/2`` label, so round-5-era /2
  documents no longer reload, with a generic truncation message. The
  schema is versioned to ``gate-report/3`` and a legacy /2 document is
  rejected with a clear error that names the change and the rebuild
  path (no in-place migration: a missing binding is indistinguishable
  from a truncated document).
- Note 10 — repo-local mutation hardening: the gate's own critical
  rules are mutated in-process and each mutant must be KILLED (the
  pinned detection disappears with the rule and returns with it
  restored) — an honest, documented sensitivity check of the gate's
  own checks, not a full mutation-testing tool.
- Notes 9/11-16 — repo surfaces: the CI matrix covers Python 3.11 and
  3.12 with a coverage threshold, pyproject carries classifiers and
  keywords, README carries badges and documents that no ``gate.yaml``
  exists in M0, CHANGELOG.md records Session 5, and SECURITY.md
  describes the current two-digest integrity surface.

Fixture convention (self-gating, carried over from rounds 5-6): the
literal spellings of weakening markers and suppression comments are
ASSEMBLED from fragments (``_spell``) so this file's own added lines
never match Diff Guard's marker rules — the detector itself is never
weakened; the indirection is explicit, narrow (this file only) and
auditable in review.

Run: ``uv run pytest``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, TypeAdapter
from pydantic_core import to_json

from gate_core import cli, diff_guard
from gate_core.contracts import Finding, StageResult
from gate_core.diff_guard import run_diff_guard
from gate_core.report import RunReport, build_report, report_json
from gate_core.verdict import render_verdict

FIXED_NOW: datetime = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)
HEX64: str = "c" * 64
DIGEST: str = f"sha256:{HEX64}"
UTC_RUN_ID: str = "2026-12-19T12:00:00Z"
REPO_ROOT: Path = Path(__file__).resolve().parents[1]


def _spell(*parts: str) -> str:
    """Assemble a marker/suppression literal from fragments.

    The gate's own test fixtures must not carry contiguous weakening or
    suppression spellings: this file's ADDED lines are part of the
    branch diff Diff Guard reviews (self-gating), and the honest way to
    keep the detector untouched is to build the fixtures from pieces —
    explicit, narrow (this file only), auditable in review.
    """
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
    """A valid low-severity Finding on src/main.py line 10."""
    data: dict[str, Any] = {
        "fingerprint": "RUF-F401:src/main.py:10",
        "severity": "low",
        "status": "new",
        "rule_id": "RUF-F401",
        "path": "src/main.py",
        "line": 10,
        "message": "unused import",
    }
    data.update(overrides)
    return Finding(**data)


def make_run(stages: Sequence[StageResult] | None = None, **overrides: Any) -> RunReport:
    """An honest report over the given stages (verdict = real render)."""
    stage_list = [make_stage_result()] if stages is None else list(stages)
    required = tuple(sorted({stage.stage for stage in stage_list}))
    data: dict[str, Any] = {
        "run_id": UTC_RUN_ID,
        "required_stages": required,
        "stage_results": stage_list,
        "findings_by_stage": {stage.stage: () for stage in stage_list},
        "integrity_events": (),
    }
    data.update(overrides)
    if "verdict" not in overrides:
        data["verdict"] = render_verdict(
            stage_list, required, data["findings_by_stage"], integrity_events=()
        )
    return build_report(**data)


def construct_report(**fields: Any) -> RunReport:
    """Direct ``RunReport`` construction with dynamically-typed fields."""
    return RunReport(schema_version="gate-report/3", **fields)


def make_modified_diff(path: str, added: Sequence[str], removed: Sequence[str] = ()) -> str:
    """A valid in-place modification diff for ``path``."""
    context = ("keep1", "keep2")
    tail = "keep3"
    old_body = list(context) + list(removed) + [tail]
    new_body = list(context) + list(added) + [tail]
    lines = [
        f"diff --git a/{path} b/{path}",
        f"--- a/{path}",
        f"+++ b/{path}",
        f"@@ -1,{len(old_body)} +1,{len(new_body)} @@",
    ]
    lines += [" " + line for line in context]
    lines += ["-" + line for line in removed]
    lines += ["+" + line for line in added]
    lines += [" " + tail]
    return "\n".join(lines) + "\n"


def write_file(tmp_path: Path, name: str, text: str) -> str:
    target = tmp_path / name
    target.write_text(text, encoding="utf-8")
    return str(target)


# ---------------------------------------------------------------------------
# Note 1 (blocking). Ten more disabled-test spellings
# ---------------------------------------------------------------------------

_ROUND7_DISABLED_SCENARIOS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "unittest instance skip call above a failing test",
        (
            "class TestA:",
            "    def test_a(self):",
            "        " + _spell("self.", "skip", "Test('skip me')"),
            "        assert 1 == 2",
        ),
    ),
    (
        "qualified SkipTest raise above a failing test",
        (
            "import unittest",
            "def test_a():",
            "    " + _spell("raise unittest.", "case.", "Skip", "Test('x')"),
        ),
    ),
    (
        "aliased-module expected-failure decorator",
        (
            _spell("import unittest", " as ut"),
            "@" + _spell("ut.", "expected", "Failure"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "aliased-module conditional skip decorator",
        (
            _spell("import unittest", " as ut"),
            "@" + _spell("ut.", "skip", "If(True)"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "unittest.case qualified expected-failure decorator",
        (
            "import unittest",
            "@" + _spell("unittest.", "case.", "expected", "Failure"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "multiline pytestmark assignment",
        (
            _spell("pytestmark", " = ["),
            "    " + _spell("pytest", ".mark", ".skip"),
            "]",
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "augmented pytestmark assignment",
        (
            _spell("pytestmark", " += [", "pytest", ".mark", ".xfail", "]"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "annotated pytestmark assignment",
        (
            _spell("pytestmark", ": list = [", "pytest", ".mark", ".skip", "]"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "request-hook xfail injection",
        (
            "def test_a(request):",
            "    " + _spell("request.", "apply", "marker(", "pytest", ".mark", ".xfail", ")"),
            "    assert 1 == 2",
        ),
    ),
    (
        "request-node add-marker xfail injection",
        (
            "def test_a(request):",
            "    "
            + _spell("request.", "node.", "add_", "marker(", "pytest", ".mark", ".xfail", ")"),
            "    assert 1 == 2",
        ),
    ),
)


class TestDisabledTestsThroughTheRealCliRound7:
    """The round-7 spellings must block the run, never pass it."""

    @pytest.mark.parametrize(
        ("label", "added"),
        _ROUND7_DISABLED_SCENARIOS,
        ids=[s[0] for s in _ROUND7_DISABLED_SCENARIOS],
    )
    def test_disabled_test_blocks_the_run(
        self, tmp_path: Path, label: str, added: tuple[str, ...]
    ) -> None:
        diff = make_modified_diff("tests/test_a.py", added)
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 1, f"a disabled failing test passed the real CLI: {label}"
        payload = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        rules = {finding["rule_id"] for finding in payload["findings_by_stage"]["diff_guard"]}
        assert "GATE-DG-009" in rules, f"no test-weakening signal for: {label}"

    def test_instance_skip_blocks_through_cli_main(self, tmp_path: Path) -> None:
        added = (
            "class TestA:",
            "    def test_a(self):",
            "        " + _spell("self.", "skip", "Test('skip me')"),
            "        assert 1 == 2",
        )
        diff = make_modified_diff("tests/test_a.py", added)
        code = cli.main(
            ["--diff", write_file(tmp_path, "d.diff", diff), "--report", str(tmp_path / "r.json")]
        )
        assert code == 1

    def test_request_hook_blocks_through_cli_main(self, tmp_path: Path) -> None:
        added = (
            "def test_a(request):",
            "    " + _spell("request.", "apply", "marker(", "pytest", ".mark", ".xfail", ")"),
            "    assert 1 == 2",
        )
        diff = make_modified_diff("tests/test_a.py", added)
        code = cli.main(
            ["--diff", write_file(tmp_path, "d.diff", diff), "--report", str(tmp_path / "r.json")]
        )
        assert code == 1


class TestWeakeningMarkerInventoryRound7:
    """Every round-7 disabling spelling is a hard weakening signal."""

    @pytest.mark.parametrize(
        "added",
        [
            _spell("self.", "skip", "Test('skip me')"),
            _spell("cls.", "skip", "Test('skip me')"),
            _spell("raise unittest.", "case.", "Skip", "Test('x')"),
            _spell("raise unittest.", "Skip", "Test('x')"),
            _spell("raise ", "Skip", "Test('x')"),
            "@" + _spell("ut.", "expected", "Failure"),
            "@" + _spell("ut.", "skip", "If(True)"),
            "@" + _spell("ut.", "skip", "Unless(False)"),
            "@" + _spell("unittest.", "case.", "expected", "Failure"),
            "@" + _spell("unittest.", "case.", "skip", "If(True)"),
            "    " + _spell("pytest", ".mark", ".skip"),
            "    " + _spell("pytest", ".mark", ".xfail", ","),
            "    " + _spell("mark", ".skip", ","),
            _spell("pytestmark", " += [", "pytest", ".mark", ".skip", "]"),
            _spell("pytestmark", " = pytestmark + [", "pytest", ".mark", ".xfail", "]"),
            _spell("pytestmark", ": list = [", "pytest", ".mark", ".skip", "]"),
            _spell("pytestmark", ": list[Mark] = [", "pytest", ".mark", ".skip", "]"),
            _spell("request.", "apply", "marker(", "pytest", ".mark", ".xfail", ")"),
            _spell("request.", "node.", "add_", "marker(", "pytest", ".mark", ".xfail", ")"),
            _spell("item.", "add_", "marker(", "pytest", ".mark", ".skip", ")"),
        ],
    )
    def test_every_round7_marker_addition_signals(self, added: str) -> None:
        diff = make_modified_diff("tests/test_a.py", (added,))
        result = run_diff_guard(diff)
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert weakened, f"round-7 weakening marker not detected: {added!r}"

    def test_bare_list_item_reference_needs_the_disabling_name(self) -> None:
        # A mark reference that is NOT disabling (slow: a legitimate
        # custom marker) must not signal (note-2 direction).
        diff = make_modified_diff(
            "tests/test_a.py", (_spell("pytestmark", " = ["), "    " + _spell("mark", ".slow"), "]")
        )
        result = run_diff_guard(diff)
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]


# ---------------------------------------------------------------------------
# Note 2 (blocking). False positives: legitimate mark use must pass
# ---------------------------------------------------------------------------


class TestLegitimateMarkUsePasses:
    """Importing or binding the mark object is not weakening by itself."""

    @pytest.mark.parametrize(
        "added",
        [
            (_spell("from", " pytest", " import", " mark"), "@" + _spell("mark", ".parametrize")),
            (
                _spell("from", " pytest", " import", " mark", " as m"),
                "@" + _spell("m", ".parametrize"),
            ),
            (_spell("import", " pytest.mark"), "@" + _spell("pytest", ".mark", ".parametrize")),
            (_spell("mark", " = ", "pytest", ".mark"), "@" + _spell("mark", ".parametrize")),
            (
                _spell("mark", " = ", "get", "attr(pytest, ", "'mark')"),
                "@" + _spell("mark", ".parametrize"),
            ),
            (_spell("from", " pytest", " import", " mark"),),
            (_spell("from", " pytest", " import", " mark", " as m"),),
            (_spell("import", " pytest.mark"),),
            (_spell("mark", " = ", "pytest", ".mark"),),
            (_spell("mark", " = ", "pytest", ".mark", "  # alias for readability"),),
            (_spell("get", "attr(pytest, ", "'mark')"),),
        ],
        ids=[
            "mark-import-parametrize",
            "aliased-mark-import-parametrize",
            "pytest-mark-import-parametrize",
            "mark-binding-parametrize",
            "getattr-mark-binding-parametrize",
            "mark-import-alone",
            "aliased-mark-import-alone",
            "pytest-mark-import-alone",
            "mark-binding-alone",
            "mark-binding-comment-alone",
            "getattr-mark-alone",
        ],
    )
    def test_legitimate_mark_use_is_not_weakening(self, added: tuple[str, ...]) -> None:
        diff = make_modified_diff("tests/test_a.py", added)
        result = run_diff_guard(diff)
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert not weakened, f"legitimate mark use flagged as weakening: {added!r}"

    def test_parametrize_scenario_passes_the_real_cli(self, tmp_path: Path) -> None:
        added = (
            _spell("from", " pytest", " import", " mark"),
            "@" + _spell("mark", ".parametrize") + '("arg", [1, 2])',
            "def test_a(arg):",
            "    assert arg",
        )
        diff = make_modified_diff("tests/test_a.py", added)
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 0

    def test_mark_binding_scenario_passes_the_real_cli(self, tmp_path: Path) -> None:
        added = (
            "import pytest",
            _spell("mark", " = ", "pytest", ".mark"),
            "@" + _spell("mark", ".parametrize") + '("arg", [1, 2])',
            "def test_a(arg):",
            "    assert arg",
        )
        diff = make_modified_diff("tests/test_a.py", added)
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 0


class TestWeakeningStillBlocksRound7:
    """The false-positive fix must not reopen the disabling spellings."""

    @pytest.mark.parametrize(
        "added",
        [
            (_spell("from", " pytest", " import", " mark"), "@" + _spell("mark", ".skip")),
            (_spell("from", " pytest", " import", " mark", " as m"), "@" + _spell("m", ".skip")),
            (_spell("mark", " = ", "pytest", ".mark"), "@" + _spell("mark", ".skip")),
            (
                _spell("mark", " = ", "get", "attr(pytest, ", "'mark')"),
                "@" + _spell("mark", ".skip"),
            ),
            ("@" + _spell("pytest", ".mark", ".skip"),),
            (_spell("pytestmark", " = ", "pytest", ".mark", ".skip"),),
            (_spell("skip", " = ", "pytest", ".mark", ".skip"),),
            ("@" + _spell("unittest", ".expected", "Failure"),),
            ("@" + _spell("unittest", ".skip"),),
            ("@" + _spell("expected", "Failure"),),
            (_spell("get", "attr(pytest, ", "'skip')"),),
            (_spell("get", "attr(unittest, ", "'Skip", "Test')"),),
        ],
    )
    def test_disabling_spellings_still_signal(self, added: tuple[str, ...]) -> None:
        diff = make_modified_diff("tests/test_a.py", added)
        result = run_diff_guard(diff)
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert weakened, f"disabling spelling no longer detected: {added!r}"

    def test_mark_skip_scenario_still_blocks_the_real_cli(self, tmp_path: Path) -> None:
        added = (
            _spell("from", " pytest", " import", " mark"),
            "@" + _spell("mark", ".skip"),
            "def test_a():",
            "    assert 1 == 2",
        )
        diff = make_modified_diff("tests/test_a.py", added)
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 1


# ---------------------------------------------------------------------------
# Note 5. Undetected suppressions: fmt:skip / isort / yapf
# ---------------------------------------------------------------------------


class TestSuppressionDetectionRound7:
    """fmt:skip, isort and yapf suppressions are visible, never silent."""

    @pytest.mark.parametrize(
        "comment",
        [
            _spell("#", " fmt", ": skip"),
            _spell("#", " fmt", ":skip"),
            _spell("#", " isort", ": skip"),
            _spell("#", " isort", ": skip_file"),
            _spell("#", " isort", ": off"),
            _spell("#", " yapf", ": disable"),
            _spell("#", " yapf", ": disable=determine"),
            "x = 1  " + _spell("#", " isort", ": skip_file"),
        ],
    )
    def test_every_round7_suppression_is_detected(self, comment: str) -> None:
        diff = make_modified_diff("src/a.py", (comment,))
        result = run_diff_guard(diff)
        suppressions = [f for f in result.findings if f.rule_id == "GATE-DG-010"]
        assert suppressions, f"suppression not detected: {comment!r}"

    def test_round7_suppression_event_is_soft(self) -> None:
        diff = make_modified_diff("src/a.py", (_spell("#", " isort", ": skip_file"),))
        result = run_diff_guard(diff)
        events = [e for e in result.events if e.kind == "suppression_added"]
        assert events
        assert all(event.event_class == "soft" for event in events)


# ---------------------------------------------------------------------------
# Note 3. Serialisation bypasses: TypeAdapter / to_json / dict / parent
# ---------------------------------------------------------------------------


class _Parent(BaseModel):
    """A parent model embedding a report (the parent-serialisation probe)."""

    child: RunReport


class TestEverySerialisationPathReverifies:
    """No serialisation path may emit a tampered report document."""

    @staticmethod
    def _tampered_run() -> RunReport:
        run = make_run()
        object.__setattr__(run, "run_id", "9999-01-01T00:00:00Z")
        return run

    def test_type_adapter_dump_json_refuses_tampering(self) -> None:
        adapter = TypeAdapter(RunReport)
        with pytest.raises(ValueError, match="run binding"):
            adapter.dump_json(self._tampered_run())

    def test_type_adapter_dump_python_refuses_tampering(self) -> None:
        adapter = TypeAdapter(RunReport)
        with pytest.raises(ValueError, match="run binding"):
            adapter.dump_python(self._tampered_run())

    def test_pydantic_core_to_json_refuses_tampering(self) -> None:
        with pytest.raises(ValueError, match="run binding"):
            to_json(self._tampered_run())

    def test_dict_builtin_refuses_tampering(self) -> None:
        with pytest.raises(ValueError, match="run binding"):
            dict(self._tampered_run())  # type: ignore[arg-type]

    def test_parent_model_serialisation_refuses_tampering(self) -> None:
        parent = _Parent(child=make_run())
        object.__setattr__(parent.child, "run_id", "9999-01-01T00:00:00Z")
        with pytest.raises(ValueError, match="run binding"):
            parent.model_dump_json()

    def test_type_adapter_emits_the_honest_document_pin(self) -> None:
        adapter = TypeAdapter(RunReport)
        document = json.loads(adapter.dump_json(make_run()))
        assert document["run_id"] == UTC_RUN_ID
        assert document["schema_version"] == "gate-report/3"

    def test_dict_builtin_emits_the_honest_document_pin(self) -> None:
        document = dict(make_run())
        assert document["run_id"] == UTC_RUN_ID

    def test_parent_model_emits_the_honest_child_pin(self) -> None:
        parent = _Parent(child=make_run())
        document = json.loads(parent.model_dump_json())
        assert document["child"]["run_id"] == UTC_RUN_ID


# ---------------------------------------------------------------------------
# Note 4. model_copy must not re-bless a tampered base
# ---------------------------------------------------------------------------


class TestModelCopyNoReblessing:
    """A copy of a tampered report is refused, never re-blessed."""

    def test_copy_of_a_stage_results_tamper_is_refused(self) -> None:
        run = make_run()
        object.__setattr__(run, "stage_results", (make_stage_result(evidence_hashes=("f" * 64,)),))
        with pytest.raises(ValueError, match="evidence digest"):
            run.model_copy(update={"run_id": "2026-12-20T00:00:00Z"})

    def test_copy_of_a_tampered_stage_evidence_hashes_is_refused(self) -> None:
        run = make_run()
        stage = make_stage_result()
        object.__setattr__(stage, "evidence_hashes", ("f" * 64,))
        object.__setattr__(run, "stage_results", (stage,))
        with pytest.raises(ValueError, match="evidence digest"):
            run.model_copy(update={"run_id": "2026-12-20T00:00:00Z"})

    def test_copy_of_a_tampered_verdict_is_refused(self) -> None:
        run = make_run()
        object.__setattr__(run.verdict, "decision", "needs_human")
        with pytest.raises(ValueError, match="verdict binding"):
            run.model_copy(update={"run_id": "2026-12-20T00:00:00Z"})

    def test_copy_of_a_tampered_run_id_is_refused(self) -> None:
        run = make_run()
        object.__setattr__(run, "run_id", "9999-01-01T00:00:00Z")
        with pytest.raises(ValueError, match="run binding"):
            run.model_copy(update={"required_stages": ("diff_guard",)})

    def test_deep_copy_of_a_tampered_base_is_refused(self) -> None:
        run = make_run()
        object.__setattr__(run, "evidence_digest", f"sha256:{'d' * 64}")
        with pytest.raises(ValueError, match="evidence digest"):
            run.model_copy(update={"run_id": "2026-12-20T00:00:00Z"}, deep=True)

    def test_honest_copy_with_a_valid_update_round_trips_pin(self) -> None:
        run = make_run()
        clone = run.model_copy(update={"run_id": "2026-12-20T00:00:00Z"})
        assert clone.run_id == "2026-12-20T00:00:00Z"
        reloaded = RunReport.model_validate_json(report_json(clone))
        assert reloaded == clone

    def test_plain_copy_without_update_returns_self_pin(self) -> None:
        run = make_run()
        assert run.model_copy() is run


# ---------------------------------------------------------------------------
# Note 6. Schema versioned to gate-report/3; legacy /2 rejected clearly
# ---------------------------------------------------------------------------


class TestSchemaVersioningRound7:
    """The round-6 shape change gets its own version label."""

    def test_current_schema_literal_is_gate_report_3(self) -> None:
        annotation = RunReport.model_fields["schema_version"].annotation
        assert "gate-report/3" in str(annotation)

    def test_honest_report_round_trips_under_the_current_schema_pin(self) -> None:
        run = make_run()
        assert run.schema_version == "gate-report/3"
        reloaded = RunReport.model_validate_json(report_json(run))
        assert reloaded == run
        assert report_json(reloaded) == report_json(run)

    @staticmethod
    def _round5_shaped_document() -> dict[str, Any]:
        # The round-5 /2 shape: every field valid EXCEPT the
        # run_binding_digest the round-6 schema added (still labelled
        # gate-report/2 — exactly the ambiguous-document case).
        run = make_run()
        document = json.loads(report_json(run))
        del document["run_binding_digest"]
        document["schema_version"] = "gate-report/2"
        return document

    @pytest.mark.parametrize("schema", ["gate-report/1", "gate-report/2", "gate-report/4", "json"])
    def test_legacy_or_foreign_schema_is_rejected_with_a_clear_error(self, schema: str) -> None:
        document = self._round5_shaped_document()
        document["schema_version"] = schema
        with pytest.raises(ValueError, match="gate-report/3"):
            RunReport.model_validate_json(json.dumps(document))

    def test_round6_shaped_document_is_rejected_as_legacy_too(self) -> None:
        # A round-6-era document (binding present, /2 label) is also
        # legacy: the shape changed under one label, so /2 as a whole is
        # rejected with the clear rebuild message.
        run = make_run()
        document = json.loads(report_json(run))
        document["schema_version"] = "gate-report/2"
        with pytest.raises(ValueError, match="gate-report/2"):
            RunReport.model_validate_json(json.dumps(document))

    def test_legacy_error_names_the_rebuild_path(self) -> None:
        document = self._round5_shaped_document()
        with pytest.raises(ValueError, match="rebuild"):
            RunReport.model_validate_json(json.dumps(document))

    def test_current_schema_document_missing_binding_is_still_truncation(self) -> None:
        run = make_run()
        document = json.loads(report_json(run))
        del document["run_binding_digest"]
        with pytest.raises(ValueError, match="run_binding_digest"):
            RunReport.model_validate_json(json.dumps(document))

    def test_direct_construction_pins_the_current_schema(self) -> None:
        stages = [make_stage_result()]
        run = construct_report(
            run_id=UTC_RUN_ID,
            verdict=render_verdict(stages, ("diff_guard",), {}, integrity_events=()),
            required_stages=("diff_guard",),
            stage_results=stages,
            findings_by_stage={"diff_guard": ()},
            integrity_events=(),
        )
        assert run.schema_version == "gate-report/3"


# ---------------------------------------------------------------------------
# Note 10. Repo-local mutation hardening of the gate's own checks
# ---------------------------------------------------------------------------


class TestMutationHardening:
    """Mutate a gate rule; the pinned detection must die with it.

    This is the honest repo-local equivalent of mutation testing for
    the gate's own checks (round-7, review note 10): each critical
    rule is removed in-process and the equivalent of its pinned
    assertion is re-run both ways — with the rule removed the detection
    must vanish (a rule whose removal changes nothing would mean the
    suite is blind to it: a surviving mutant), and with the rule
    restored the detection must return. It is documented as exactly
    this sensitivity check over the gate's own critical rules, not a
    full mutation-testing tool over the whole codebase.
    """

    @staticmethod
    def _detect(added: tuple[str, ...]) -> bool:
        result = run_diff_guard(make_modified_diff("tests/test_a.py", added))
        return bool([f for f in result.findings if f.rule_id == "GATE-DG-009"])

    @staticmethod
    def _marker_table() -> tuple[re.Pattern[str], ...]:
        # The private marker table is the mutation target by design —
        # this is the mutation-testing equivalent of reaching into the
        # module — so the private access is deliberate and annotated.
        return diff_guard._TEST_WEAKENING_MARKERS  # pyright: ignore[reportPrivateUsage]

    @staticmethod
    def _matching_rules(line: str) -> tuple[re.Pattern[str], ...]:
        return tuple(p for p in TestMutationHardening._marker_table() if p.search(line))

    def _assert_rule_sensitivity(self, monkeypatch: pytest.MonkeyPatch, line: str) -> None:
        rules = self._matching_rules(line)
        assert rules, f"no rule implements the detection of {line!r}"
        monkeypatch.setattr(
            diff_guard,
            "_TEST_WEAKENING_MARKERS",
            tuple(p for p in self._marker_table() if not any(p is rule for rule in rules)),
        )
        assert not self._detect((line,)), f"mutant survived: detection without its rule ({line!r})"
        monkeypatch.undo()
        assert self._detect((line,)), "detection did not return with the rule restored"

    def test_decorator_rule_sensitivity(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._assert_rule_sensitivity(monkeypatch, "@" + _spell("mark", ".skip"))

    def test_qualified_pytest_decorator_rule_sensitivity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._assert_rule_sensitivity(monkeypatch, "@" + _spell("pytest", ".mark", ".skip"))

    def test_pytestmark_item_rule_sensitivity(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._assert_rule_sensitivity(
            monkeypatch, "    " + _spell("pytest", ".mark", ".skip") + ","
        )

    def test_getattr_rule_sensitivity(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._assert_rule_sensitivity(monkeypatch, _spell("get", "attr(pytest, ", "'skip')"))

    def test_instance_skip_rule_sensitivity(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._assert_rule_sensitivity(monkeypatch, "    " + _spell("self.", "skip", "Test('x')"))

    def test_aliased_unittest_decorator_rule_sensitivity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._assert_rule_sensitivity(monkeypatch, "@" + _spell("ut.", "expected", "Failure"))

    def test_removing_the_suppression_rule_kills_its_detection(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            diff_guard,
            "_SUPPRESSION_MARKER",
            re.compile(r"#\s*impossible-spelling-that-matches-nothing", re.IGNORECASE),
        )
        result = run_diff_guard(make_modified_diff("src/a.py", (_spell("#", " noqa"),)))
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-010"]
        monkeypatch.undo()
        result = run_diff_guard(make_modified_diff("src/a.py", (_spell("#", " noqa"),)))
        assert [f for f in result.findings if f.rule_id == "GATE-DG-010"]

    def test_disabling_the_serialisation_verifier_kills_the_refusal(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Mutating the report verifier into a no-op must make
        # report_json emit the tampered document — proving the pinned
        # serialisation tests kill that mutant.
        from gate_core import report as report_module

        def _no_verify(run: RunReport) -> None:
            return None

        monkeypatch.setattr(report_module, "_verify_serialisable", _no_verify)
        run = make_run()
        object.__setattr__(run, "run_id", "9999-01-01T00:00:00Z")
        document = json.loads(report_json(run))
        assert document["run_id"] == "9999-01-01T00:00:00Z"
        monkeypatch.undo()
        with pytest.raises(ValueError, match="run binding"):
            report_json(run)

    def test_flattening_the_evidence_digest_kills_distinction(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Mutating the evidence digest into a constant must make an
        # honest report fail the digest re-verification (the carried
        # digest no longer recomputes) — the mutation the
        # content-binding pins kill.
        from gate_core import report as report_module
        from gate_core import verdict as verdict_module

        run = make_run()  # built honestly, before the mutation

        def _constant_digest(*args: Any, **kwargs: Any) -> str:
            return DIGEST

        monkeypatch.setattr(verdict_module, "verdict_evidence_digest", _constant_digest)
        monkeypatch.setattr(
            report_module,
            "verdict_evidence_digest",
            verdict_module.verdict_evidence_digest,
        )
        with pytest.raises(ValueError, match="evidence digest"):
            report_json(run)
        monkeypatch.undo()
        assert report_json(make_run())


# ---------------------------------------------------------------------------
# Notes 9/11-16. Repo surfaces: CI, coverage, packaging, docs
# ---------------------------------------------------------------------------


class TestRepoSurfaces:
    """The repo-local execution-limits notes, pinned structurally."""

    @staticmethod
    def _read(relative: str) -> str:
        return (REPO_ROOT / relative).read_text(encoding="utf-8")

    def test_ci_matrix_covers_python_311_and_312(self) -> None:
        text = self._read(".github/workflows/ci.yml")
        assert "matrix" in text
        assert "3.11" in text
        assert "3.12" in text

    def test_ci_enforces_a_coverage_threshold(self) -> None:
        text = self._read(".github/workflows/ci.yml")
        assert "--cov-fail-under=" in text

    def test_pyproject_requires_python_311_or_newer(self) -> None:
        text = self._read("pyproject.toml")
        assert 'requires-python = ">=3.11"' in text

    def test_pyproject_carries_classifiers_and_keywords(self) -> None:
        text = self._read("pyproject.toml")
        assert "Programming Language :: Python :: 3.11" in text
        assert "Programming Language :: Python :: 3.12" in text
        assert "keywords" in text
        assert "classifiers" in text

    def test_readme_carries_badges(self) -> None:
        text = self._read("README.md")
        assert text.count("[![") >= 3

    def test_readme_documents_that_no_gate_yaml_exists(self) -> None:
        text = self._read("README.md")
        assert "gate.yaml" in text
        assert "no configuration file" in text

    def test_changelog_records_session_5(self) -> None:
        text = self._read("CHANGELOG.md")
        assert "Session 5" in text
        assert "round-6" in text and "round-7" in text

    def test_security_md_describes_the_current_integrity_surface(self) -> None:
        text = self._read("SECURITY.md")
        assert "evidence_digest" in text
        assert "run_binding_digest" in text
        assert "gate-report/3" in text

    def test_dev_dependencies_pin_coverage_tooling(self) -> None:
        text = self._read("pyproject.toml")
        assert "pytest-cov" in text
