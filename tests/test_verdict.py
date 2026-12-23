"""Tests for the M0 Session 4 verdict engine.

Written BEFORE the implementation (test-first rule in AGENTS.md): the first
run of this suite is red (missing module ``gate_core.verdict``), then green
after ``src/gate_core/verdict.py`` is implemented.

The module is imported as ``from gate_core import verdict`` and used
qualified, so the import block stays isort-stable whether or not the
implementation file exists yet.

Extended in Session 4.1 (cross-model review round 1): 32 new tests for
the five review fixes, written BEFORE the fixes (red first) — str/bytes
container rejection for ``required_stages`` and findings containers
(empty ones included), one-pass ``tuple()`` snapshots of every input
sequence and mapping (TOCTOU), fail-closed ``model_construct`` on both
models, and pins that a ``baseline``-status hard finding blocks by
documented intent.

Extended in Session 4.1 (review round 2, owner notes): 8 more tests for
the two owner-note fixes, written BEFORE the fixes (red first) — the
``render_verdict`` ``stage_results`` annotation widened from ``Sequence``
to ``Iterable`` (the runtime already accepted any one-shot iterable),
and ``model_construct``'s ``_fields_set`` accepting ``frozenset``
alongside ``set``.

Run: ``uv run pytest``
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator, Mapping
from typing import Any, ClassVar, get_type_hints

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from gate_core import verdict
from gate_core.contracts import Finding, StageResult

HEX64: str = "a" * 64
DIGEST: str = f"sha256:{HEX64}"
REQUIRED: tuple[str, ...] = ("lint", "tests")

STAGE_NAMES: tuple[str, ...] = ("lint", "tests", "audit", "build")
SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
OUTCOMES_WHEN_REQUIRED: tuple[str, ...] = ("passed", "failed", "skipped", "error")
OUTCOMES_WHEN_OPTIONAL: tuple[str, ...] = (
    "passed",
    "failed",
    "skipped",
    "error",
    "not_required",
)
HARD_SEVERITY_LIST: tuple[str, ...] = ("high", "critical")

STAGE_NAME_STRATEGY: st.SearchStrategy[str] = st.sampled_from(STAGE_NAMES)
REQUIRED_STRATEGY: st.SearchStrategy[tuple[str, ...]] = st.lists(
    STAGE_NAME_STRATEGY, max_size=4
).map(lambda names: tuple(sorted(set(names))))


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


@st.composite
def stage_result_strategy(draw: st.DrawFn) -> StageResult:
    """Any contract-valid StageResult over the fixed name domain."""
    required = draw(st.booleans())
    outcomes = OUTCOMES_WHEN_REQUIRED if required else OUTCOMES_WHEN_OPTIONAL
    return make_stage_result(
        stage=draw(STAGE_NAME_STRATEGY),
        required=required,
        outcome=draw(st.sampled_from(outcomes)),
    )


def draw_bad_bundle(
    data: st.DataObject,
    required: tuple[str, ...],
) -> tuple[StageResult, tuple[Finding, ...]]:
    """Draw a stage bundle whose own contribution is never a pass.

    A bundle is a (StageResult, findings) pair. Whatever the rest of the
    input looks like, this stage alone (with its findings attached to its
    own name) contributes at least ``needs_human`` strictness.
    """
    kind = data.draw(st.sampled_from(("failed", "error", "anomaly", "hard-finding")))
    if kind == "failed":
        return (
            make_stage_result(
                stage=data.draw(STAGE_NAME_STRATEGY),
                required=data.draw(st.booleans()),
                outcome="failed",
            ),
            (),
        )
    if kind == "error":
        return (
            make_stage_result(
                stage=data.draw(STAGE_NAME_STRATEGY),
                required=data.draw(st.booleans()),
                outcome="error",
            ),
            (),
        )
    if kind == "hard-finding":
        severity = data.draw(st.sampled_from(HARD_SEVERITY_LIST))
        return (
            make_stage_result(
                stage=data.draw(STAGE_NAME_STRATEGY),
                required=data.draw(st.booleans()),
                outcome="passed",
            ),
            (make_finding(severity=severity),),
        )
    # kind == "anomaly": a stage whose requiredness contradicts the run.
    if required:
        name = data.draw(st.sampled_from(required))
        anomaly = data.draw(st.sampled_from(("skipped", "not_required", "flag-mismatch")))
        if anomaly == "skipped":
            return make_stage_result(stage=name, required=True, outcome="skipped"), ()
        if anomaly == "not_required":
            return make_stage_result(stage=name, required=False, outcome="not_required"), ()
        return make_stage_result(stage=name, required=False, outcome="passed"), ()
    return (
        make_stage_result(
            stage=data.draw(STAGE_NAME_STRATEGY),
            required=True,
            outcome="passed",
        ),
        (),
    )


class TestPassPath:
    def test_all_required_stages_passed(self) -> None:
        result = verdict.render_verdict(
            [make_stage_result(), make_stage_result(stage="tests")], REQUIRED
        )
        assert result.decision == "pass"
        assert result.decision_trace[-1].endswith("-> pass")
        assert result.summary.total_stages == 2
        assert result.summary.trace_entries == 3

    def test_passed_stage_lines_follow_input_order(self) -> None:
        result = verdict.render_verdict(
            [make_stage_result(stage="tests"), make_stage_result()], REQUIRED
        )
        assert result.decision_trace[0].startswith("stage 'tests'")
        assert result.decision_trace[1].startswith("stage 'lint'")
        assert "outcome=passed" in result.decision_trace[0]

    def test_optional_passed_stage_still_passes(self) -> None:
        optional = make_stage_result(stage="audit", required=False)
        stages = [make_stage_result(), make_stage_result(stage="tests"), optional]
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.decision == "pass"
        assert "(optional)" in result.decision_trace[2]

    def test_optional_skipped_stage_is_needs_human(self) -> None:
        # Round-5 (A3): a skipped stage means the run is incomplete —
        # optional or not, a human decides; never a pass.
        optional = make_stage_result(stage="audit", required=False, outcome="skipped")
        stages = [make_stage_result(), make_stage_result(stage="tests"), optional]
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.decision == "needs_human"
        assert "outcome=skipped -> needs_human" in result.decision_trace[2]

    def test_optional_not_required_outcome_still_passes(self) -> None:
        optional = make_stage_result(stage="audit", required=False, outcome="not_required")
        stages = [make_stage_result(), make_stage_result(stage="tests"), optional]
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.decision == "pass"
        assert "outcome=not_required (optional stage)" in result.decision_trace[2]

    def test_soft_findings_do_not_block(self) -> None:
        findings = {"lint": (make_finding(), make_finding(severity="info"))}
        stages = [make_stage_result(), make_stage_result(stage="tests")]
        result = verdict.render_verdict(stages, REQUIRED, findings)
        assert result.decision == "pass"
        assert "non-blocking" in " ".join(result.decision_trace)
        assert "2 finding(s) (low=1, info=1) (non-blocking)" in " ".join(result.decision_trace)
        assert result.summary.soft_findings == 2
        assert result.summary.hard_findings == 0

    def test_no_required_stages_is_needs_human(self) -> None:
        # Round-5 (A3): a run that required nothing verified nothing as
        # mandatory — "not-required-only" stages are a human decision.
        result = verdict.render_verdict([make_stage_result(stage="audit", required=False)], ())
        assert result.decision == "needs_human"
        assert "no required stages: nothing was verified as mandatory" in result.decision_trace[-1]
        assert result.summary.required_stages == 0


class TestBlockRules:
    def test_failed_required_stage_blocks(self) -> None:
        result = verdict.render_verdict([make_stage_result(outcome="failed")], REQUIRED)
        assert result.decision == "block"
        assert "outcome=failed -> block" in result.decision_trace[0]

    def test_hard_finding_on_required_stage_blocks(self) -> None:
        findings = {"lint": (make_finding(severity="high"),)}
        result = verdict.render_verdict([make_stage_result()], REQUIRED, findings)
        assert result.decision == "block"
        assert "-> block" in result.decision_trace[1]

    def test_hard_finding_on_optional_stage_blocks(self) -> None:
        optional = make_stage_result(stage="audit", required=False)
        findings = {"audit": (make_finding(severity="critical"),)}
        result = verdict.render_verdict([optional], (), findings)
        assert result.decision == "block"
        assert result.summary.hard_findings == 1

    @pytest.mark.parametrize("severity", ["high", "critical"])
    def test_each_hard_severity_blocks(self, severity: str) -> None:
        findings = {"lint": (make_finding(severity=severity),)}
        result = verdict.render_verdict([make_stage_result()], REQUIRED, findings)
        assert result.decision == "block"

    def test_block_outranks_needs_human(self) -> None:
        stages = [
            make_stage_result(outcome="failed"),
            make_stage_result(stage="tests", outcome="skipped"),
        ]
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.decision == "block"

    def test_soft_findings_do_not_mute_failed_required(self) -> None:
        result = verdict.render_verdict(
            [make_stage_result(outcome="failed")], REQUIRED, {"lint": (make_finding(),)}
        )
        assert result.decision == "block"


class TestNeedsHumanRules:
    def test_empty_stage_list_needs_human(self) -> None:
        result = verdict.render_verdict([], REQUIRED)
        assert result.decision == "needs_human"
        assert "stage result list is empty" in result.decision_trace[0]
        assert result.summary.total_stages == 0

    def test_required_stage_skipped_needs_human(self) -> None:
        result = verdict.render_verdict([make_stage_result(outcome="skipped")], REQUIRED)
        assert result.decision == "needs_human"
        assert "outcome=skipped -> needs_human" in result.decision_trace[0]

    def test_required_stage_error_needs_human(self) -> None:
        result = verdict.render_verdict([make_stage_result(outcome="error")], REQUIRED)
        assert result.decision == "needs_human"
        assert "outcome=error -> needs_human" in result.decision_trace[0]

    def test_optional_stage_error_never_passes(self) -> None:
        optional = make_stage_result(stage="audit", required=False, outcome="error")
        result = verdict.render_verdict([optional], ())
        assert result.decision == "needs_human"
        assert "never pass" in result.decision_trace[0]

    def test_optional_stage_failed_needs_human_not_block(self) -> None:
        optional = make_stage_result(stage="audit", required=False, outcome="failed")
        result = verdict.render_verdict([optional], ())
        assert result.decision == "needs_human"
        assert "never pass" in result.decision_trace[0]

    def test_not_required_when_required_needs_human(self) -> None:
        stage = make_stage_result(stage="lint", required=False, outcome="not_required")
        result = verdict.render_verdict([stage], REQUIRED)
        assert result.decision == "needs_human"
        assert "not_required while stage is required" in result.decision_trace[0]

    def test_required_stage_missing_from_results_needs_human(self) -> None:
        result = verdict.render_verdict([make_stage_result()], REQUIRED)
        assert result.decision == "needs_human"
        assert "required stage 'tests' missing" in " ".join(result.decision_trace)
        assert result.summary.required_missing == 1

    def test_stage_declares_required_but_run_does_not(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ())
        assert result.decision == "needs_human"
        assert "declares required=True while the run does not require it" in " ".join(
            result.decision_trace
        )

    def test_stage_declares_optional_but_run_requires(self) -> None:
        stage = make_stage_result(required=False)
        result = verdict.render_verdict([stage], REQUIRED)
        assert result.decision == "needs_human"
        assert "declares required=False while the run requires it" in " ".join(
            result.decision_trace
        )


class TestDuplicateStageNames:
    def test_duplicate_names_never_pass_even_when_all_passed(self) -> None:
        stages = [make_stage_result(), make_stage_result(stage="tests"), make_stage_result()]
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.decision == "needs_human"
        assert "duplicate stage name 'lint' (2 results)" in result.decision_trace[0]
        assert result.summary.duplicate_stage_names == 1
        assert result.summary.total_stages == 3

    def test_duplicate_reason_precedes_stage_lines(self) -> None:
        stages = [make_stage_result(), make_stage_result()]
        result = verdict.render_verdict(stages, ("lint",))
        assert result.decision_trace[0].startswith("duplicate stage name 'lint'")
        assert result.decision_trace[1].startswith("stage 'lint'")
        assert result.decision_trace[2].startswith("stage 'lint'")

    def test_triple_duplicate_reports_result_count(self) -> None:
        stages = [make_stage_result(), make_stage_result(), make_stage_result()]
        result = verdict.render_verdict(stages, ("lint",))
        assert "(3 results)" in result.decision_trace[0]
        assert result.summary.duplicate_stage_names == 1
        assert result.summary.total_stages == 3

    def test_duplicate_with_hard_finding_blocks(self) -> None:
        findings = {"lint": (make_finding(severity="high"),)}
        stages = [make_stage_result(), make_stage_result()]
        result = verdict.render_verdict(stages, ("lint",), findings)
        assert result.decision == "block"

    def test_duplicate_optional_stage_needs_human(self) -> None:
        optional = make_stage_result(stage="audit", required=False)
        result = verdict.render_verdict([optional, optional], ())
        assert result.decision == "needs_human"
        assert "duplicate stage name 'audit' (2 results)" in result.decision_trace[0]

    def test_duplicate_name_findings_counted_once(self) -> None:
        findings = {"lint": (make_finding(), make_finding(severity="info"))}
        stages = [make_stage_result(), make_stage_result()]
        result = verdict.render_verdict(stages, ("lint",), findings)
        assert result.summary.soft_findings == 2
        finding_lines = [line for line in result.decision_trace if "finding(s)" in line]
        assert len(finding_lines) == 1


class TestOrphanFindings:
    def test_findings_for_unknown_stage_needs_human(self) -> None:
        findings = {"ghost": (make_finding(),)}
        result = verdict.render_verdict([make_stage_result()], REQUIRED, findings)
        assert result.decision == "needs_human"
        assert "findings attributed to unknown stage 'ghost'" in " ".join(result.decision_trace)
        assert result.summary.soft_findings == 1

    def test_hard_orphan_finding_blocks(self) -> None:
        findings = {"ghost": (make_finding(severity="critical"),)}
        result = verdict.render_verdict([make_stage_result()], REQUIRED, findings)
        assert result.decision == "block"
        assert result.summary.hard_findings == 1

    def test_orphan_lines_sorted_deterministically(self) -> None:
        findings = {"zeta": (make_finding(),), "alpha": (make_finding(),)}
        result = verdict.render_verdict([make_stage_result()], ("lint",), findings)
        orphan_lines = [line for line in result.decision_trace if "unknown stage" in line]
        assert orphan_lines[0].startswith("findings attributed to unknown stage 'alpha'")
        assert orphan_lines[1].startswith("findings attributed to unknown stage 'zeta'")

    def test_empty_orphan_key_still_flagged(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",), {"ghost": ()})
        assert result.decision == "needs_human"
        assert "unknown stage 'ghost'" in " ".join(result.decision_trace)


class TestStrictModel:
    def test_verdict_rejects_extra_fields(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        payload = json.loads(result.model_dump_json())
        payload["surprise"] = 1
        with pytest.raises(ValidationError, match="extra_forbidden"):
            verdict.Verdict.model_validate_json(json.dumps(payload))

    def test_summary_rejects_extra_fields(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        payload = json.loads(result.model_dump_json())
        payload["summary"]["surprise"] = 1
        with pytest.raises(ValidationError, match="extra_forbidden"):
            verdict.VerdictSummary.model_validate_json(json.dumps(payload["summary"]))

    def test_unknown_decision_value_rejected(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        payload = json.loads(result.model_dump_json())
        payload["decision"] = "maybe"
        with pytest.raises(ValidationError):
            verdict.Verdict.model_validate_json(json.dumps(payload))

    def test_mutation_rejected(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        with pytest.raises(ValidationError, match="frozen"):
            result.decision = "block"

    def test_summary_counts_must_be_ints(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        payload = json.loads(result.model_dump_json())
        payload["summary"]["hard_findings"] = "1"
        with pytest.raises(ValidationError):
            verdict.VerdictSummary.model_validate_json(json.dumps(payload["summary"]))

    def test_verdict_json_round_trip(self) -> None:
        result = verdict.render_verdict(
            [make_stage_result(), make_stage_result(stage="tests", outcome="failed")],
            REQUIRED,
            {"lint": (make_finding(severity="high"),)},
        )
        restored = verdict.Verdict.model_validate_json(result.model_dump_json())
        assert restored == result


class TestDeterminism:
    def test_same_input_identical_verdict(self) -> None:
        stages = [make_stage_result(), make_stage_result(stage="tests", outcome="error")]
        first = verdict.render_verdict(stages, REQUIRED)
        second = verdict.render_verdict(stages, REQUIRED)
        assert first == second
        assert first.decision_trace == second.decision_trace

    def test_required_set_order_irrelevant(self) -> None:
        stages = [make_stage_result(), make_stage_result(stage="tests")]
        assert verdict.render_verdict(stages, ("lint", "tests")) == verdict.render_verdict(
            stages, ("tests", "lint")
        )

    def test_decision_invariant_under_stage_permutation(self) -> None:
        stages = [
            make_stage_result(outcome="failed"),
            make_stage_result(stage="tests", outcome="skipped"),
            make_stage_result(stage="audit", required=False, outcome="error"),
        ]
        assert (
            verdict.render_verdict(stages, REQUIRED).decision
            == verdict.render_verdict(list(reversed(stages)), REQUIRED).decision
        )

    def test_missing_required_lines_sorted(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("zeta", "alpha", "lint"))
        missing_lines = [
            line for line in result.decision_trace if "missing from stage results" in line
        ]
        assert missing_lines[0].startswith("required stage 'alpha'")
        assert missing_lines[1].startswith("required stage 'zeta'")

    def test_inputs_not_mutated(self) -> None:
        stages = [make_stage_result(), make_stage_result(stage="tests", outcome="error")]
        expected_stages = [make_stage_result(), make_stage_result(stage="tests", outcome="error")]
        finding = make_finding()
        findings = {"lint": (finding,)}
        verdict.render_verdict(stages, ("lint", "tests"), findings)
        assert stages == expected_stages
        assert findings == {"lint": (finding,)}


class TestSummaryCounts:
    def test_stages_by_outcome_zero_filled(self) -> None:
        stages = [make_stage_result(outcome="failed"), make_stage_result(stage="tests")]
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.summary.stages_by_outcome == {
            "passed": 1,
            "failed": 1,
            "skipped": 0,
            "error": 0,
            "not_required": 0,
        }

    def test_findings_by_severity_zero_filled(self) -> None:
        findings = {"lint": (make_finding(severity="high"), make_finding(severity="info"))}
        result = verdict.render_verdict([make_stage_result()], ("lint",), findings)
        assert result.summary.findings_by_severity == {
            "info": 1,
            "low": 0,
            "medium": 0,
            "high": 1,
            "critical": 0,
        }
        assert result.summary.hard_findings == 1
        assert result.summary.soft_findings == 1

    def test_orphan_findings_counted_in_summary(self) -> None:
        findings = {"ghost": (make_finding(severity="critical"),)}
        result = verdict.render_verdict([make_stage_result()], ("lint",), findings)
        assert result.summary.hard_findings == 1
        assert result.summary.findings_by_severity["critical"] == 1

    def test_trace_entries_matches_trace_length(self) -> None:
        scenarios = (
            verdict.render_verdict([], ("lint",)),
            verdict.render_verdict([make_stage_result()], ("lint",), {"lint": (make_finding(),)}),
            verdict.render_verdict([make_stage_result(outcome="failed")], REQUIRED),
        )
        for result in scenarios:
            assert result.summary.trace_entries == len(result.decision_trace)

    def test_empty_input_summary(self) -> None:
        result = verdict.render_verdict([], ("lint",))
        assert result.summary.total_stages == 0
        assert result.summary.required_stages == 1
        assert result.summary.required_missing == 1
        assert result.summary.duplicate_stage_names == 0
        assert result.summary.stages_by_outcome == {
            "passed": 0,
            "failed": 0,
            "skipped": 0,
            "error": 0,
            "not_required": 0,
        }
        assert result.summary.findings_by_severity == {
            "info": 0,
            "low": 0,
            "medium": 0,
            "high": 0,
            "critical": 0,
        }
        assert result.summary.hard_findings == 0
        assert result.summary.soft_findings == 0
        assert len(result.decision_trace) == 2


class TestInputValidation:
    def test_non_stage_result_element_rejected(self) -> None:
        stages: Any = [make_stage_result(), object()]
        with pytest.raises(TypeError, match=r"stage_results\[1\]"):
            verdict.render_verdict(stages, ("lint",))

    def test_non_finding_entry_rejected(self) -> None:
        findings: Any = {"lint": (make_finding(), object())}
        with pytest.raises(TypeError, match=r"findings_by_stage\['lint'\]\[1\]"):
            verdict.render_verdict([make_stage_result()], ("lint",), findings)

    def test_non_sequence_findings_rejected(self) -> None:
        findings: Any = {"lint": 5}
        with pytest.raises(TypeError, match="sequence"):
            verdict.render_verdict([make_stage_result()], ("lint",), findings)

    def test_non_mapping_findings_rejected(self) -> None:
        findings: Any = ["lint"]
        with pytest.raises(TypeError, match="mapping"):
            verdict.render_verdict([make_stage_result()], ("lint",), findings)

    def test_non_string_required_name_rejected(self) -> None:
        required: Any = ("lint", 5)
        with pytest.raises(TypeError, match="required_stages"):
            verdict.render_verdict([make_stage_result()], required)

    def test_empty_required_name_rejected(self) -> None:
        required: Any = ("lint", "")
        with pytest.raises(ValueError, match="empty"):
            verdict.render_verdict([make_stage_result()], required)


class TestDocumentedDecisions:
    def test_hard_severities_are_high_and_critical(self) -> None:
        assert set(verdict.HARD_SEVERITIES) == {"high", "critical"}

    def test_decision_strictness_order(self) -> None:
        assert verdict.DECISION_STRICTNESS == {"pass": 0, "needs_human": 1, "block": 2}

    def test_findings_line_lists_severities_in_descending_order(self) -> None:
        findings = (
            make_finding(severity="info"),
            make_finding(severity="critical"),
            make_finding(severity="high"),
        )
        result = verdict.render_verdict([make_stage_result()], ("lint",), {"lint": findings})
        assert "3 finding(s) (critical=1, high=1, info=1) -> block" in " ".join(
            result.decision_trace
        )


class TestProperties:
    @given(data=st.data())
    def test_adding_worse_stage_never_loosens_decision(self, data: st.DataObject) -> None:
        required = data.draw(REQUIRED_STRATEGY)
        base = data.draw(st.lists(stage_result_strategy(), max_size=4))
        bad_stage, bad_findings = draw_bad_bundle(data, required)
        findings = {bad_stage.stage: bad_findings} if bad_findings else None
        before = verdict.render_verdict(base, required)
        after = verdict.render_verdict([*base, bad_stage], required, findings)
        assert (
            verdict.DECISION_STRICTNESS[after.decision]
            >= verdict.DECISION_STRICTNESS[before.decision]
        )

    @given(data=st.data())
    def test_bad_stage_present_never_passes(self, data: st.DataObject) -> None:
        required = data.draw(REQUIRED_STRATEGY)
        base = data.draw(st.lists(stage_result_strategy(), max_size=3))
        bad_stage, bad_findings = draw_bad_bundle(data, required)
        findings = {bad_stage.stage: bad_findings} if bad_findings else None
        result = verdict.render_verdict([*base, bad_stage], required, findings)
        assert result.decision != "pass"

    @given(data=st.data())
    def test_same_input_renders_identical_verdict(self, data: st.DataObject) -> None:
        required = data.draw(REQUIRED_STRATEGY)
        stages = data.draw(st.lists(stage_result_strategy(), max_size=5))
        first = verdict.render_verdict(stages, required)
        second = verdict.render_verdict(stages, required)
        assert first == second
        assert first.decision_trace == second.decision_trace

    @given(data=st.data())
    def test_decision_invariant_under_permutation(self, data: st.DataObject) -> None:
        required = data.draw(REQUIRED_STRATEGY)
        stages = data.draw(st.lists(stage_result_strategy(), max_size=4))
        shuffled = data.draw(st.permutations(stages))
        assert (
            verdict.render_verdict(stages, required).decision
            == verdict.render_verdict(shuffled, required).decision
        )

    @given(stages=st.lists(stage_result_strategy(), max_size=3))
    def test_missing_required_stage_never_passes(self, stages: list[StageResult]) -> None:
        result = verdict.render_verdict(stages, STAGE_NAMES)
        assert result.decision != "pass"

    @given(data=st.data())
    def test_adding_hard_finding_never_loosens_decision(self, data: st.DataObject) -> None:
        required = data.draw(REQUIRED_STRATEGY)
        stages = data.draw(st.lists(stage_result_strategy(), max_size=4))
        name = data.draw(STAGE_NAME_STRATEGY)
        severity = data.draw(st.sampled_from(HARD_SEVERITY_LIST))
        before = verdict.render_verdict(stages, required)
        after = verdict.render_verdict(stages, required, {name: (make_finding(severity=severity),)})
        assert (
            verdict.DECISION_STRICTNESS[after.decision]
            >= verdict.DECISION_STRICTNESS[before.decision]
        )


# ---------------------------------------------------------------------------
# Session 4.1 (review round 1): tests for the five fixes, red first
# ---------------------------------------------------------------------------


def make_summary(**overrides: Any) -> verdict.VerdictSummary:
    """Return a valid one-stage VerdictSummary (one passed stage)."""
    data: dict[str, Any] = {
        "total_stages": 1,
        "required_stages": 1,
        "required_missing": 0,
        "duplicate_stage_names": 0,
        "stages_by_outcome": {
            "passed": 1,
            "failed": 0,
            "skipped": 0,
            "error": 0,
            "not_required": 0,
        },
        "findings_by_severity": {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0},
        "hard_findings": 0,
        "soft_findings": 0,
        "trace_entries": 1,
    }
    data.update(overrides)
    return verdict.VerdictSummary(**data)


class _FlippingIterable:
    """Iterates over ``first`` once, then over ``rest`` on every later pass."""

    def __init__(self, first: list[Any], rest: list[Any]) -> None:
        self._first = first
        self._rest = rest
        self._flipped = False

    def __iter__(self) -> Iterator[Any]:
        if self._flipped:
            return iter(self._rest)
        self._flipped = True
        return iter(self._first)


class _FlippingList(list[Any]):
    """A list whose iterations after the first yield ``rest`` instead."""

    def __init__(self, first: list[Any], rest: list[Any]) -> None:
        super().__init__(first)
        self._rest = rest
        self._flipped = False

    def __iter__(self) -> Iterator[Any]:
        if self._flipped:
            return iter(self._rest)
        self._flipped = True
        return super().__iter__()


class _FlippingMapping(Mapping[str, Any]):
    """A mapping whose key iteration flips to ``rest`` after the first pass."""

    def __init__(self, first: Mapping[str, Any], rest: Mapping[str, Any]) -> None:
        self._values: dict[str, Any] = {**first, **rest}
        self._first_keys: list[str] = list(first)
        self._rest_keys: list[str] = list(rest)
        self._flipped = False

    def __getitem__(self, key: str) -> Any:
        return self._values[key]

    def __iter__(self) -> Iterator[str]:
        if self._flipped:
            return iter(self._rest_keys)
        self._flipped = True
        return iter(self._first_keys)

    def __len__(self) -> int:
        return len(self._values)


class TestRequiredStagesContainerRejection:
    """Fix 1: a str/bytes required_stages container is type confusion."""

    @pytest.mark.parametrize("container", ["lint", "ab", ""])
    def test_string_required_stages_rejected(self, container: str) -> None:
        required: Any = container
        with pytest.raises(
            TypeError, match="required_stages must be an iterable of stage names, not str"
        ):
            verdict.render_verdict([make_stage_result()], required)

    @pytest.mark.parametrize("container", [b"lint", b""])
    def test_bytes_required_stages_rejected(self, container: bytes) -> None:
        required: Any = container
        with pytest.raises(
            TypeError, match="required_stages must be an iterable of stage names, not bytes"
        ):
            verdict.render_verdict([make_stage_result()], required)

    def test_required_stages_set_still_accepted(self) -> None:
        result = verdict.render_verdict([make_stage_result()], {"lint"})
        assert result.decision == "pass"


class TestFindingsContainerRejection:
    """Fixes 1 and 5: str/bytes findings containers, empty ones included."""

    def test_string_findings_container_rejected(self) -> None:
        findings: Any = {"lint": "not-a-finding"}
        with pytest.raises(
            TypeError,
            match=r"findings_by_stage\['lint'\] must be a sequence of Finding, not str",
        ):
            verdict.render_verdict([make_stage_result()], ("lint",), findings)

    def test_bytes_findings_container_rejected(self) -> None:
        findings: Any = {"lint": b"xy"}
        with pytest.raises(
            TypeError,
            match=r"findings_by_stage\['lint'\] must be a sequence of Finding, not bytes",
        ):
            verdict.render_verdict([make_stage_result()], ("lint",), findings)

    def test_empty_string_findings_container_rejected(self) -> None:
        findings: Any = {"lint": ""}
        with pytest.raises(
            TypeError,
            match=r"findings_by_stage\['lint'\] must be a sequence of Finding, not str",
        ):
            verdict.render_verdict([make_stage_result()], ("lint",), findings)

    def test_empty_bytes_findings_container_rejected(self) -> None:
        findings: Any = {"lint": b""}
        with pytest.raises(
            TypeError,
            match=r"findings_by_stage\['lint'\] must be a sequence of Finding, not bytes",
        ):
            verdict.render_verdict([make_stage_result()], ("lint",), findings)

    def test_string_findings_mapping_rejected(self) -> None:
        findings: Any = "lint"
        with pytest.raises(TypeError, match="mapping"):
            verdict.render_verdict([make_stage_result()], ("lint",), findings)

    def test_empty_tuple_findings_still_accepted(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",), {"lint": ()})
        assert result.decision == "pass"


class TestSequenceSnapshot:
    """Fix 2: inputs are snapshotted once, before validation (no TOCTOU)."""

    def test_stage_results_validated_and_rendered_from_one_snapshot(self) -> None:
        good = [make_stage_result(), make_stage_result(stage="tests")]
        bad = [
            make_stage_result(outcome="failed"),
            make_stage_result(stage="tests", outcome="skipped"),
        ]
        stages: Any = _FlippingIterable(good, bad)
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.decision == "pass"
        assert result.summary.total_stages == 2

    def test_findings_validated_and_rendered_from_one_snapshot(self) -> None:
        findings_value: Any = _FlippingList([make_finding()], [make_finding(severity="critical")])
        findings: Any = {"lint": findings_value}
        result = verdict.render_verdict([make_stage_result()], ("lint",), findings)
        assert result.decision == "pass"
        assert result.summary.soft_findings == 1
        assert result.summary.hard_findings == 0

    def test_findings_mapping_validated_and_rendered_from_one_snapshot(self) -> None:
        findings: Any = _FlippingMapping({"lint": ()}, {"ghost": (make_finding(severity="high"),)})
        result = verdict.render_verdict([make_stage_result()], ("lint",), findings)
        assert result.decision == "pass"
        assert result.summary.hard_findings == 0

    def test_one_shot_iterator_stage_results_consumed_once(self) -> None:
        stages: Any = iter([make_stage_result(), make_stage_result(stage="tests")])
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.decision == "pass"
        assert result.summary.total_stages == 2


class TestModelConstructFailClosed:
    """Fix 3: model_construct never bypasses validation on the models."""

    def test_missing_required_field_raises_instead_of_breaking_later(self) -> None:
        values: dict[str, Any] = {"decision": "pass", "decision_trace": ("x",)}
        with pytest.raises((TypeError, ValueError)):
            verdict.Verdict.model_construct(**values)

    def test_unknown_decision_literal_rejected(self) -> None:
        values: dict[str, Any] = {
            "decision": "banana",
            "decision_trace": (),
            "summary": make_summary(),
        }
        with pytest.raises((TypeError, ValueError)):
            verdict.Verdict.model_construct(**values)

    def test_extra_field_rejected(self) -> None:
        values: dict[str, Any] = {
            "decision": "pass",
            "decision_trace": (),
            "summary": make_summary(),
            "surprise": 1,
        }
        with pytest.raises((TypeError, ValueError)):
            verdict.Verdict.model_construct(**values)

    def test_wrong_field_type_rejected(self) -> None:
        values: dict[str, Any] = {
            "decision": 123,
            "decision_trace": (),
            "summary": make_summary(),
        }
        with pytest.raises((TypeError, ValueError)):
            verdict.Verdict.model_construct(**values)

    def test_wrong_summary_type_rejected(self) -> None:
        values: dict[str, Any] = {
            "decision": "pass",
            "decision_trace": (),
            "summary": "nope",
        }
        with pytest.raises((TypeError, ValueError)):
            verdict.Verdict.model_construct(**values)

    def test_summary_missing_fields_raise(self) -> None:
        with pytest.raises((TypeError, ValueError)):
            verdict.VerdictSummary.model_construct()

    def test_summary_wrong_field_type_rejected(self) -> None:
        values: dict[str, Any] = {"total_stages": "x"}
        with pytest.raises((TypeError, ValueError)):
            verdict.VerdictSummary.model_construct(**values)

    def test_fields_set_wrong_type_rejected(self) -> None:
        bad_fields_set: Any = ["decision"]
        values: dict[str, Any] = {
            "decision": "pass",
            "decision_trace": (),
            "summary": make_summary(),
        }
        with pytest.raises(TypeError, match="set of field names or None"):
            verdict.Verdict.model_construct(bad_fields_set, **values)

    def test_fields_set_of_names_accepted(self) -> None:
        values: dict[str, Any] = {
            "decision": "pass",
            "decision_trace": (),
            "summary": make_summary(),
        }
        instance = verdict.Verdict.model_construct(_fields_set={"decision"}, **values)
        assert instance.decision == "pass"

    def test_valid_model_construct_matches_init(self) -> None:
        values: dict[str, Any] = {
            "decision": "pass",
            "decision_trace": ("stage 'lint' (required): outcome=passed",),
            "summary": make_summary(),
        }
        assert verdict.Verdict.model_construct(**values) == verdict.Verdict(**values)


class TestBaselineStatusBlocking:
    """Fix 4: baseline status never downgrades severity (documented intent)."""

    @pytest.mark.parametrize("severity", ["high", "critical"])
    def test_baseline_hard_finding_blocks(self, severity: str) -> None:
        findings = {"lint": (make_finding(severity=severity, status="baseline"),)}
        result = verdict.render_verdict([make_stage_result()], ("lint",), findings)
        assert result.decision == "block"
        assert result.summary.hard_findings == 1

    def test_baseline_hard_finding_on_optional_stage_blocks(self) -> None:
        optional = make_stage_result(stage="audit", required=False)
        findings = {"audit": (make_finding(severity="high", status="baseline"),)}
        result = verdict.render_verdict([optional], (), findings)
        assert result.decision == "block"
        assert result.summary.hard_findings == 1

    def test_baseline_hard_orphan_finding_blocks(self) -> None:
        findings = {"ghost": (make_finding(severity="critical", status="baseline"),)}
        result = verdict.render_verdict([make_stage_result()], ("lint",), findings)
        assert result.decision == "block"
        assert result.summary.hard_findings == 1

    def test_baseline_soft_finding_never_blocks(self) -> None:
        findings = {"lint": (make_finding(severity="medium", status="baseline"),)}
        result = verdict.render_verdict([make_stage_result()], ("lint",), findings)
        assert result.decision == "pass"
        assert result.summary.soft_findings == 1

    def test_new_and_baseline_hard_findings_both_count_and_block(self) -> None:
        findings = {
            "lint": (
                make_finding(severity="high"),
                make_finding(severity="high", status="baseline"),
            )
        }
        result = verdict.render_verdict([make_stage_result()], ("lint",), findings)
        assert result.decision == "block"
        assert result.summary.hard_findings == 2


# ---------------------------------------------------------------------------
# Session 4.1 (review round 2, owner notes): tests first, red before fixes
# ---------------------------------------------------------------------------


class TestIterableStageResults:
    """Owner note 1: ``stage_results`` is ``Iterable[StageResult]``.

    The runtime already accepts any one-shot iterable (the one-pass
    ``tuple()`` snapshot); the annotation now says so, so statically-typed
    callers can pass generators and iterators without an ``Any`` cast.
    """

    def test_stage_results_annotation_is_iterable(self) -> None:
        hints: dict[str, Any] = get_type_hints(verdict.render_verdict)
        assert hints["stage_results"] == Iterable[StageResult]

    def test_iterator_stage_results_renders_verdict(self) -> None:
        stages: Iterator[StageResult] = iter(
            [make_stage_result(), make_stage_result(stage="tests")]
        )
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.decision == "pass"
        assert result.summary.total_stages == 2

    def test_generator_stage_results_renders_verdict(self) -> None:
        def stage_stream() -> Iterator[StageResult]:
            yield make_stage_result()
            yield make_stage_result(stage="tests")

        result = verdict.render_verdict(stage_stream(), REQUIRED)
        assert result.decision == "pass"
        assert result.summary.total_stages == 2


class TestFieldsSetFrozenset:
    """Owner note 2: ``model_construct`` accepts a frozenset ``_fields_set``.

    A frozenset of field names is a valid, immutable field set; rejecting
    it forced dynamically-typed callers to copy into a mutable ``set``
    first. ``set`` remains accepted; anything else still fails closed with
    ``TypeError``.
    """

    def test_frozenset_of_field_names_accepted(self) -> None:
        values: dict[str, Any] = {
            "decision": "pass",
            "decision_trace": (),
            "summary": make_summary(),
        }
        instance = verdict.Verdict.model_construct(_fields_set=frozenset({"decision"}), **values)
        assert instance.decision == "pass"

    def test_positional_frozenset_of_field_names_accepted(self) -> None:
        values: dict[str, Any] = {
            "decision": "block",
            "decision_trace": ("stage 'lint' (required): outcome=failed -> block",),
            "summary": make_summary(),
        }
        instance = verdict.Verdict.model_construct(frozenset({"decision"}), **values)
        assert instance.decision == "block"

    def test_empty_frozenset_accepted(self) -> None:
        values: dict[str, Any] = {
            "decision": "pass",
            "decision_trace": (),
            "summary": make_summary(),
        }
        instance = verdict.Verdict.model_construct(_fields_set=frozenset(), **values)
        assert instance.decision == "pass"

    def test_summary_model_accepts_frozenset(self) -> None:
        summary = make_summary()
        instance = verdict.VerdictSummary.model_construct(
            _fields_set=frozenset({"total_stages"}), **summary.model_dump()
        )
        assert instance == summary

    def test_non_set_rejection_message_names_frozenset(self) -> None:
        bad_fields_set: Any = ["decision"]
        values: dict[str, Any] = {
            "decision": "pass",
            "decision_trace": (),
            "summary": make_summary(),
        }
        with pytest.raises(TypeError, match="set or frozenset of field names or None"):
            verdict.Verdict.model_construct(bad_fields_set, **values)


class TestDecisionStrictnessReadOnly:
    """Review fix: the strictness table is shared read-only state.

    ``DECISION_STRICTNESS`` is a module constant consulted by every
    verdict render; a mutable dict could be corrupted by one caller and
    silently change every later run's ranking. It is now a read-only
    mapping, and the documented table is unchanged.
    """

    def test_decision_strictness_rejects_item_assignment(self) -> None:
        with pytest.raises(TypeError):
            verdict.DECISION_STRICTNESS["pass"] = 99  # type: ignore[index]

    def test_decision_strictness_keeps_documented_table(self) -> None:
        assert verdict.DECISION_STRICTNESS == {"pass": 0, "needs_human": 1, "block": 2}


class TestModelCopyFailClosed:
    """Review fix: ``model_copy`` never bypasses validation on the models.

    pydantic's default ``model_copy`` writes ``update`` fields into the
    instance without validation, letting an unknown decision or a wrong
    type into a frozen verdict — exactly the laundering the hardened
    ``model_construct`` already prevents. The override rebuilds through
    ``__init__``.
    """

    def test_verdict_model_copy_update_is_validated(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        with pytest.raises((TypeError, ValueError)):
            result.model_copy(update={"decision": "nonsense"})

    def test_summary_model_copy_update_is_validated(self) -> None:
        summary = make_summary()
        with pytest.raises((TypeError, ValueError)):
            summary.model_copy(update={"total_stages": "many"})

    def test_verdict_model_copy_valid_update_round_trips(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        clone = result.model_copy(update={"decision": "needs_human"})
        assert clone.decision == "needs_human"
        assert clone.summary == result.summary
        assert clone.decision_trace == result.decision_trace

    def test_verdict_model_copy_without_update_returns_valid_value(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        assert result.model_copy() == result


# --- Session 5 round-2 review fixes (Claude + DeepSeek notes; written first) --


class TestRound2ReadOnlySummaryExposure:
    """Review fix (round 2, note 3): the rendered summary is read-only.

    ``render_verdict`` snapshots its inputs, but the verdict then exposed
    plain ``dict`` counts: any caller could mutate
    ``summary.stages_by_outcome`` after the render and silently change
    the counts a later serialisation reports. The exposure must be an
    immutable mapping, without breaking dict-style reads or equality.
    """

    def test_stages_by_outcome_rejects_mutation(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        with pytest.raises(TypeError):
            result.summary.stages_by_outcome["passed"] = 99  # type: ignore[index]

    def test_findings_by_severity_rejects_mutation(self) -> None:
        findings = {"lint": [make_finding(severity="high")]}
        result = verdict.render_verdict([make_stage_result()], ("lint",), findings)
        with pytest.raises(TypeError):
            result.summary.findings_by_severity["high"] = 99  # type: ignore[index]

    def test_counts_still_read_like_plain_dicts(self) -> None:
        findings = {"lint": [make_finding()]}
        result = verdict.render_verdict([make_stage_result()], ("lint",), findings)
        assert result.summary.stages_by_outcome == {
            "passed": 1,
            "failed": 0,
            "skipped": 0,
            "error": 0,
            "not_required": 0,
        }
        assert result.summary.findings_by_severity["low"] == 1
        assert dict(result.summary.stages_by_outcome) == result.summary.stages_by_outcome

    def test_deep_copy_keeps_counts_read_only_and_independent(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        deep = result.model_copy(deep=True)
        assert deep.summary.stages_by_outcome is not result.summary.stages_by_outcome
        with pytest.raises(TypeError):
            deep.summary.stages_by_outcome["passed"] = 99  # type: ignore[index]


class TestRound2SnapshotItemsRobustness:
    """Review fix (round 2, note 16): ``.items()`` iteration is snapshot-safe.

    ``_snapshot_findings`` iterated ``findings_by_stage.items()``
    directly, so a value whose iteration mutated the mapping raised an
    uncontrolled ``RuntimeError`` mid-render. ``build_report`` already
    snapshots the pairs first (Session 5 round 1); the verdict engine
    must apply the same discipline.
    """

    def test_mapping_mutated_during_value_iteration_renders_the_snapshot(self) -> None:
        finding = make_finding(severity="high")
        mapping: dict[str, Any] = {}
        stages = [make_stage_result(), make_stage_result(stage="tests")]

        class MutationOnIteration(tuple[Any, ...]):
            """A Sequence whose iteration pops a sibling key."""

            pending_pops: ClassVar[list[tuple[dict[str, Any], str]]] = []

            def __new__(cls, items: tuple[Any, ...]) -> MutationOnIteration:
                return super().__new__(cls, items)

            def __iter__(self) -> Iterator[Any]:
                parent, victim = self.pending_pops.pop(0)
                parent.pop(victim, None)
                return super().__iter__()

        MutationOnIteration.pending_pops.clear()
        mapping["lint"] = MutationOnIteration((finding,))
        mapping["tests"] = MutationOnIteration(())
        MutationOnIteration.pending_pops.extend([(mapping, "tests"), (mapping, "lint")])

        result = verdict.render_verdict(stages, ("lint", "tests"), mapping)
        assert result.summary.hard_findings == 1
        assert result.summary.total_stages == 2
        assert "findings attributed to unknown stage" not in "\n".join(result.decision_trace)
