"""Session 5 round-3 consolidated review fixes (tests written first).

This file maps one-to-one onto the round-3 review notes (DeepSeek /
Manus / Perplexity / Claude) that require tests-first fixes:

- Dict base-class bypass: ``_ReadOnlyMapping`` (report findings) and
  ``_ReadOnlyCounts`` (verdict summary counts) subclassed ``dict``, so
  the C-level ``dict.__setitem__`` / ``dict.update`` / ``dict.clear``
  and ``mapping.__init__`` bypassed every overridden mutator and
  mutated "read-only" rendered evidence. The fix makes the wrappers
  non-dict ``Mapping`` implementations, so every C-level dict mutator
  fails closed with ``TypeError`` and the exposed views stay stable.
- Exact-type contract guards: a subclass of ``Finding`` /
  ``StageResult`` / ``IntegrityEvent`` / ``Verdict`` /
  ``VerdictSummary`` can override accessors and lie; the entry points
  accept contract instances of the EXACT type only.
- Error taxonomy: direct ``RunReport`` string findings raise
  ``TypeError`` (type confusion), not pydantic's ``ValidationError``;
  ``build_report`` rejects non-string findings keys with the structured
  ``TypeError``; a scalar ``required_stages`` raises the structured
  ``TypeError`` instead of CPython's bare ``'int' object is not
  iterable``.
- ``IntegrityEvent.kind`` rejects line breaks: a newline in ``kind``
  would forge lines in the human-readable decision trace.

Run: ``uv run pytest``
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from typing import Any, Literal

import pytest

from gate_core import report, verdict
from gate_core.contracts import Finding, StageResult
from gate_core.report import RunReport, build_report
from gate_core.verdict import render_verdict

FIXED_NOW: datetime = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)
HEX64: str = "a" * 64
DIGEST: str = f"sha256:{HEX64}"

GHOST = "ghost"

_Severity = Literal["info", "low", "medium", "high", "critical"]


def finding(severity: _Severity = "low", path: str = "src/a.py", line: int = 1) -> Finding:
    return Finding(
        fingerprint=f"RUF-X:{path}:{line}",
        severity=severity,
        status="new",
        rule_id="RUF-X",
        path=path,
        line=line,
        message="message",
    )


def stage_result(name: str = "lint", outcome: str = "passed") -> StageResult:
    return StageResult(
        stage=name,
        required=True,
        outcome=outcome,  # type: ignore[arg-type]
        stage_config_digest=DIGEST,
        runtime_config_digest=DIGEST,
        evidence_hashes=(HEX64,),
        started=FIXED_NOW,
        ended=FIXED_NOW,
    )


def passing_verdict(
    stage_results: Any = None,
    findings_by_stage: Any = None,
    integrity_events: Any = (),
) -> verdict.Verdict:
    """The verdict the report's own evidence renders (round-5 binding)."""
    stages = list(stage_results) if stage_results is not None else [stage_result()]
    return render_verdict(stages, ["lint"], findings_by_stage, integrity_events=integrity_events)


def built_report() -> RunReport:
    return build_report(
        required_stages=("lint",),
        run_id="2026-12-19T12:00:00Z",
        verdict=passing_verdict(
            stage_results=[stage_result()],
            findings_by_stage={"lint": (finding(),)},
            integrity_events=(),
        ),
        stage_results=[stage_result()],
        findings_by_stage={"lint": (finding(),)},
        integrity_events=(),
    )


# --- DeepSeek round 3, note 1: dict base-class bypass --------------------------


class TestReadOnlyMappingCLevelBypass:
    """C-level dict mutators must fail closed on the read-only views.

    ``_ReadOnlyMapping``/``_ReadOnlyCounts`` used to subclass ``dict``:
    ``dict.__setitem__(m, ...)`` / ``dict.update(m, ...)`` /
    ``dict.clear(m)`` and ``m.__init__(...)`` wrote straight into the
    C-level storage past every overridden mutator, so the "read-only
    rendered evidence" was mutable after all. The wrappers are non-dict
    ``Mapping`` implementations now, so every one of these raises
    ``TypeError`` and nothing can mutate the exposed view.
    """

    def test_dict_setitem_on_report_findings_raises(self) -> None:
        mapping = built_report().findings_by_stage
        with pytest.raises(TypeError):
            dict.__setitem__(mapping, GHOST, ())  # type: ignore[arg-type]

    def test_dict_update_on_report_findings_raises(self) -> None:
        mapping = built_report().findings_by_stage
        with pytest.raises(TypeError):
            dict.update(mapping, {GHOST: ()})  # type: ignore[arg-type]

    def test_dict_clear_on_report_findings_raises(self) -> None:
        mapping = built_report().findings_by_stage
        with pytest.raises(TypeError):
            dict.clear(mapping)  # type: ignore[arg-type]

    def test_reinit_on_report_findings_raises(self) -> None:
        mapping = built_report().findings_by_stage
        with pytest.raises(TypeError):
            mapping.__init__({GHOST: ()})  # type: ignore[arg-type]

    def test_dict_setitem_on_verdict_counts_raises(self) -> None:
        counts = render_verdict([stage_result()], ["lint"], {"lint": ()}).summary.stages_by_outcome
        with pytest.raises(TypeError):
            dict.__setitem__(counts, "failed", 99)  # type: ignore[arg-type]

    def test_dict_update_on_verdict_severity_counts_raises(self) -> None:
        counts = render_verdict(
            [stage_result()], ["lint"], {"lint": ()}
        ).summary.findings_by_severity
        with pytest.raises(TypeError):
            dict.update(counts, {"critical": 5})  # type: ignore[arg-type]

    def test_dict_clear_on_verdict_counts_raises(self) -> None:
        counts = render_verdict([stage_result()], ["lint"], {"lint": ()}).summary.stages_by_outcome
        with pytest.raises(TypeError):
            dict.clear(counts)  # type: ignore[arg-type]

    def test_reinit_on_verdict_counts_raises(self) -> None:
        counts = render_verdict([stage_result()], ["lint"], {"lint": ()}).summary.stages_by_outcome
        with pytest.raises(TypeError):
            counts.__init__({"failed": 99})  # type: ignore[arg-type]


class TestReadOnlyMappingStillBehavesLikeAMapping:
    """The read-only views keep their documented read semantics."""

    def test_report_findings_read_like_a_plain_dict(self) -> None:
        mapping = built_report().findings_by_stage
        assert dict(mapping) == {"lint": (finding(),)}
        assert mapping["lint"] == (finding(),)
        assert set(mapping) == {"lint"}
        assert len(mapping) == 1
        assert mapping == {"lint": (finding(),)}
        assert "lint" in mapping
        assert GHOST not in mapping
        assert sorted(mapping.keys()) == ["lint"]

    def test_verdict_counts_read_like_a_plain_dict(self) -> None:
        summary = render_verdict([stage_result()], ["lint"], {"lint": ()}).summary
        assert summary.stages_by_outcome == {
            "passed": 1,
            "failed": 0,
            "skipped": 0,
            "error": 0,
            "not_required": 0,
        }
        assert dict(summary.findings_by_severity)["low"] == 0

    def test_serialisation_unchanged_by_the_wrapper(self) -> None:
        built = built_report()
        payload = json.loads(report.report_json(built))
        assert set(payload["findings_by_stage"]) == {"lint"}
        assert payload["verdict"]["summary"]["stages_by_outcome"]["passed"] == 1

    def test_deepcopy_and_model_copy_deep_survive(self) -> None:
        built = built_report()
        clone = copy.deepcopy(built)
        assert clone == built
        again = built.model_copy(deep=True)
        assert again == built
        assert dict(again.findings_by_stage) == {"lint": (finding(),)}

    def test_reloaded_report_findings_are_still_read_only(self) -> None:
        built = built_report()
        reloaded = RunReport.model_validate_json(report.report_json(built))
        with pytest.raises(TypeError):
            dict.__setitem__(reloaded.findings_by_stage, GHOST, ())  # type: ignore[arg-type]

    def test_mutating_the_caller_dict_after_the_build_changes_nothing(self) -> None:
        caller: dict[str, tuple[Finding, ...]] = {"lint": (finding(),)}
        built = build_report(
            required_stages=("lint",),
            run_id="r",
            verdict=passing_verdict(
                stage_results=[stage_result()], findings_by_stage=caller, integrity_events=()
            ),
            stage_results=[stage_result()],
            findings_by_stage=caller,
            integrity_events=(),
        )
        serialised = report.report_json(built)
        caller[GHOST] = (finding("critical"),)
        caller["lint"] = (finding("critical"),)
        assert report.report_json(built) == serialised
