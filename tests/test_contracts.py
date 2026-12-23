"""Tests for the M0 Session 1 contract models.

Written BEFORE the implementation (test-first rule in AGENTS.md): the first
run of this suite was red (missing module), then green after
``src/gate_core/contracts.py`` was implemented.

Run: ``uv run pytest``
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any, get_args

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from gate_core import diff_guard, verdict
from gate_core.contracts import Finding, IntegrityEvent, StageResult

HEX64: str = "a" * 64
DIGEST: str = f"sha256:{HEX64}"
START: datetime = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
END: datetime = START + timedelta(minutes=1)

HEX_STRATEGY: st.SearchStrategy[str] = st.from_regex(r"[0-9a-f]{64}", fullmatch=True)
NAME_STRATEGY: st.SearchStrategy[str] = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyz", min_size=1, max_size=16
)


def make_stage_result(**overrides: Any) -> StageResult:
    """Return a valid StageResult, applying any field overrides."""
    data: dict[str, Any] = {
        "stage": "static_analysis",
        "required": True,
        "outcome": "passed",
        "tool_digest": DIGEST,
        "stage_config_digest": DIGEST,
        "runtime_config_digest": DIGEST,
        "baseline_ref": None,
        "evidence_hashes": (HEX64,),
        "started": START,
        "ended": END,
    }
    data.update(overrides)
    return StageResult(**data)


def make_finding(**overrides: Any) -> Finding:
    """Return a valid Finding, applying any field overrides."""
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
    """Return a valid IntegrityEvent, applying any field overrides."""
    data: dict[str, Any] = {
        "event_class": "soft",
        "kind": "baseline_mismatch",
        "evidence_hash": HEX64,
    }
    data.update(overrides)
    return IntegrityEvent(**data)


class TestStageResult:
    def test_valid_construction(self) -> None:
        result = make_stage_result()
        assert result.stage == "static_analysis"
        assert result.required is True
        assert result.outcome == "passed"
        assert result.tool_digest == DIGEST
        assert result.stage_config_digest == DIGEST
        assert result.runtime_config_digest == DIGEST
        assert result.baseline_ref is None
        assert result.evidence_hashes == (HEX64,)
        assert result.started == START
        assert result.ended == END

    def test_invalid_outcome_literal_rejected(self) -> None:
        with pytest.raises(ValidationError):
            make_stage_result(outcome="excellent")

    def test_extra_field_rejected(self) -> None:
        with pytest.raises(ValidationError, match="extra_forbidden"):
            make_stage_result(surprise=1)

    def test_mutation_after_creation_rejected(self) -> None:
        result = make_stage_result()
        with pytest.raises(ValidationError, match="frozen"):
            result.stage = "other_stage"

    def test_naive_datetime_rejected(self) -> None:
        with pytest.raises(ValidationError, match="imezone"):
            make_stage_result(started=datetime(2026, 1, 1, 12, 0, 0))

    def test_not_required_with_required_true_rejected(self) -> None:
        with pytest.raises(ValidationError, match="not_required"):
            make_stage_result(outcome="not_required", required=True)

    def test_not_required_with_required_false_valid(self) -> None:
        result = make_stage_result(outcome="not_required", required=False)
        assert result.outcome == "not_required"
        assert result.required is False

    def test_ended_before_started_rejected(self) -> None:
        with pytest.raises(ValidationError, match="ended"):
            make_stage_result(ended=START - timedelta(seconds=1))

    def test_ended_equals_started_valid(self) -> None:
        result = make_stage_result(ended=START)
        assert result.ended == result.started

    def test_empty_stage_rejected(self) -> None:
        with pytest.raises(ValidationError):
            make_stage_result(stage="")

    def test_tool_digest_without_prefix_rejected(self) -> None:
        with pytest.raises(ValidationError, match="tool_digest"):
            make_stage_result(tool_digest=HEX64)

    def test_tool_digest_with_bad_hex_rejected(self) -> None:
        with pytest.raises(ValidationError, match="tool_digest"):
            make_stage_result(tool_digest=f"sha256:{'z' * 64}")

    def test_tool_digest_with_uppercase_hex_rejected(self) -> None:
        with pytest.raises(ValidationError, match="tool_digest"):
            make_stage_result(tool_digest=f"sha256:{'A' * 64}")

    def test_tool_digest_none_valid(self) -> None:
        result = make_stage_result(tool_digest=None)
        assert result.tool_digest is None

    def test_bad_stage_config_digest_rejected(self) -> None:
        with pytest.raises(ValidationError, match="digest"):
            make_stage_result(stage_config_digest="not-a-digest")

    def test_bad_runtime_config_digest_rejected(self) -> None:
        with pytest.raises(ValidationError, match="digest"):
            make_stage_result(runtime_config_digest=f"sha256:{'0' * 63}")

    def test_bad_evidence_hash_rejected(self) -> None:
        with pytest.raises(ValidationError, match="evidence"):
            make_stage_result(evidence_hashes=("not-hex",))

    def test_evidence_hashes_default_empty(self) -> None:
        result = make_stage_result(evidence_hashes=())
        assert result.evidence_hashes == ()

    def test_evidence_hashes_uppercase_rejected(self) -> None:
        with pytest.raises(ValidationError, match="evidence"):
            make_stage_result(evidence_hashes=("A" * 64,))

    def test_evidence_hash_too_short_rejected(self) -> None:
        with pytest.raises(ValidationError, match="evidence"):
            make_stage_result(evidence_hashes=("a" * 63,))

    def test_evidence_hash_too_long_rejected(self) -> None:
        with pytest.raises(ValidationError, match="evidence"):
            make_stage_result(evidence_hashes=("a" * 65,))


class TestFinding:
    def test_valid_construction(self) -> None:
        finding = make_finding()
        assert finding.fingerprint == "fp-001"
        assert finding.severity == "low"
        assert finding.status == "new"
        assert finding.rule_id == "GATE-001"
        assert finding.path == "src/main.py"
        assert finding.line == 10
        assert finding.message == "example finding message"

    def test_invalid_severity_rejected(self) -> None:
        with pytest.raises(ValidationError):
            make_finding(severity="severe")

    def test_invalid_status_rejected(self) -> None:
        with pytest.raises(ValidationError):
            make_finding(status="resolved")

    def test_extra_field_rejected(self) -> None:
        with pytest.raises(ValidationError, match="extra_forbidden"):
            make_finding(note="extra")

    def test_mutation_after_creation_rejected(self) -> None:
        finding = make_finding()
        with pytest.raises(ValidationError, match="frozen"):
            finding.line = 42

    def test_empty_fingerprint_rejected(self) -> None:
        with pytest.raises(ValidationError):
            make_finding(fingerprint="")

    def test_absolute_posix_path_rejected(self) -> None:
        with pytest.raises(ValidationError, match="relative"):
            make_finding(path="/etc/passwd")

    def test_absolute_windows_path_rejected(self) -> None:
        with pytest.raises(ValidationError, match="relative"):
            make_finding(path="C:\\Windows\\evil.txt")

    def test_unc_path_rejected(self) -> None:
        with pytest.raises(ValidationError, match="relative"):
            make_finding(path="\\\\server\\share\\evil.txt")

    def test_parent_directory_path_rejected(self) -> None:
        with pytest.raises(ValidationError, match="parent-directory"):
            make_finding(path="../secrets.txt")

    def test_nested_parent_directory_path_rejected(self) -> None:
        with pytest.raises(ValidationError, match="parent-directory"):
            make_finding(path="src/../lib/secrets.txt")

    def test_line_zero_rejected(self) -> None:
        with pytest.raises(ValidationError):
            make_finding(line=0)

    def test_line_negative_rejected(self) -> None:
        with pytest.raises(ValidationError):
            make_finding(line=-1)

    def test_line_float_rejected(self) -> None:
        with pytest.raises(ValidationError):
            make_finding(line=10.0)

    def test_line_bool_rejected(self) -> None:
        with pytest.raises(ValidationError):
            make_finding(line=True)

    def test_empty_path_rejected(self) -> None:
        with pytest.raises(ValidationError, match="empty"):
            make_finding(path="")

    def test_backslash_traversal_path_rejected(self) -> None:
        # Round-5 (D1): a backslash is rejected outright (POSIX paths
        # only) before any segment analysis — never normalised.
        with pytest.raises(ValidationError, match="backslash"):
            make_finding(path="..\\secrets")

    def test_mixed_separator_traversal_path_rejected(self) -> None:
        with pytest.raises(ValidationError, match="backslash"):
            make_finding(path="src\\..\\secrets.txt")

    def test_drive_relative_path_rejected(self) -> None:
        with pytest.raises(ValidationError, match="relative"):
            make_finding(path="C:secrets.txt")


class TestIntegrityEvent:
    def test_valid_construction(self) -> None:
        event = make_integrity_event()
        assert event.event_class == "soft"
        assert event.kind == "baseline_mismatch"
        assert event.evidence_hash == HEX64

    def test_invalid_event_class_rejected(self) -> None:
        with pytest.raises(ValidationError):
            make_integrity_event(event_class="fatal")

    def test_empty_kind_rejected(self) -> None:
        with pytest.raises(ValidationError):
            make_integrity_event(kind="")

    def test_bad_evidence_hash_rejected(self) -> None:
        with pytest.raises(ValidationError, match="evidence_hash"):
            make_integrity_event(evidence_hash="deadbeef")

    def test_uppercase_evidence_hash_rejected(self) -> None:
        with pytest.raises(ValidationError, match="evidence_hash"):
            make_integrity_event(evidence_hash="A" * 64)

    def test_extra_field_rejected(self) -> None:
        with pytest.raises(ValidationError, match="extra_forbidden"):
            make_integrity_event(note="extra")

    def test_mutation_after_creation_rejected(self) -> None:
        event = make_integrity_event()
        with pytest.raises(ValidationError, match="frozen"):
            event.kind = "other_kind"


class TestSerialization:
    def test_stage_result_json_round_trip(self) -> None:
        result = make_stage_result()
        restored = StageResult.model_validate_json(result.model_dump_json())
        assert restored == result

    def test_finding_json_round_trip(self) -> None:
        finding = make_finding()
        restored = Finding.model_validate_json(finding.model_dump_json())
        assert restored == finding

    def test_integrity_event_json_round_trip(self) -> None:
        event = make_integrity_event()
        restored = IntegrityEvent.model_validate_json(event.model_dump_json())
        assert restored == event

    def test_json_extra_field_rejected(self) -> None:
        payload = make_integrity_event().model_dump_json()
        data: dict[str, Any] = json.loads(payload)
        data["extra"] = 1
        with pytest.raises(ValidationError, match="extra_forbidden"):
            IntegrityEvent.model_validate_json(json.dumps(data))

    def test_stage_result_json_extra_field_rejected(self) -> None:
        payload = make_stage_result().model_dump_json()
        data: dict[str, Any] = json.loads(payload)
        data["extra"] = 1
        with pytest.raises(ValidationError, match="extra_forbidden"):
            StageResult.model_validate_json(json.dumps(data))

    def test_finding_json_extra_field_rejected(self) -> None:
        payload = make_finding().model_dump_json()
        data: dict[str, Any] = json.loads(payload)
        data["extra"] = 1
        with pytest.raises(ValidationError, match="extra_forbidden"):
            Finding.model_validate_json(json.dumps(data))


class TestProperties:
    @given(stage=NAME_STRATEGY, digest_hex=HEX_STRATEGY)
    def test_stage_result_json_round_trip_property(self, stage: str, digest_hex: str) -> None:
        result = StageResult(
            stage=stage,
            required=True,
            outcome="passed",
            tool_digest=f"sha256:{digest_hex}",
            stage_config_digest=f"sha256:{digest_hex}",
            runtime_config_digest=f"sha256:{digest_hex}",
            evidence_hashes=(digest_hex,),
        )
        restored = StageResult.model_validate_json(result.model_dump_json())
        assert restored == result


# --- Session 5 round-2 review fixes (Claude + DeepSeek notes; written first) --


class TestContractModelCopyValidation:
    """Review fix (round 2, note 5): contract ``model_copy`` must validate.

    pydantic's default ``model_copy(update=...)`` writes fields into the
    frozen instance without any validation, so an update can launder an
    empty stage name, a bogus outcome, an out-of-range line or a malformed
    digest into a contract object — the wire format itself. Every copy
    must rebuild through ``__init__`` so all validators run again.
    """

    @staticmethod
    def _stage_result() -> StageResult:
        return StageResult(
            stage="diff_guard",
            required=True,
            outcome="passed",
            stage_config_digest=DIGEST,
            runtime_config_digest=DIGEST,
            evidence_hashes=(HEX64,),
            started=START,
            ended=END,
        )

    @staticmethod
    def _finding() -> Finding:
        return Finding(
            fingerprint="RUF-F401:src/a.py:1",
            severity="low",
            status="new",
            rule_id="RUF-F401",
            path="src/a.py",
            line=1,
            message="unused import",
        )

    def test_stage_result_model_copy_invalid_update_raises(self) -> None:
        base = self._stage_result()
        with pytest.raises(ValidationError):
            base.model_copy(update={"stage": ""})
        with pytest.raises(ValidationError):
            base.model_copy(update={"outcome": "bogus"})  # type: ignore[dict-item]
        with pytest.raises(ValidationError):
            base.model_copy(update={"evidence_hashes": ("nothex",)})
        with pytest.raises(ValidationError):
            base.model_copy(update={"surprise": 1})  # type: ignore[dict-item]

    def test_stage_result_model_copy_valid_update_round_trips(self) -> None:
        base = self._stage_result()
        clone = base.model_copy(update={"outcome": "failed"})
        assert clone.outcome == "failed"
        assert clone.stage == base.stage
        assert clone.stage_config_digest == base.stage_config_digest
        assert clone.started == base.started and clone.ended == base.ended

    def test_stage_result_model_copy_without_update_is_valid(self) -> None:
        assert self._stage_result().model_copy() == self._stage_result()

    def test_finding_model_copy_invalid_update_raises(self) -> None:
        finding = self._finding()
        with pytest.raises(ValidationError):
            finding.model_copy(update={"severity": "extreme"})  # type: ignore[dict-item]
        with pytest.raises(ValidationError):
            finding.model_copy(update={"line": 0})
        with pytest.raises(ValidationError):
            finding.model_copy(update={"path": "../escape.py"})

    def test_finding_model_copy_valid_update_round_trips(self) -> None:
        finding = self._finding()
        clone = finding.model_copy(update={"line": 2})
        assert clone.line == 2
        assert clone.fingerprint == finding.fingerprint

    def test_integrity_event_model_copy_invalid_update_raises(self) -> None:
        event = IntegrityEvent(event_class="hard", kind="finding", evidence_hash=HEX64)
        with pytest.raises(ValidationError):
            event.model_copy(update={"evidence_hash": "nothex"})
        with pytest.raises(ValidationError):
            event.model_copy(update={"event_class": "impossible"})  # type: ignore[dict-item]

    def test_integrity_event_model_copy_valid_update_round_trips(self) -> None:
        event = IntegrityEvent(event_class="hard", kind="finding", evidence_hash=HEX64)
        clone = event.model_copy(update={"kind": "duplicate_finding"})
        assert clone.kind == "duplicate_finding"
        assert clone.evidence_hash == event.evidence_hash

    def test_model_construct_validates_on_every_contract(self) -> None:
        with pytest.raises(ValidationError):
            StageResult.model_construct(
                stage="",
                required=True,
                outcome="passed",
                stage_config_digest=DIGEST,
                runtime_config_digest=DIGEST,
            )
        with pytest.raises(ValidationError):
            Finding.model_construct(
                fingerprint="",
                severity="low",
                status="new",
                rule_id="r",
                path="src/a.py",
                line=1,
                message="m",
            )
        with pytest.raises(TypeError):
            bad_fields: Any = [1]  # deliberately not a set of field names
            IntegrityEvent.model_construct(
                bad_fields, event_class="hard", kind="k", evidence_hash=HEX64
            )  # a non-set _fields_set is a TypeError, never ignored


class TestRound2TaxonomyCrossModule:
    """Review pin (round 2, note 15): one taxonomy across every module.

    Outcomes and severities are zero-filled from the contract Literals; a
    module re-spelling a value would drift the whole report. The pin uses
    public behaviour only (zero-filled summary keys, emitted findings).
    """

    def test_outcome_vocabulary_is_single_sourced(self) -> None:
        literal = set(get_args(StageResult.model_fields["outcome"].annotation))
        stages = [
            StageResult(
                stage="a",
                required=True,
                outcome="passed",
                stage_config_digest=DIGEST,
                runtime_config_digest=DIGEST,
            ),
            StageResult(
                stage="b",
                required=True,
                outcome="failed",
                stage_config_digest=DIGEST,
                runtime_config_digest=DIGEST,
            ),
            StageResult(
                stage="c",
                required=True,
                outcome="skipped",
                stage_config_digest=DIGEST,
                runtime_config_digest=DIGEST,
            ),
            StageResult(
                stage="d",
                required=True,
                outcome="error",
                stage_config_digest=DIGEST,
                runtime_config_digest=DIGEST,
            ),
            StageResult(
                stage="e",
                required=False,
                outcome="not_required",
                stage_config_digest=DIGEST,
                runtime_config_digest=DIGEST,
            ),
        ]
        summary = verdict.render_verdict(stages, ("a", "b", "c", "d", "e")).summary
        assert set(summary.stages_by_outcome) == literal

    def test_severity_vocabulary_is_single_sourced(self) -> None:
        literal = set(get_args(Finding.model_fields["severity"].annotation))
        findings = [
            Finding(
                fingerprint=f"RUF-F40{i}:src/a.py:{i}",
                severity=severity,
                status="new",
                rule_id=f"RUF-F40{i}",
                path="src/a.py",
                line=i + 1,
                message="unused import",
            )
            for i, severity in enumerate(sorted(literal))
        ]
        stage = StageResult(
            stage="a",
            required=True,
            outcome="failed",
            stage_config_digest=DIGEST,
            runtime_config_digest=DIGEST,
        )
        summary = verdict.render_verdict([stage], ("a",), {"a": findings}).summary
        assert set(summary.findings_by_severity) == literal

    def test_hard_severities_stay_within_the_contract_ladder(self) -> None:
        literal = set(get_args(Finding.model_fields["severity"].annotation))
        assert literal >= verdict.HARD_SEVERITIES
        assert frozenset({"high", "critical"}) == verdict.HARD_SEVERITIES

    def test_static_severity_map_values_stay_in_the_ladder(self) -> None:
        from gate_core import static_analysis

        literal = set(get_args(Finding.model_fields["severity"].annotation))
        for value in (
            *static_analysis.RUFF_SEVERITY_MAP.values(),
            *static_analysis.BANDIT_SEVERITY_MAP.values(),
            *static_analysis.PYRIGHT_SEVERITY_MAP.values(),
        ):
            assert value in literal

    def test_diff_guard_signal_severities_stay_hard(self) -> None:
        diff = (
            "diff --git a/.env b/.env\n"
            "--- a/.env\n+++ b/.env\n@@ -0,0 +1 @@\n+SECRET=1\n"
            "diff --git a/pyproject.toml b/pyproject.toml\n"
            "--- a/pyproject.toml\n+++ b/pyproject.toml\n"
            "@@ -1 +1 @@\n-a\n+b\n"
        )
        result = diff_guard.run_diff_guard(diff)
        literal = set(get_args(Finding.model_fields["severity"].annotation))
        assert {finding.severity for finding in result.findings} == {"critical", "high"}
        assert {finding.severity for finding in result.findings} <= literal
        assert {finding.severity for finding in result.findings} <= verdict.HARD_SEVERITIES
        assert result.stage_result.stage == diff_guard.STAGE_NAME
