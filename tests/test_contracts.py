"""Tests for the M0 Session 1 contract models.

Written BEFORE the implementation (test-first rule in AGENTS.md): the first
run of this suite was red (missing module), then green after
``src/gate_core/contracts.py`` was implemented.

Run: ``uv run pytest``
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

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
        with pytest.raises(ValidationError, match="parent-directory"):
            make_finding(path="..\\secrets")

    def test_mixed_separator_traversal_path_rejected(self) -> None:
        with pytest.raises(ValidationError, match="parent-directory"):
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
