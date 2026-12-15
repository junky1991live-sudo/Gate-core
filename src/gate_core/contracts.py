"""Contract models for Gate (M0, Session 1).

These models define the stable, validated data contracts that flow between
Gate components. They are intentionally strict:

- ``frozen=True``   -> instances are immutable after validation.
- ``extra="forbid"``-> unknown fields are rejected, not ignored.
- ``strict=True``   -> no silent type coercions (e.g. no float -> int).

Digest formats (documented interpretation of the Session 1 spec):

- ``tool_digest``, ``stage_config_digest``, ``runtime_config_digest``:
  the literal ``sha256:`` prefix followed by 64 lowercase hex characters.
- ``evidence_hashes`` entries and ``IntegrityEvent.evidence_hash``:
  bare 64 lowercase hex characters (a sha256 hexdigest).
"""

from __future__ import annotations

import re
from typing import Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

_SHA256_PREFIXED: re.Pattern[str] = re.compile(r"sha256:[0-9a-f]{64}")
_SHA256_HEX: re.Pattern[str] = re.compile(r"[0-9a-f]{64}")
_WINDOWS_DRIVE: re.Pattern[str] = re.compile(r"[A-Za-z]:")


class StageResult(BaseModel):
    """Outcome of one verification stage run.

    Invariants (enforced after field validation):

    - ``outcome == "not_required"`` is only valid when ``required`` is false.
    - When both ``started`` and ``ended`` are set, ``ended >= started``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    stage: str = Field(min_length=1)
    required: bool
    outcome: Literal["passed", "failed", "skipped", "error", "not_required"]
    tool_digest: str | None = None
    stage_config_digest: str
    runtime_config_digest: str
    baseline_ref: str | None = None
    evidence_hashes: tuple[str, ...] = ()
    started: AwareDatetime | None = None
    ended: AwareDatetime | None = None

    @field_validator("tool_digest")
    @classmethod
    def _validate_tool_digest(cls, value: str | None) -> str | None:
        if value is not None and _SHA256_PREFIXED.fullmatch(value) is None:
            msg = "tool_digest must be 'sha256:' followed by 64 lowercase hex characters"
            raise ValueError(msg)
        return value

    @field_validator("stage_config_digest", "runtime_config_digest")
    @classmethod
    def _validate_config_digest(cls, value: str) -> str:
        if _SHA256_PREFIXED.fullmatch(value) is None:
            msg = "digest must be 'sha256:' followed by 64 lowercase hex characters"
            raise ValueError(msg)
        return value

    @field_validator("evidence_hashes")
    @classmethod
    def _validate_evidence_hashes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            if _SHA256_HEX.fullmatch(item) is None:
                msg = "each evidence hash must be 64 lowercase hex characters"
                raise ValueError(msg)
        return value

    @model_validator(mode="after")
    def _check_invariants(self) -> Self:
        if self.outcome == "not_required" and self.required:
            msg = "outcome 'not_required' is only valid when required is False"
            raise ValueError(msg)
        if self.started is not None and self.ended is not None and self.ended < self.started:
            msg = "ended must not be earlier than started"
            raise ValueError(msg)
        return self


class Finding(BaseModel):
    """A single issue reported by an analysis stage.

    ``path`` must be a relative path without parent-directory (``..``)
    segments; ``line`` is 1-based.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    fingerprint: str = Field(min_length=1)
    severity: Literal["info", "low", "medium", "high", "critical"]
    status: Literal["new", "baseline"]
    rule_id: str
    path: str
    line: int = Field(ge=1)
    message: str

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        if not value:
            msg = "path must not be empty"
            raise ValueError(msg)
        if value.startswith(("/", "\\")) or _WINDOWS_DRIVE.match(value) is not None:
            msg = "path must be a relative path"
            raise ValueError(msg)
        if ".." in value.replace("\\", "/").split("/"):
            msg = "path must not contain parent-directory ('..') segments"
            raise ValueError(msg)
        return value


class IntegrityEvent(BaseModel):
    """An integrity-relevant event emitted during a Gate run.

    ``event_class`` is named that way (not ``class``) because ``class`` is a
    reserved Python keyword.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    event_class: Literal["hard", "soft", "info"]
    kind: str = Field(min_length=1)
    evidence_hash: str

    @field_validator("evidence_hash")
    @classmethod
    def _validate_evidence_hash(cls, value: str) -> str:
        if _SHA256_HEX.fullmatch(value) is None:
            msg = "evidence_hash must be 64 lowercase hex characters (sha256 hexdigest)"
            raise ValueError(msg)
        return value
