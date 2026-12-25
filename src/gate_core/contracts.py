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

Model construction (Session 5 round-2 review hardening)
-------------------------------------------------------
Like the verdict and report models, the contracts cannot be constructed
or copied unvalidated: ``model_construct`` validates exactly like
``__init__``, and ``model_copy(update=...)`` rebuilds through
``__init__`` instead of writing the update fields into the frozen
instance without validation (pydantic's default would launder an empty
``stage``, a bogus ``outcome`` or an out-of-range ``line`` past every
validator — and the CLI/adapter pipeline feeds these models to the
report, the wire format itself).
"""

from __future__ import annotations

import copy
import json
import re
import unicodedata
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Literal, Self, cast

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

#: The one canonical wire form for datetimes (Session 5 round-5 review
#: hardening, D1): strict ISO-8601 with the ``T`` separator, the full
#: date and time, optional microseconds and a ``Z`` or ``±HH:MM``
#: offset. ``datetime.fromisoformat`` alone also accepts compact
#: (``20261223T121000+00:00``), space-separated and week-date spellings
#: — deceptive forms a contract must never carry.
_WIRE_DATETIME: re.Pattern[str] = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})"
)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """``object_pairs_hook`` for JSON reloads: no repeated keys, ever.

    Session 5 round-5 review hardening (A4): ``json`` semantics keep the
    LAST value for a repeated key, so a crafted document can shadow a
    verdict, downgrade a severity or launder a path past any reader that
    compares only the surviving value. A repeated key at any nesting
    depth is a hard parse failure instead.
    """
    seen: set[str] = set()
    for key, _value in pairs:
        if key in seen:
            raise ValueError(f"duplicate JSON key: {key!r}")
        seen.add(key)
    return dict(pairs)


def _check_fields_set(value: object) -> None:
    """Fail closed on a ``_fields_set`` that is neither None nor a set.

    The declared ``set[str] | frozenset[str] | None`` parameter type is
    trusted statically; dynamically-typed callers can still pass anything,
    so the runtime check takes the value as plain ``object`` (the same
    discipline as the verdict engine).
    """
    if value is not None and not isinstance(value, (set, frozenset)):
        raise TypeError(
            f"_fields_set must be a set or frozenset of field names or None, "
            f"not {type(value).__name__}"
        )


class _ValidatedModel(BaseModel):
    """Shared base for the contract models: construction never skips validation.

    pydantic's default ``model_construct`` bypasses validation and its
    default ``model_copy(update=...)`` writes the update fields straight
    into the frozen instance without any validation — either would let
    invalid data past the digest-format validators, the strict types and
    the cross-field invariants. The overrides make every construction
    path validate exactly like ``__init__`` (local copy by design: each
    module keeps its own private hardening base, like ``verdict`` and
    ``report`` do; no cross-module private imports).

    Session 5 round-5 hardening (A4): ``model_validate_json`` first runs
    a duplicate-key-rejecting parse over the whole document, so a
    repeated key at ANY nesting depth (a forged verdict or severity
    included) raises ``ValueError`` before pydantic's own last-key-wins
    parser can accept it.
    """

    @classmethod
    def model_validate_json(  # type: ignore[override]
        cls, json_data: str | bytes, *, strict: bool | None = None
    ) -> Any:
        try:
            json.loads(json_data, object_pairs_hook=_reject_duplicate_keys)
        except json.JSONDecodeError:
            # Garbage JSON keeps pydantic's own controlled ValidationError
            # (the documented reload taxonomy); only the duplicate-key
            # ValueError raised by the hook pre-empts validation.
            return super().model_validate_json(json_data)
        return super().model_validate_json(json_data)

    @classmethod
    def model_construct(
        cls, _fields_set: set[str] | frozenset[str] | None = None, **values: Any
    ) -> Self:
        _check_fields_set(_fields_set)
        return cls(**values)

    def model_copy(
        self,
        *,
        update: Mapping[str, Any] | None = None,
        deep: bool = False,
    ) -> Self:
        """Validated copy: pydantic's default bypasses validation.

        pydantic's ``model_copy`` writes ``update`` fields straight into
        the instance without any validation, letting an empty ``stage``
        or a bogus ``outcome`` into a frozen, already-validated contract
        object. The override rebuilds through ``__init__`` so every
        validator runs again. Without ``update``, the already-validated
        frozen value is its own copy; ``deep`` only deep-copies the
        nested mutable containers.
        """
        if not update and not deep:
            return self
        base = copy.deepcopy(self) if deep else self
        if not update:
            return base
        merged: dict[str, Any] = {name: getattr(base, name) for name in type(base).model_fields}
        merged.update(update)
        return type(base)(**merged)


class StageResult(_ValidatedModel):
    """Outcome of one verification stage run.

    Invariants (enforced after field validation):

    - ``outcome == "not_required"`` is only valid when ``required`` is false.
    - When both ``started`` and ``ended`` are set, ``ended >= started``.
    - ``started``/``ended`` are canonicalised to UTC at validation: an
      aware input in any offset is stored as the same instant in UTC, so
      the documented ``Z``-suffix serialisation holds for every accepted
      input and the evidence digest is offset-independent (a naive value
      still fails the ``AwareDatetime`` strict check — it is never
      silently reinterpreted as local time).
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

    @field_validator("evidence_hashes", mode="before")
    @classmethod
    def _refreeze_evidence_hashes(cls, value: object) -> object:
        """Re-freeze a materialised JSON array into the model's tuple.

        Python-mode validators higher up the report tree materialise
        nested JSON into Python shapes; the round-2 report reload needs
        the array-as-list form accepted here and re-frozen. This is the
        one shape conversion permitted (Session 5 round-2 review): every
        element is still strict-validated (string, sha256 hex) — no
        value coercion of any kind.
        """
        if isinstance(value, list):
            return tuple(cast("Sequence[str]", value))
        return value

    @field_validator("started", "ended", mode="before")
    @classmethod
    def _parse_wire_datetimes(cls, value: object) -> object:
        """Accept the canonical ISO-8601 wire form and canonicalise to UTC.

        Raw JSON input already parses ISO-8601 strings for
        ``AwareDatetime`` in strict mode; a materialised reload hands the
        same wire string to this validator as a Python ``str``, so it is
        parsed here instead (malformed strings still raise — nothing is
        coerced silently). Non-string values pass through untouched.

        Round-5 hardening (D1): a wire string must carry the one
        canonical form first — ``datetime.fromisoformat`` silently
        accepts compact, space-separated and week-date spellings, which
        would let a deceptive timestamp past validation; those are
        rejected here with a clear error.

        Round-3 review hardening (L4): every aware value — parsed wire
        string or datetime instance — is canonicalised to UTC so the
        same instant always serialises to the identical ``Z``-suffixed
        form regardless of the offset it arrived in; a naive value is
        left untouched so ``AwareDatetime`` still rejects it.
        """
        if isinstance(value, str):
            if _WIRE_DATETIME.fullmatch(value) is None:
                msg = (
                    "invalid ISO-8601 datetime (expected the canonical "
                    f"YYYY-MM-DDTHH:MM:SS[.ffffff](Z|±HH:MM) form): {value!r}"
                )
                raise ValueError(msg)
            try:
                parsed = datetime.fromisoformat(value)
            except ValueError as exc:
                raise ValueError(f"invalid ISO-8601 datetime: {value!r}") from exc
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                return parsed
            return parsed.astimezone(UTC)
        if (
            isinstance(value, datetime)
            and value.tzinfo is not None
            and value.utcoffset() is not None
        ):
            return value.astimezone(UTC)
        return value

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


class Finding(_ValidatedModel):
    """A single issue reported by an analysis stage.

    ``path`` must be a canonical relative POSIX path (round-5 review
    hardening, D1): no parent-directory (``..``) or current-directory
    (``.``) segments, no empty ``//`` segments, no backslash, no leading
    or trailing space, no absolute or Windows-drive prefix, and every
    character printable (control, format — zero-width and bidi — and
    line-separator code points are refused by ``isprintable``), so a
    deceptive path cannot spoof a benign one. ``line`` is 1-based.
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
        if "\\" in value:
            msg = "path must be a POSIX path without backslashes"
            raise ValueError(msg)
        segments = value.split("/")
        if any(segment == "" for segment in segments):
            msg = "path must not contain empty path segments"
            raise ValueError(msg)
        if ".." in segments:
            msg = "path must not contain parent-directory ('..') segments"
            raise ValueError(msg)
        if "." in segments:
            msg = "path must not contain current-directory ('.') segments"
            raise ValueError(msg)
        if value[0] == " " or value[-1] == " ":
            msg = "path must not have a leading or trailing space"
            raise ValueError(msg)
        if not value.isprintable():
            msg = (
                "path must contain only printable characters "
                "(control, format and line-separator code points are rejected)"
            )
            raise ValueError(msg)
        return value


class IntegrityEvent(_ValidatedModel):
    """An integrity-relevant event emitted during a Gate run.

    ``event_class`` is named that way (not ``class``) because ``class`` is a
    reserved Python keyword.

    Round-3 review hardening (N15): the ``kind`` of a decision-driving
    event (``hard`` or ``soft``) must be a single clean line — a control
    character (newline, carriage return, tab, NUL, escape, DEL, or the
    Unicode line/paragraph separators) would forge extra lines in the
    human-readable decision trace.

    Round-5 review hardening (B1): ``info`` events get the same rule.
    The verdict engine cites EVERY event kind in the trace ("integrity
    event (info, kind=...) cited"), so a newline in an info kind forges
    trace lines exactly like a hard one would — and the kind would
    inevitably raise at the trace boundary anyway, so refusing it at
    construction keeps the error taxonomy honest (a constructed event is
    always renderable).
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

    @model_validator(mode="after")
    def _check_kind_is_trace_safe(self) -> Self:
        for char in self.kind:
            if unicodedata.category(char) in ("Cc", "Zl", "Zp"):
                raise ValueError(
                    "kind must be a single clean line for every event class "
                    f"(event_class={self.event_class!r}): control or line-separator "
                    f"character {char!r} would forge decision-trace lines"
                )
        return self
