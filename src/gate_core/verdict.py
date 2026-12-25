"""Verdict engine for Gate (M0, Session 4).

Pure decision logic: renders a ``Verdict`` report (decision, an ordered
human-readable decision trace, and summary counts) from an ordered list of
``StageResult`` contract objects, the run's required-stage set, and the
findings each stage produced. No network, no LLM, no filesystem access, no
clock, no randomness: the same inputs always render an identical verdict.
Non-contract input objects raise ``TypeError``/``ValueError``; every valid
input renders a verdict (nothing valid raises). Includes the Session 4.1
review-round-1 hardening (input container rejection, one-pass snapshots,
fail-closed model construction) and the round-2 owner-note fixes (the
``render_verdict`` ``stage_results`` annotation widened to ``Iterable``
and ``_fields_set`` accepting ``frozenset``).

Documented interpretation of the Session 4 (frozen v5.2) brief
===============================================================

Decision and strictness
-----------------------
``decision`` is one of ``pass`` | ``block`` | ``needs_human``, ranked by
strictness ``pass < needs_human < block`` (``DECISION_STRICTNESS``). The
rendered decision is the maximum strictness over all collected reasons, so
combining reasons can only ever make the verdict stricter, never looser —
the fail-closed monotonicity property: adding a worse stage result (or a
hard finding) never improves the decision.

Block reasons
-------------
- any hard-severity finding — severity ``high`` or ``critical``
  (``HARD_SEVERITIES``) — on ANY stage, required or optional, attributed
  or orphaned; or
- a FAILED required stage; or
- any HARD integrity event handed to the render (``integrity_events``):
  tamper signals bind the verdict — no number of passing stages can
  outweigh, average away or dilute them.

needs_human reasons (never a pass)
----------------------------------
- a SOFT integrity event (a warning signal is a human decision point,
  never a pass);
- with the integrity-event channel engaged (``integrity_events`` is not
  ``None``), any stage carrying NO evidence hashes: an unevidenced
  stage cannot back its outcome, so the render fails closed;
- the stage result list is empty (nothing was verified);
- the required set is EMPTY while stages exist (round-5 hardening,
  A3): a run that required nothing verified nothing as mandatory —
  "not-required-only" stages are exactly as unproven as no stages;
- ANY stage was skipped, required or optional (round-5 hardening, A3):
  a skipped stage means the run is incomplete — an incomplete run is a
  human decision point, never a pass;
- a required stage errored, or is absent from the results entirely (an
  absent required stage is treated as skipped);
- a required stage says ``not_required`` or declares ``required=False``
  while the run's required set includes it (not_required-when-required);
- duplicate stage names: the input is rejected as a whole — neither
  last-wins nor first-wins; both results are still fully evaluated (so
  harder signals can still block) and both are counted in the summary;
- a failed or errored OPTIONAL stage: the brief enumerates block only for
  failed required stages and hard findings, and fail-closed defaults the
  unlisted case to needs_human — never a pass;
- findings attributed (via ``findings_by_stage``) to a stage name that is
  not in the stage results (orphan findings), even when the orphaned
  sequence is empty — the run's bookkeeping names a stage that did not
  report;
- a stage whose self-declared ``required`` flag disagrees with the run's
  required set in EITHER direction: the two requiredness sources must
  agree, otherwise a human decides.

Pass
----
Only when the list is non-empty and duplicate-free, the required set is
non-empty, every required stage is present and passed with consistent
flags, no stage was skipped, no stage failed or errored, and no finding
is hard-severity.

Findings
--------
``Finding`` carries no stage field and ``StageResult`` carries no findings
field, so findings enter per stage via ``findings_by_stage`` (stage name ->
findings), mirroring the per-stage bundles the stage adapters already
produce (e.g. ``StaticAnalysisResult``). Soft severities (info / low /
medium) never block; they are counted and cited in the trace. ``high`` and
``critical`` block (``HARD_SEVERITIES``): they are the top rungs of the
contract's five-level ladder, and the adapters map only genuinely severe
tool output there (bandit ``HIGH``; nothing else). Findings for a
duplicated stage name are attributed once, to the first result carrying
that name — the duplicate itself already forces needs_human.

Baseline status
---------------
``Finding.status`` never modulates severity: a ``baseline`` high/critical
finding blocks exactly like a ``new`` one — intended, and fail closed. M0
has no baseline store, so a self-declared ``baseline`` label has been
vetted by nothing: honouring the label would let a run relabel a real
hard finding out of its block. Soft ``baseline`` findings are counted and
cited like any other soft finding and never block.

Input handling (Session 4.1 hardening)
--------------------------------------
``required_stages`` and every ``findings_by_stage`` value are rejected with
``TypeError`` when given as ``str``/``bytes``, empty or not: element-wise
iteration would launder a string's characters as stage names (``"lint"``
would become four required stages), and an empty string would silently
pass as a findings-free container. Stage results, each findings sequence,
and the findings mapping itself are snapshotted in ONE pass (``tuple()``
and a plain dict) BEFORE validation, and the snapshots — not the
caller's objects — are validated and rendered: a sequence or mapping that
changes content between the validation pass and the render pass (TOCTOU)
cannot make the verdict describe data that was never validated. Any
iterable of stage results is accepted and consumed exactly once, by the
snapshot.

Model construction (Session 4.1 hardening; Session 5 review round)
-------------------------------------------------------------------
``Verdict`` and ``VerdictSummary`` cannot be constructed unvalidated:
``model_construct`` validates exactly like ``__init__``, so invalid input
— unknown decision values, wrong types, extra fields, missing required
fields — raises the documented ``TypeError``/``ValueError`` (pydantic's
``ValidationError`` subclasses ``ValueError``) instead of producing a
broken instance that fails later with ``AttributeError``/``KeyError`` or
silently passing around. ``_fields_set`` is accepted for signature
compatibility: it must be ``None`` or a set or frozenset of field names
(else ``TypeError``); the tracked field set is always the provided keys.
The Session 5 consolidated review round added the same guarantee for
``model_copy``: pydantic's default copies write ``update`` fields without
any validation, so the override rebuilds through ``__init__`` and an
update can never launder an unknown decision or a wrong type into a
frozen verdict. ``DECISION_STRICTNESS`` is likewise a read-only mapping
now: it is shared state consulted by every render, and runtime mutation
could silently change every later run's ranking.

Determinism
-----------
Stage entries follow input order; duplicate names are reported in
first-occurrence order; orphan-finding and missing-required lines are
reported in sorted (alphabetical) order; the required set is normalised
by validation + deduplication + sorting. The verdict never depends on dict
iteration order, hash seeds, wall-clock time, or randomness: same input,
identical verdict and identical trace order.

Trace format
------------
Each line cites the stage, the outcome, or the finding severities it
depends on, e.g. ``stage 'lint' (required): outcome=failed -> block`` or
``stage 'lint': 2 finding(s) (critical=1, low=1) -> block``. Severity
counts inside a line are the non-zero severities in descending order.
Integrity events are cited in input order: a hard event as
``integrity event (hard, kind=...) blocks the verdict``, a soft event
as requiring human review, an info event as cited-but-non-blocking,
and an unevidenced stage (channel engaged) as carrying no evidence.
A skipped stage is needs_human whether required or optional (round-5,
A3): the trace says ``outcome=skipped -> needs_human``.
A pass closes the trace with one summary line.

Evidence digest binding
------------------------
``verdict_evidence_digest`` hashes the canonical snapshot of the
validated inputs (stage results, required set, findings, events) into
one ``sha256:``-prefixed digest. Round-6 hardening (owner note 2): the
digest is TIMESTAMP-FREE — each stage's ``started``/``ended`` are
dropped before hashing, because the render never reads them and the
real per-stage clock would otherwise make identical evidence hash
differently at different wall-clock times. The timing surface is
pinned separately, at the report level (``run_binding_digest`` in
``gate_core.report``), so timestamp integrity on reload is preserved
without breaking deterministic evidence. ``render_verdict`` accepts
the digest of a previously rendered run (``bound_evidence_digest``),
recomputes it over the inputs actually handed to THIS render, and
fails closed with ``ValueError`` on any mismatch — tampered,
truncated or swapped evidence can never silently re-render as a
verdict.

Out of M0 scope (documented decision): baseline comparison.
(CLI wiring and report writing landed in Session 5:
``gate_core.cli`` consumes this module and ``gate_core.report``
renders the run report.)
"""

from __future__ import annotations

import copy
import hashlib
import json
import unicodedata
from collections.abc import Iterable, Iterator, Mapping, Sequence
from types import MappingProxyType
from typing import Any, Literal, Self, TypeVar, cast

from pydantic import BaseModel, ConfigDict, field_serializer, model_validator

from gate_core.contracts import Finding, IntegrityEvent, StageResult

Decision = Literal["pass", "block", "needs_human"]


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """``object_pairs_hook`` for JSON reloads: no repeated keys, ever.

    Round-5 hardening (A4): ``json`` keeps the LAST value for a repeated
    key, so a crafted verdict document could shadow a field (a forged
    ``decision`` or ``severity``) past any reader that compares only the
    surviving value. A repeated key at any nesting depth is a hard parse
    failure instead (local copy of the contracts hook — each module
    keeps its own private hardening helpers).
    """
    seen: set[str] = set()
    for key, _value in pairs:
        if key in seen:
            raise ValueError(f"duplicate JSON key: {key!r}")
        seen.add(key)
    return dict(pairs)


#: Strictness ranking of the three decisions: pass < needs_human < block.
#: The rendered decision is the maximum strictness over all reasons, so
#: extra reasons can only make the verdict stricter, never looser. A
#: read-only mapping: it is shared state consulted by every render, and
#: runtime mutation could silently change every later run's ranking.
_DECISION_RANKS: tuple[tuple[Decision, int], ...] = (
    ("pass", 0),
    ("needs_human", 1),
    ("block", 2),
)
DECISION_STRICTNESS: Mapping[Decision, int] = MappingProxyType(dict(_DECISION_RANKS))

#: Finding severities that block: the top two rungs of the contract's
#: five-level ladder. Re-tune here if the adapters' severity mapping moves.
HARD_SEVERITIES: frozenset[str] = frozenset({"high", "critical"})

_OUTCOME_ORDER: tuple[str, ...] = (
    "passed",
    "failed",
    "skipped",
    "error",
    "not_required",
)
_SEVERITY_ORDER: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
_SEVERITY_DESCENDING: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

_CountValue = TypeVar("_CountValue")


class _ReadOnlyCounts(Mapping[str, _CountValue]):
    """A non-dict mapping that refuses every mutation (read-only exposure).

    The verdict's summary counts are shared evidence: a caller mutating
    ``stages_by_outcome`` after the render would silently change what a
    later serialisation reports. Round-3 review hardening: the wrapper
    must NOT subclass ``dict`` — a ``dict`` subclass stays mutable
    straight through the C level (``dict.__setitem__``/``dict.update``/
    ``dict.clear`` and ``mapping.__init__`` bypass every overridden
    mutator). As a plain ``Mapping`` implementation each of those
    raises ``TypeError``, and reads, plain-dict equality,
    ``copy.deepcopy`` (via ``__reduce__``) and serialisation (via the
    field serializers, which unwrap to plain dicts) all keep working.

    Round-5 review hardening (A1): the storage itself is a
    ``MappingProxyType`` over a private dict (C-level dict mutation
    through ``_data`` raises ``TypeError``), and ``__setattr__`` /
    ``__delattr__`` refuse rebinding (``counts._data = ...`` raises
    instead of swapping the storage under a validated verdict). The one
    residual pure-Python escape, ``object.__setattr__`` on the wrapper,
    has the same power as rewriting any frozen pydantic model — the
    report writer re-verifies the digest and re-renders the verdict at
    serialisation time, so such a tamper fails closed there (see
    ``gate_core.report.report_json``).
    """

    __slots__ = ("_data",)

    _data: Mapping[str, _CountValue]

    def _immutable(self, *args: object, **kwargs: object) -> None:
        raise TypeError("the verdict summary counts are read-only")

    # The documented mutation surface keeps raising the structured
    # TypeError (never an AttributeError): the class no longer
    # subclasses dict, so these overrides are the whole surface.
    __setitem__ = _immutable  # type: ignore[assignment]
    __delitem__ = _immutable  # type: ignore[assignment]
    clear = _immutable  # type: ignore
    pop = _immutable  # type: ignore
    popitem = _immutable  # type: ignore
    setdefault = _immutable  # type: ignore
    update = _immutable  # type: ignore
    __ior__ = _immutable  # type: ignore

    def __setattr__(self, name: str, value: object) -> None:
        raise TypeError("the verdict summary counts are read-only")

    def __delattr__(self, name: str) -> None:
        raise TypeError("the verdict summary counts are read-only")

    def __init__(self, data: Mapping[str, _CountValue]) -> None:
        if hasattr(self, "_data"):
            # A re-init call on a live instance would replace the
            # storage past every guard: refuse it like every mutator.
            raise TypeError("the verdict summary counts are read-only")
        object.__setattr__(self, "_data", MappingProxyType(dict(data)))

    def __getitem__(self, key: str) -> _CountValue:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Mapping):
            # dict.__eq__ compares any Mapping with ``keys`` correctly,
            # so the plain-dict comparison semantics are preserved.
            return self._data == other
        return NotImplemented

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self._data!r})"

    def __reduce__(
        self,
    ) -> tuple[type[_ReadOnlyCounts[_CountValue]], tuple[dict[str, _CountValue]]]:
        return (self.__class__, (dict(self),))


class _ValidatedModel(BaseModel):
    """Shared base for the verdict models: construction never skips validation.

    pydantic's default ``model_construct`` bypasses validation, which turns
    invalid input into broken instances: unknown decision values, wrong
    types and extra fields are stored as-is, and missing required fields
    only surface later as ``AttributeError``/``KeyError``. The override
    makes ``model_construct`` validate exactly like ``__init__``, so invalid
    input raises the documented ``TypeError``/``ValueError`` (pydantic
    ``ValidationError`` subclasses ``ValueError``) and a valid call always
    returns a fully valid, frozen instance. ``_fields_set`` is accepted for
    signature compatibility: it must be ``None`` or a set or frozenset of
    field names (else ``TypeError``); the tracked field set is always the
    provided keys.

    Round-5 hardening (A4): ``model_validate_json`` first runs a
    duplicate-key-rejecting parse, so a repeated key anywhere in a
    reloaded verdict (a forged ``decision`` included) raises
    ``ValueError`` instead of last-key-wins.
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
        the instance without any validation, letting an unknown decision
        value or a wrong type into a frozen, already-validated model —
        exactly the laundering the hardened ``model_construct`` prevents.
        The override rebuilds through ``__init__`` so every validator
        runs again. Without ``update``, the already-validated frozen
        value is its own copy; ``deep`` only deep-copies the nested
        mutable containers (revalidation reconstructs them anyway).
        """
        if not update and not deep:
            return self
        base = copy.deepcopy(self) if deep else self
        if not update:
            return base
        merged: dict[str, Any] = {name: getattr(base, name) for name in type(base).model_fields}
        # Unwrap this module's read-only counts: they are non-dict
        # Mappings, and strict dict validation would reject them on
        # the rebuild. The rebuild re-wraps through the model validator.
        for name, value in merged.items():
            if isinstance(value, _ReadOnlyCounts):
                merged[name] = dict(cast("Mapping[str, Any]", value))
        merged.update(update)
        return type(base)(**merged)


class VerdictSummary(_ValidatedModel):
    """Aggregate counts that accompany a :class:`Verdict`.

    ``duplicate_stage_names`` counts distinct duplicated names (not extra
    occurrences); ``stages_by_outcome`` and ``findings_by_severity`` are
    zero-filled over the full contract vocabularies, in contract order,
    and are exposed read-only (Session 5 round-2 hardening): the counts
    are rendered evidence, and a caller mutating them after the render
    could silently change what a later serialisation reports.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    total_stages: int
    required_stages: int
    required_missing: int
    duplicate_stage_names: int
    stages_by_outcome: dict[str, int]
    findings_by_severity: dict[str, int]
    hard_findings: int
    soft_findings: int
    trace_entries: int

    @model_validator(mode="after")
    def _wrap_counts_read_only(self) -> Self:
        for field in ("stages_by_outcome", "findings_by_severity"):
            counts = getattr(self, field)
            if not isinstance(counts, _ReadOnlyCounts):
                object.__setattr__(self, field, _ReadOnlyCounts(counts))
        return self

    @field_serializer("stages_by_outcome", "findings_by_severity")
    def _serialise_read_only_counts(self, value: dict[str, int]) -> dict[str, int]:
        """Unwrap the read-only counts for serialisation (plain dict out).

        The exposure wrapper is a non-dict ``Mapping`` (round-3
        hardening: a ``dict`` subclass stayed mutable through the C
        level), so the serializer hands pydantic a plain dict copy — the
        serialised shape and the round-trip are unchanged.
        """
        return dict(value)


class Verdict(_ValidatedModel):
    """Final gate verdict: decision, ordered trace, summary counts."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    decision: Decision
    decision_trace: tuple[str, ...]
    summary: VerdictSummary


def _check_required_name(index: int, value: object) -> str:
    """Validate one required-stage name; fail closed on non-strings/empties."""
    if not isinstance(value, str):
        raise TypeError(f"required_stages[{index}] must be a string, got {type(value).__name__}")
    if not value:
        raise ValueError("required stage names must not be empty")
    return value


def _check_mapping(value: object) -> None:
    if not isinstance(value, Mapping):
        raise TypeError(f"findings_by_stage must be a mapping, got {type(value).__name__}")


def _check_str_key(value: object) -> None:
    if not isinstance(value, str):
        raise TypeError(f"findings_by_stage keys must be strings, got {type(value).__name__}")


def _check_findings_sequence(key: str, value: object) -> None:
    if not isinstance(value, Sequence):
        raise TypeError(
            f"findings_by_stage[{key!r}] must be a sequence, got {type(value).__name__}"
        )


def _check_finding(key: str, index: int, value: object) -> None:
    # Exact type (round-3 review hardening, Perplexity blocker 2): a
    # Finding subclass can override accessors and lie; a dynamically-typed
    # caller passing one is type confusion, not a usable finding.
    if type(value) is not Finding:
        raise TypeError(
            f"findings_by_stage[{key!r}][{index}] must be a Finding, got {type(value).__name__}"
        )


def _check_stage_result(index: int, value: object) -> None:
    # Exact type (Perplexity blocker 2): a StageResult subclass can forge
    # its dumps; only the exact contract instance is accepted.
    if type(value) is not StageResult:
        raise TypeError(f"stage_results[{index}] must be a StageResult, got {type(value).__name__}")


def _snapshot_stages(stage_results: Iterable[StageResult]) -> tuple[StageResult, ...]:
    """Snapshot and validate the stage results in one pass (fail closed).

    ``str``/``bytes`` containers are rejected up front: iterating a
    string element-wise would launder its characters as stage results,
    and an EMPTY string would silently pass as "no stages", rendering a
    fail-closed verdict for what is really type confusion (the same
    Session 4.1 hardening the findings containers and the required-stage
    iterable get). A non-iterable scalar gets the same structured
    ``TypeError`` instead of CPython's bare "'int' object is not
    iterable" — the render and the digest helper share this snapshot,
    so every entry point rejects the same inputs identically.
    """
    if isinstance(stage_results, (str, bytes)):
        raise TypeError(
            f"stage_results must be an iterable of StageResult, not {type(stage_results).__name__}"
        )
    try:
        stages = tuple(stage_results)
    except TypeError as exc:
        raise TypeError(
            f"stage_results must be an iterable of StageResult, not {type(stage_results).__name__}"
        ) from exc
    for index, result in enumerate(stages):
        _check_stage_result(index, result)
    return stages


def _check_fields_set(value: object) -> None:
    """Fail closed on a _fields_set that is neither None nor a set or frozenset.

    The declared ``set[str] | frozenset[str] | None`` parameter type is
    trusted statically; dynamically-typed callers can still pass anything,
    so the runtime check takes the value as plain ``object``.
    """
    if value is not None and not isinstance(value, (set, frozenset)):
        raise TypeError(
            f"_fields_set must be a set or frozenset of field names or None, "
            f"not {type(value).__name__}"
        )


def _normalise_required(required_stages: Iterable[str]) -> tuple[str, ...]:
    """Validate the required-stage names; return them sorted and deduplicated.

    ``str``/``bytes`` containers are rejected up front: iterating a string
    element-wise would launder its characters as stage names (and an empty
    string would silently mean "nothing is required"). Any other
    NON-ITERABLE scalar (an int, float, bool, None, bare object) gets the
    same structured ``TypeError`` instead of CPython's bare
    "'int' object is not iterable" (round-3 review hardening, L1):
    iterating the caller's object only after ``iter()`` accepted it keeps
    the message honest for every dynamically-typed input.
    """
    if isinstance(required_stages, (str, bytes)):
        raise TypeError(
            "required_stages must be an iterable of stage names, "
            f"not {type(required_stages).__name__}"
        )
    try:
        iterator = iter(required_stages)
    except TypeError as exc:
        raise TypeError(
            "required_stages must be an iterable of stage names, "
            f"not {type(required_stages).__name__}"
        ) from exc
    names = [_check_required_name(index, name) for index, name in enumerate(iterator)]
    return tuple(sorted(set(names)))


def _check_not_str_bytes(key: str, value: object) -> None:
    """Reject str/bytes findings containers: type confusion, not sequences."""
    if isinstance(value, (str, bytes)):
        raise TypeError(
            f"findings_by_stage[{key!r}] must be a sequence of Finding, not {type(value).__name__}"
        )


def _snapshot_findings(
    findings_by_stage: Mapping[str, Sequence[Finding]] | None,
) -> dict[str, tuple[Finding, ...]]:
    """Snapshot and validate the per-stage findings in one pass.

    Each stage's sequence is frozen with ``tuple()`` BEFORE its elements are
    validated, and the snapshot — not the caller's objects — is what the
    verdict renders: a sequence or mapping that changes content between the
    validation pass and the render pass (TOCTOU) cannot make the verdict
    describe data that was never validated. The mapping's pairs are
    snapshotted BEFORE iteration too (Session 5 round-2 hardening,
    mirroring ``build_report``): a value whose iteration mutates the
    mapping can neither raise ``RuntimeError`` mid-render nor corrupt
    attribution.

    Each runtime check runs inside a helper that takes the value as plain
    ``object``: the declared types are trusted statically, but callers may
    pass dynamically-typed values.
    """
    if findings_by_stage is None:
        return {}
    _check_mapping(findings_by_stage)
    items: list[tuple[str, object]] = list(findings_by_stage.items())
    snapshot: dict[str, tuple[Finding, ...]] = {}
    for key, value in items:
        _check_str_key(key)
        _check_not_str_bytes(key, value)
        _check_findings_sequence(key, value)
        # The runtime check right above guarantees the cast's claim.
        sequence = cast("Sequence[Finding]", value)
        entries = tuple(sequence)
        for index, finding in enumerate(entries):
            _check_finding(key, index, finding)
        snapshot[key] = entries
    return snapshot


def _format_severity_counts(counts: Mapping[str, int]) -> str:
    """Render the non-zero severity counts in descending severity order."""
    parts = [
        f"{severity}={counts[severity]}"
        for severity in _SEVERITY_DESCENDING
        if counts.get(severity, 0)
    ]
    return ", ".join(parts)


def _count_findings(findings: Sequence[Finding]) -> tuple[dict[str, int], int]:
    """Return (per-severity counts, hard count); soft count is the rest."""
    counts: dict[str, int] = {}
    hard = 0
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
        if finding.severity in HARD_SEVERITIES:
            hard += 1
    return counts, hard


def _check_integrity_event(index: int, value: object) -> None:
    """Fail closed on one integrity-event entry that is not an event.

    The declared ``Iterable[IntegrityEvent]`` type is trusted statically;
    dynamically-typed callers can still pass anything, so the runtime
    check takes the value as plain ``object`` (the same discipline as
    ``_check_stage_result`` and ``_check_finding``). Exact type
    (round-3 review hardening, Perplexity blocker 2): an event subclass
    can override accessors and lie; only the exact contract instance is
    accepted.
    """
    if type(value) is not IntegrityEvent:
        raise TypeError(
            f"integrity_events[{index}] must be an IntegrityEvent, got {type(value).__name__}"
        )


def _check_kind_is_single_line(event: IntegrityEvent) -> None:
    """Refuse an event kind that would forge decision-trace lines (N15).

    The render cites ``kind`` inside a human-readable trace line; a
    control or line-separator character (newline, carriage return, tab,
    NUL, escape, DEL, U+2028/U+2029) would splice forged lines into the
    trace. This guard runs on EVERY event regardless of class — the
    contracts module rejects such kinds for decision-driving
    (``hard``/``soft``) events at construction; here at the trace
    boundary no event class is exempt.
    """
    for char in event.kind:
        if unicodedata.category(char) in ("Cc", "Zl", "Zp"):
            raise ValueError(
                f"integrity event kind must be a single clean line "
                f"(event_class={event.event_class!r}): control or line-separator "
                f"character {char!r} in kind={event.kind[:40]!r} would forge "
                "decision-trace lines"
            )


def _validate_integrity_events(
    value: Iterable[IntegrityEvent] | None,
) -> tuple[IntegrityEvent, ...] | None:
    """Snapshot and validate the integrity-event channel (one pass).

    ``None`` leaves the channel NOT engaged (legacy callers keep the
    documented old behaviour). Anything else is snapshotted with
    ``tuple()`` BEFORE validation and every entry must be an
    ``IntegrityEvent`` — a ``str``/``bytes`` container is rejected up
    front (iterating it element-wise would launder its characters as
    events), exactly like the findings containers.
    """
    if value is None:
        return None
    if isinstance(value, (str, bytes)):
        raise TypeError(
            f"integrity_events must be an iterable of IntegrityEvent, not {type(value).__name__}"
        )
    try:
        events = tuple(value)
    except TypeError as exc:
        raise TypeError(
            f"integrity_events must be an iterable of IntegrityEvent, not {type(value).__name__}"
        ) from exc
    for index, event in enumerate(events):
        _check_integrity_event(index, event)
        _check_kind_is_single_line(event)
    return events


def _evidence_digest_payload(
    stages: tuple[StageResult, ...],
    required: tuple[str, ...],
    findings: Mapping[str, tuple[Finding, ...]],
    events: tuple[IntegrityEvent, ...] | None,
) -> str:
    """The sha256 digest over the canonical snapshot of the verdict inputs.

    Deterministic: sorted keys, compact separators, ``mode="json"``
    model dumps — the same validated inputs always produce the same
    digest, and any change to a stage outcome, the required set, a
    finding or an event changes it.

    Round-6 review hardening (owner note 2, blocking): the digest is
    TIMESTAMP-FREE. Each stage dump drops ``started``/``ended`` before
    hashing: the render never reads the clock fields, so wall-clock
    timing is not evidence the verdict depends on — and hashing it
    made identical evidence at different real-clock times produce
    different digests (the round-6 determinism regression). The
    verdict's binding power is unchanged: outcomes, digests, evidence
    hashes, names, flags, findings and events all still bind. The
    report separately pins the wall-clock surface (run id + stage
    timing) with its own ``run_binding_digest`` — see
    ``gate_core.report``.
    """
    payload = json.dumps(
        {
            "events": None
            if events is None
            else [event.model_dump(mode="json") for event in events],
            "findings": {
                key: [finding.model_dump(mode="json") for finding in findings[key]]
                for key in sorted(findings)
            },
            "required": list(required),
            "stages": [_stage_content_dump(stage) for stage in stages],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _stage_content_dump(stage: StageResult) -> dict[str, Any]:
    """One stage's content dump, with the wall-clock fields removed.

    ``started``/``ended`` are real clock observations, not decision
    inputs: the digest over evidence content must not vary with the
    time of day the run happened to execute (round-6, note 2). Every
    other field of the validated stage still binds.
    """
    dump = stage.model_dump(mode="json")
    dump.pop("started", None)
    dump.pop("ended", None)
    return dump


def verdict_evidence_digest(
    stage_results: Iterable[StageResult],
    required_stages: Iterable[str] = (),
    findings_by_stage: Mapping[str, Sequence[Finding]] | None = None,
    *,
    integrity_events: Iterable[IntegrityEvent] | None = None,
) -> str:
    """The evidence digest binding one verdict render to its inputs.

    Snapshots and validates exactly like ``render_verdict`` (stages in
    input order, required set sorted and deduplicated, findings frozen
    per stage, events snapshotted and validated), then hashes the
    canonical snapshot. Pass the result back to a later render as
    ``bound_evidence_digest``: the recomputation there fails closed on
    any change to the evidence.
    """
    stages = _snapshot_stages(stage_results)
    required = _normalise_required(required_stages)
    findings = _snapshot_findings(findings_by_stage)
    events = _validate_integrity_events(integrity_events)
    return _evidence_digest_payload(stages, required, findings, events)


def render_verdict(
    stage_results: Iterable[StageResult],
    required_stages: Iterable[str] = (),
    findings_by_stage: Mapping[str, Sequence[Finding]] | None = None,
    *,
    integrity_events: Iterable[IntegrityEvent] | None = None,
    bound_evidence_digest: str | None = None,
) -> Verdict:
    """Render the gate verdict for one completed run.

    Fail-closed, pure, deterministic; see the module docstring for the
    full rule set. ``stage_results`` are processed in input order (the
    trace follows that order), ``required_stages`` is normalised by
    validation + deduplication + sorting, and ``findings_by_stage``
    attributes findings to stage names. ``str``/``bytes``/scalar
    ``stage_results`` are rejected up front — a bare string is never
    iterated element-wise, and an empty one never silently means "no
    stages". ``integrity_events`` engages the event channel: hard
    events block, soft events need a human, info events are cited, and
    any stage without evidence hashes fails closed; ``None`` (the
    default) keeps the channel unengaged. ``bound_evidence_digest``
    re-verifies the evidence: the digest is recomputed over the inputs
    handed to THIS render and any mismatch raises ``ValueError``.
    Inputs are snapshotted in one pass before validation — a one-shot
    iterator of stage results is consumed exactly once, and the
    validated data is exactly the data that is rendered.
    """
    findings = _snapshot_findings(findings_by_stage)
    stages = _snapshot_stages(stage_results)
    required = _normalise_required(required_stages)
    required_set = frozenset(required)
    events = _validate_integrity_events(integrity_events)
    if bound_evidence_digest is not None:
        computed_digest = _evidence_digest_payload(stages, required, findings, events)
        if computed_digest != bound_evidence_digest:
            raise ValueError(
                f"bound evidence digest mismatch: expected {bound_evidence_digest}, "
                f"computed {computed_digest} — the evidence changed, was truncated "
                f"or was tampered with"
            )

    trace: list[str] = []
    block = False
    needs_human = False
    outcome_counts: dict[str, int] = dict.fromkeys(_OUTCOME_ORDER, 0)
    severity_counts: dict[str, int] = dict.fromkeys(_SEVERITY_ORDER, 0)
    hard_total = 0
    soft_total = 0

    name_occurrences: dict[str, int] = {}
    duplicate_names: list[str] = []
    seen: set[str] = set()
    for result in stages:
        name_occurrences[result.stage] = name_occurrences.get(result.stage, 0) + 1
        if result.stage in seen and result.stage not in duplicate_names:
            duplicate_names.append(result.stage)
        seen.add(result.stage)

    if not stages:
        trace.append("stage result list is empty: fail-closed -> needs_human")
        needs_human = True
    for name in duplicate_names:
        trace.append(
            f"duplicate stage name {name!r} ({name_occurrences[name]} results): "
            f"rejected, not last-wins -> needs_human"
        )
        needs_human = True

    findings_attributed: set[str] = set()
    for result in stages:
        stage = result.stage
        externally_required = stage in required_set
        role = "required" if externally_required else "optional"
        outcome_counts[result.outcome] += 1
        if result.outcome == "passed":
            trace.append(f"stage {stage!r} ({role}): outcome=passed")
        elif result.outcome == "failed":
            if externally_required:
                block = True
                trace.append(f"stage {stage!r} ({role}): outcome=failed -> block")
            else:
                needs_human = True
                trace.append(
                    f"stage {stage!r} ({role}): outcome=failed -> needs_human (never pass)"
                )
        elif result.outcome == "error":
            needs_human = True
            suffix = "" if externally_required else " (never pass)"
            trace.append(f"stage {stage!r} ({role}): outcome=error -> needs_human{suffix}")
        elif result.outcome == "skipped":
            # Round-5 hardening (A3): a skipped stage means the run did
            # not complete its verification, optional or not — an
            # incomplete run is a human decision point, never a pass.
            needs_human = True
            trace.append(f"stage {stage!r} ({role}): outcome=skipped -> needs_human")
        else:  # not_required; the contract guarantees required is False here
            if externally_required:
                needs_human = True
                trace.append(
                    f"stage {stage!r} ({role}): outcome=not_required "
                    f"while stage is required -> needs_human"
                )
            else:
                trace.append(f"stage {stage!r} ({role}): outcome=not_required (optional stage)")
        if externally_required and not result.required and result.outcome != "not_required":
            needs_human = True
            trace.append(
                f"stage {stage!r} ({role}): declares required=False "
                f"while the run requires it -> needs_human"
            )
        elif not externally_required and result.required:
            needs_human = True
            trace.append(
                f"stage {stage!r} ({role}): declares required=True "
                f"while the run does not require it -> needs_human"
            )
        if stage not in findings_attributed:
            findings_attributed.add(stage)
            stage_findings: Sequence[Finding] = findings.get(stage, ())
            stage_counts, hard = _count_findings(stage_findings)
            for severity, count in stage_counts.items():
                severity_counts[severity] += count
            hard_total += hard
            soft_total += len(stage_findings) - hard
            if stage_findings:
                severity_part = _format_severity_counts(stage_counts)
                if hard:
                    block = True
                    trace.append(
                        f"stage {stage!r}: {len(stage_findings)} finding(s) "
                        f"({severity_part}) -> block"
                    )
                else:
                    trace.append(
                        f"stage {stage!r}: {len(stage_findings)} finding(s) "
                        f"({severity_part}) (non-blocking)"
                    )

    for key in sorted(findings):
        if key in seen:
            continue
        orphan_findings = findings[key]
        orphan_counts, hard = _count_findings(orphan_findings)
        for severity, count in orphan_counts.items():
            severity_counts[severity] += count
        hard_total += hard
        soft_total += len(orphan_findings) - hard
        needs_human = True
        if hard:
            block = True
        if orphan_findings:
            target = "block" if hard else "needs_human"
            trace.append(
                f"findings attributed to unknown stage {key!r}: "
                f"{len(orphan_findings)} finding(s) ({_format_severity_counts(orphan_counts)}) "
                f"-> {target}"
            )
        else:
            trace.append(
                f"findings attributed to unknown stage {key!r}: 0 finding(s) -> needs_human"
            )

    if events is not None:
        # The event channel is engaged: hard events block (never diluted
        # or outweighed by passing stages), soft events need a human,
        # info events are cited in input order, and any stage carrying
        # no evidence hashes fails closed.
        for event in events:
            if event.event_class == "hard":
                block = True
                trace.append(f"integrity event (hard, kind={event.kind}) blocks the verdict")
            elif event.event_class == "soft":
                needs_human = True
                trace.append(
                    f"integrity event (soft, kind={event.kind}) requires human review (never pass)"
                )
            else:
                trace.append(f"integrity event (info, kind={event.kind}) cited (non-blocking)")
        for result in stages:
            if not result.evidence_hashes:
                needs_human = True
                trace.append(
                    f"stage {result.stage!r} carries no evidence hashes "
                    f"-> needs_human (fail closed)"
                )

    missing = [name for name in required if name not in seen]
    for name in missing:
        needs_human = True
        trace.append(
            f"required stage {name!r} missing from stage results: treated as skipped -> needs_human"
        )

    if not required and stages:
        # Round-5 hardening (A3): a run whose required set is EMPTY
        # verified nothing as mandatory — "not-required-only" stages can
        # never yield a pass, exactly like an empty stage list. The
        # human decides what (if anything) this run proved.
        needs_human = True
        trace.append("no required stages: nothing was verified as mandatory -> needs_human")

    decision: Decision
    if block:
        decision = "block"
    elif needs_human:
        decision = "needs_human"
    else:
        decision = "pass"
        trace.append(
            f"all {len(required)} required stage(s) satisfied; no hard-severity findings -> pass"
        )

    summary = VerdictSummary(
        total_stages=len(stages),
        required_stages=len(required),
        required_missing=len(missing),
        duplicate_stage_names=len(duplicate_names),
        stages_by_outcome=dict(outcome_counts),
        findings_by_severity=dict(severity_counts),
        hard_findings=hard_total,
        soft_findings=soft_total,
        trace_entries=len(trace),
    )
    return Verdict(decision=decision, decision_trace=tuple(trace), summary=summary)
