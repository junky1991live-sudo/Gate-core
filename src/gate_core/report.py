"""Run report for Gate (M0, Session 5).

A frozen ``RunReport`` model carries the complete, validated evidence of
one Gate run — the rendered verdict, the per-stage results, the findings
each stage produced, the integrity events, a schema version and a
run id — and three pure helpers serialise it: ``build_report``
(assemble + validate), ``report_json`` (deterministic compact JSON) and
``dump_report`` (write to a file the CLI owns). No network, no LLM, no
clock (the run id is injected), no filesystem access beyond the explicit
``dump_report`` target. This module closes the "report writing deferred
to a later session" note recorded in Sessions 3-4.

Documented interpretation of the Session 5 (frozen v5.2) brief
===============================================================

RunReport invariants
--------------------
- ``stage_results`` is a tuple of contract ``StageResult`` objects (a
  non-contract entry raises ``TypeError``, never passes through).
- ``findings_by_stage`` maps stage names to tuples of contract
  ``Finding`` objects; every key must name a stage present in
  ``stage_results`` (a findings bundle for a stage that did not run is
  bookkeeping corruption: rejected, exactly like the verdict engine
  treats orphan findings — here the report refuses to be built at all,
  because a report that lies about attribution is worthless).
- ``integrity_events`` is a tuple of contract ``IntegrityEvent`` objects.
- ``verdict`` is a contract ``Verdict``; ``run_id`` is a non-empty
  string (the CLI injects a UTC ISO-8601 timestamp); ``schema_version``
  is the pinned literal ``gate-report/1``.

Model construction (Session 4.1 hardening carried forward; Session 5
review round)
-----------------------------------------------------------------------------
``model_construct`` validates exactly like ``__init__`` (see
``gate_core.verdict._ValidatedModel``), so no code path can produce an
unvalidated ``RunReport``. The Session 5 consolidated review round
added the same guarantee for ``model_copy``: pydantic's default copies
write ``update`` fields without any validation, so the override rebuilds
through ``__init__`` and an update can never launder an empty ``run_id``
or an unknown field into a built report. The round-2 review added the
read-only exposure: ``findings_by_stage`` refuses mutation after the
build, so no caller can add a ghost stage or strip findings past the
orphan-attribution invariant.

JSON shape and reload (Session 5 round-2 review)
--------------------------------------------------
``report_json`` emits compact JSON (``separators=(",", ":")``) with
sorted keys, so the same run always serialises to the identical string —
byte-identical reports for identical inputs, comparable by digest. The
stage order is the run order; findings keep the order their stage
produced; the verdict trace keeps its documented order. ``started`` and
``ended`` timestamps are aware-UTC and serialise with the ``Z`` suffix,
so reports are comparable across machines and timezone settings.
``RunReport.model_validate_json`` accepts exactly this serialised form
(round-2 review fix): the reload is lossless — the reloaded report
re-serialises to the identical string — and validated; tampered JSON
(wrong types, extra or missing fields, findings for stages that did
not run, a foreign schema version) is rejected with pydantic's
``ValidationError`` under strict mode: no silent coercion, ever.

dump_report
-----------
Writes ``report_json`` text to the target path (UTF-8, newline-terminated)
and returns the path. The target must not contain ``..`` segments, a NUL
byte, a symlinked final component, or a symlinked parent directory —
every component is checked, not just the last, so the write can never
be redirected outside the caller's output area. The write is atomic: the
payload goes to a private temporary file in the target's directory
(mode ``0o600``, fsynced) and is renamed over the target, so a failed
write leaves the previous report intact, never a partial file, and a
hardlinked or symlinked target is replaced, never written through.
Absolute caller-owned paths are accepted. Parent directories are NOT
created implicitly — the CLI passes a path in an existing directory.
Path-policy violations raise ``ValueError``; I/O failures raise
``OSError`` (the CLI maps both to a controlled needs_human exit).

Evidence digest trust model (round-4 review hardening, note 9)
---------------------------------------------------------------
``evidence_digest`` is an UNKEYED sha256 over the report's own evidence
(stages, findings, integrity events) — an integrity digest, not a
signature and not authentication. What it honestly provides: reload
self-consistency (a report whose carried digest does not recompute over
its own evidence was truncated or edited after the build, and the
reload refuses it) and byte-identical serialisation for identical runs.
What it does NOT prove: origin, author or identity — anyone who can
write the report file can recompute a matching digest over any
evidence they like, so the digest cannot distinguish an honest report
from an attacker-authored one. Who/what must be trusted: the machine,
account and filesystem protections around the report file, and the
caller who produced the evidence (see ``gate_core.cli``'s attestation
trust boundary for the tool-output side of the same boundary).
Signature-based verification (signing the digest, or the whole report,
with a key Gate or a verifier holds) is M1 scope and explicitly
deferred — no document in this project claims the digest is a
signature.
"""

from __future__ import annotations

import contextlib
import copy
import json
import os
import tempfile
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal, Self, TypeVar, cast

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from gate_core.contracts import Finding, IntegrityEvent, StageResult
from gate_core.verdict import HARD_SEVERITIES, Verdict, verdict_evidence_digest

SchemaVersion = Literal["gate-report/1"]

#: Pinned report schema identifier. Bump on any breaking shape change.
SCHEMA_VERSION: SchemaVersion = "gate-report/1"

_FindingsValue = TypeVar("_FindingsValue")


class _ReadOnlyMapping(Mapping[str, _FindingsValue]):
    """A non-dict mapping that refuses every mutation (read-only exposure).

    ``RunReport.findings_by_stage`` is rendered evidence: mutating it
    after the build would bypass the orphan-attribution invariant and
    change what a later serialisation reports. Round-3 review
    hardening: the wrapper must NOT subclass ``dict`` — a ``dict``
    subclass can be mutated straight through the C level with
    ``dict.__setitem__``/``dict.update``/``dict.clear`` and
    ``mapping.__init__``, past every overridden mutator. As a plain
    ``Mapping`` implementation each of those raises ``TypeError``
    (the descriptor requires a real ``dict``), ``__init__`` refuses
    re-initialisation, and reads, plain-dict equality,
    ``copy.deepcopy`` (via ``__reduce__``) and serialisation (via the
    field serializer, which unwraps to a plain dict) all keep working.
    """

    __slots__ = ("_data",)

    def _immutable(self, *args: object, **kwargs: object) -> None:
        raise TypeError("the report findings mapping is read-only")

    # The documented mutation surface keeps raising the structured
    # TypeError (never an AttributeError): the class no longer
    # subclasses dict, so these overrides are the whole surface.
    __setitem__ = _immutable  # type: ignore[assignment]
    __delitem__ = _immutable  # type: ignore[assignment]
    clear = _immutable  # type: ignore[assignment]
    pop = _immutable  # type: ignore
    popitem = _immutable  # type: ignore
    setdefault = _immutable  # type: ignore
    update = _immutable  # type: ignore
    __ior__ = _immutable  # type: ignore

    def __init__(self, data: Mapping[str, _FindingsValue]) -> None:
        if hasattr(self, "_data"):
            # A re-init call on a live instance would replace the
            # storage past every guard: refuse it like every mutator.
            raise TypeError("the report findings mapping is read-only")
        self._data = dict(data)

    def __getitem__(self, key: str) -> _FindingsValue:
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
    ) -> tuple[type[_ReadOnlyMapping[_FindingsValue]], tuple[dict[str, _FindingsValue]]]:
        return (self.__class__, (dict(self),))


def _check_stage_result(index: int, value: object) -> None:
    # Exact type (round-3 review hardening, Perplexity blocker 2): a
    # StageResult subclass can override accessors and lie; only the
    # exact contract instance is accepted.
    if type(value) is not StageResult:
        raise TypeError(f"stage_results[{index}] must be a StageResult, got {type(value).__name__}")


def _check_finding(stage: str, index: int, value: object) -> None:
    # Exact type (Perplexity blocker 2): a Finding subclass can forge its
    # dumps; only the exact contract instance is accepted.
    if type(value) is not Finding:
        raise TypeError(
            f"findings_by_stage[{stage!r}][{index}] must be a Finding, got {type(value).__name__}"
        )


def _check_integrity_event(index: int, value: object) -> None:
    # Exact type (Perplexity blocker 2): an IntegrityEvent subclass can
    # forge its dumps; only the exact contract instance is accepted.
    if type(value) is not IntegrityEvent:
        raise TypeError(
            f"integrity_events[{index}] must be an IntegrityEvent, got {type(value).__name__}"
        )


def _check_str_key(key: object) -> None:
    """A findings key that is not a string is type confusion (L2).

    A non-string key would surface as a misleading orphan-stage message
    (or a pydantic ``ValidationError`` deep inside strict dict
    validation); the structured ``TypeError`` at the boundary keeps the
    error taxonomy honest.
    """
    if not isinstance(key, str):
        raise TypeError(f"findings_by_stage keys must be strings, got {type(key).__name__}")


def _check_not_str_bytes(key: str, value: object) -> None:
    """Reject str/bytes findings containers: type confusion, not sequences.

    ``tuple()`` over a string would launder its characters as findings,
    and an empty string would silently pass as a findings-free bundle —
    the same Session 4.1 hardening the verdict engine applies. The value
    arrives as plain ``object`` because dynamically-typed callers can
    pass anything despite the declared ``Mapping`` type.
    """
    if isinstance(value, (str, bytes)):
        raise TypeError(
            f"findings_by_stage[{key!r}] must be a sequence of Finding, not {type(value).__name__}"
        )


def _check_findings_mapping(value: object) -> None:
    """Reject a non-mapping findings bundle before ``.items()`` is reached.

    The declared ``Mapping`` parameter type is trusted statically, but
    dynamically-typed callers can pass anything, so the runtime check
    takes the value as plain ``object`` — the same discipline as the
    verdict engine's ``_check_mapping``. A list, string, set or bare
    object is the structured ``TypeError``, never an ``AttributeError``
    crashing out of ``.items()``.
    """
    if not isinstance(value, Mapping):
        raise TypeError(
            f"findings_by_stage must be a mapping of stage name to findings, "
            f"not {type(value).__name__}"
        )


def _check_fields_set(value: object) -> None:
    """Fail closed on a ``_fields_set`` that is neither None nor a set.

    The declared parameter type is trusted statically; the runtime check
    takes the value as plain ``object`` for dynamically-typed callers.
    """
    if value is not None and not isinstance(value, (set, frozenset)):
        raise TypeError(
            "_fields_set must be a set or frozenset of field names or None, "
            f"not {type(value).__name__}"
        )


class _ValidatedModel(BaseModel):
    """Base mirroring ``gate_core.verdict``: construction never skips validation.

    pydantic's default ``model_construct`` bypasses validation; the
    override makes it validate exactly like ``__init__`` so invalid input
    raises the documented ``TypeError``/``ValueError`` instead of
    producing a broken instance. (Local copy — the verdict module's
    class is private by design; report models must not reach into
    another module's private API.)
    """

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
        the instance without any validation, letting an empty ``run_id``
        or an unknown field into a frozen, already-validated report. The
        override rebuilds through ``__init__`` so every validator runs
        again. Without ``update``, the already-validated frozen value is
        its own copy; ``deep`` only deep-copies the nested mutable
        containers (revalidation reconstructs them anyway).
        """
        if not update and not deep:
            return self
        base = copy.deepcopy(self) if deep else self
        if not update:
            return base
        merged: dict[str, Any] = {name: getattr(base, name) for name in type(base).model_fields}
        # Unwrap this module's read-only mapping: it is a non-dict
        # Mapping, and strict dict validation would reject it on the
        # rebuild. The rebuild re-wraps through the model validator.
        for name, value in merged.items():
            if isinstance(value, _ReadOnlyMapping):
                merged[name] = dict(cast("Mapping[str, Any]", value))
        merged.update(update)
        return type(base)(**merged)


class RunReport(_ValidatedModel):
    """Complete evidence record for one Gate run.

    The ``mode="before"`` validator enforces contract types with
    ``TypeError``: pydantic would otherwise wrap a wrong type into
    ``ValidationError`` (a ``ValueError``), and type confusion is a type
    error, not a value error — the tests pin this, matching the verdict
    engine's documented error taxonomy.

    Round-3 review hardening (Perplexity majors + N5): the report binds
    its verdict to its own evidence. ``evidence_digest`` carries the
    ``verdict_evidence_digest`` over the report's own stages, findings
    and events; direct construction auto-fills it, a reload recomputes
    it and refuses any mismatch (tampered findings, a swapped verdict,
    truncated evidence), and a ``pass`` verdict over dirty evidence —
    a failed or errored stage, a hard finding, a blocking integrity
    event or an unevidenced stage — is rejected, never serialised.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    schema_version: Literal["gate-report/1"]
    run_id: str = Field(min_length=1)
    verdict: Verdict
    stage_results: tuple[StageResult, ...]
    findings_by_stage: dict[str, tuple[Finding, ...]]
    integrity_events: tuple[IntegrityEvent, ...]
    evidence_digest: str = ""

    @field_validator("stage_results", mode="before")
    @classmethod
    def _check_stage_entries(cls, value: object) -> object:
        """Contract types for direct construction; arrays re-frozen for JSON.

        Direct construction must pass contract instances (``TypeError`` on
        anything else, as documented). The JSON reload path (round-2 review
        fix) hands this validator plain dicts in a materialised list —
        exactly what ``model_validate_json`` produces once a Python-mode
        validator touches the field — and pydantic validates each entry
        with the model's own strict rules right after, so accepting dicts
        here cannot launder a wrong type. A materialised list is the one
        shape conversion permitted (arrays re-freeze into the model's
        tuples); every value stays strict-checked.
        """
        if isinstance(value, (list, tuple)):
            entries: list[object] | tuple[object] = cast("list[object] | tuple[object]", value)
            for index, entry in enumerate(entries):
                if type(entry) is not StageResult and type(entry) is not dict:
                    raise TypeError(
                        f"stage_results[{index}] must be a StageResult, got {type(entry).__name__}"
                    )
            if isinstance(entries, list):
                return tuple(entries)
        return cast("object", value)

    @field_validator("findings_by_stage", mode="before")
    @classmethod
    def _check_finding_entries(cls, value: object) -> object:
        """Contract findings for direct construction; arrays re-frozen.

        The same discipline as ``stage_results``: instances or JSON
        objects only (``TypeError`` otherwise), and materialised lists
        re-freeze into tuples for the strict validation that follows.
        """
        if isinstance(value, dict):
            mapping: dict[object, object] = cast("dict[object, object]", value)
            rebuilt: dict[Any, object] = {}
            for key, entries in mapping.items():
                _check_str_key(key)
                if isinstance(entries, (list, tuple)):
                    bundle: list[object] | tuple[object] = cast(
                        "list[object] | tuple[object]", entries
                    )
                    for index, entry in enumerate(bundle):
                        if type(entry) is not Finding and type(entry) is not dict:
                            raise TypeError(
                                f"findings_by_stage[{key!r}][{index}] must be a Finding, "
                                f"got {type(entry).__name__}"
                            )
                    rebuilt[key] = tuple(bundle) if isinstance(bundle, list) else bundle
                else:
                    rebuilt[key] = entries
            return rebuilt
        return value

    @field_validator("integrity_events", mode="before")
    @classmethod
    def _check_event_entries(cls, value: object) -> object:
        """Contract events for direct construction; arrays re-frozen."""
        if isinstance(value, (list, tuple)):
            events: list[object] | tuple[object] = cast("list[object] | tuple[object]", value)
            for index, entry in enumerate(events):
                if type(entry) is not IntegrityEvent and type(entry) is not dict:
                    raise TypeError(
                        f"integrity_events[{index}] must be an IntegrityEvent, "
                        f"got {type(entry).__name__}"
                    )
            if isinstance(events, list):
                return tuple(events)
        return cast("object", value)

    @model_validator(mode="after")
    def _check_attribution_and_wrap(self) -> Self:
        """Orphan findings are bookkeeping corruption; exposure is read-only.

        Runs after field validation, so every stage result is a validated
        ``StageResult`` — instances and JSON-loaded objects alike — and
        the orphan check sees the real attribution. The findings mapping
        is then wrapped read-only (round-2 review): no caller can add a
        ghost stage or strip findings past this invariant.
        """
        stage_names = {result.stage for result in self.stage_results}
        orphans = sorted(set(self.findings_by_stage) - stage_names)
        if orphans:
            raise ValueError(
                f"findings_by_stage names stages not present in stage_results: {orphans}"
            )
        findings = self.findings_by_stage
        if not isinstance(findings, _ReadOnlyMapping):
            object.__setattr__(
                self,
                "findings_by_stage",
                _ReadOnlyMapping[tuple[Finding, ...]](findings),
            )
        return self

    @model_validator(mode="after")
    def _check_evidence_digest(self) -> Self:
        """Bind the report to its own evidence (auto-fill or verify).

        The digest is computed over exactly what the report carries —
        its stage results, the required set derived from the stage names,
        its findings and its integrity events — with the same validator
        discipline ``render_verdict`` applies, so a report that does not
        match its own ``evidence_digest`` is rejected on reload (tampered
        findings, a swapped verdict's evidence, truncated events): a
        report that lies about its evidence is worthless. Direct
        construction without a digest is auto-filled (the CLI and tests
        build honest reports); an explicit digest is verified.
        """
        if type(self.verdict) is not Verdict:
            raise ValueError(f"verdict must be a Verdict, got {type(self.verdict).__name__}")
        required = tuple(sorted({result.stage for result in self.stage_results}))
        computed = verdict_evidence_digest(
            self.stage_results,
            required,
            self.findings_by_stage,
            integrity_events=self.integrity_events,
        )
        if self.evidence_digest == "":
            object.__setattr__(self, "evidence_digest", computed)
        elif self.evidence_digest != computed:
            raise ValueError(
                "evidence digest mismatch: the report's evidence does not match "
                f"its evidence_digest field (expected {computed}, found "
                f"{self.evidence_digest}) — the evidence changed, was truncated "
                "or was tampered with"
            )
        return self

    @model_validator(mode="after")
    def _check_pass_verdict_against_evidence(self) -> Self:
        """A ``pass`` verdict must sit on clean, evidenced stages (fail closed).

        The verdict is the report's claim about its evidence; a ``pass``
        over a failed or errored stage, a hard-severity finding, a hard
        or soft integrity event, or an unevidenced stage is a lie the
        report refuses to carry (needs_human/block verdicts over the
        same evidence stay legitimate — the claim is honest there).
        """
        if self.verdict.decision != "pass":
            return self
        problems: list[str] = []
        for result in self.stage_results:
            if result.outcome in ("failed", "error"):
                problems.append(f"stage {result.stage!r} outcome={result.outcome}")
            elif result.outcome == "skipped" and result.required:
                problems.append(f"required stage {result.stage!r} skipped")
            if not result.evidence_hashes:
                problems.append(f"stage {result.stage!r} carries no evidence hashes")
        for stage_name, bundle in self.findings_by_stage.items():
            for finding in bundle:
                if finding.severity in HARD_SEVERITIES:
                    problems.append(f"hard finding in stage {stage_name!r}")
        for event in self.integrity_events:
            if event.event_class in ("hard", "soft"):
                problems.append(f"{event.event_class} integrity event kind={event.kind!r}")
        if problems:
            raise ValueError(
                "a 'pass' verdict cannot sit on failed, skipped-required or "
                f"unevidenced stages, hard findings or blocking integrity events: "
                f"{problems}"
            )
        return self

    @field_serializer("findings_by_stage")
    def _serialise_findings_by_stage(
        self, value: dict[str, tuple[Finding, ...]]
    ) -> dict[str, tuple[Finding, ...]]:
        """Unwrap the read-only mapping for serialisation (plain dict out).

        The exposure wrapper is a non-dict ``Mapping`` (round-3
        hardening: a ``dict`` subclass stayed mutable through the C
        level), so the serializer hands pydantic a plain dict copy — the
        serialised shape and the round-trip are unchanged.
        """
        return dict(value)


def build_report(
    *,
    run_id: str,
    verdict: Verdict,
    stage_results: Iterable[StageResult],
    findings_by_stage: Mapping[str, Iterable[Finding]] | None,
    integrity_events: Iterable[IntegrityEvent] | None,
    bound_evidence_digest: str | None = None,
) -> RunReport:
    """Snapshot, validate and assemble one run report (fail closed).

    Every input is snapshotted in one pass (``tuple()``) BEFORE
    validation — the same TOCTOU discipline as the verdict engine — so a
    one-shot iterable is consumed exactly once and the validated data is
    exactly the data that lands in the report. Malformed inputs fail
    closed with the structured ``TypeError`` the verdict engine uses:
    a non-iterable ``stage_results``/``integrity_events``/findings value
    never surfaces CPython's bare "'int' object is not iterable", and a
    non-mapping ``findings_by_stage`` (a list, a string, a set, a bare
    object) never reaches ``.items()`` as an ``AttributeError`` —
    ``None`` stays the documented "no findings bundle" value.

    Round-3 review hardening: ``verdict`` must be the exact ``Verdict``
    contract (a subclass can lie), every findings key must be a string
    (L2), and ``bound_evidence_digest`` — the digest of a previous render
    over the same evidence — is recomputed over the CALLER'S objects
    (not the snapshot): a findings mapping that presents one view to
    the snapshot and another to the digest cannot smuggle a second view
    into the report, and any mismatch raises ``ValueError`` (fail
    closed, exactly like ``render_verdict``'s own binding check).
    """
    if type(verdict) is not Verdict:
        raise TypeError(f"verdict must be a Verdict, got {type(verdict).__name__}")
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

    findings: dict[str, tuple[Finding, ...]] = {}
    if findings_by_stage is not None:
        _check_findings_mapping(findings_by_stage)
        # Snapshot the mapping's pairs BEFORE iterating the values: a
        # value whose iteration mutates the mapping can neither raise
        # mid-pass (RuntimeError) nor corrupt attribution — the report is
        # built from exactly the pairs that existed at snapshot time.
        items: list[tuple[str, Iterable[Finding]]] = list(findings_by_stage.items())
        for key, value in items:
            _check_str_key(key)
            _check_not_str_bytes(key, value)
            try:
                entries = tuple(value)
            except TypeError as exc:
                raise TypeError(
                    f"findings_by_stage[{key!r}] must be a sequence of Finding, "
                    f"not {type(value).__name__}"
                ) from exc
            for index, finding in enumerate(entries):
                _check_finding(key, index, finding)
            findings[key] = entries

    events: tuple[IntegrityEvent, ...] = ()
    if integrity_events is not None:
        if isinstance(integrity_events, (str, bytes)):
            raise TypeError(
                "integrity_events must be an iterable of IntegrityEvent, "
                f"not {type(integrity_events).__name__}"
            )
        try:
            events = tuple(integrity_events)
        except TypeError as exc:
            raise TypeError(
                f"integrity_events must be an iterable of IntegrityEvent, "
                f"not {type(integrity_events).__name__}"
            ) from exc
        for index, event in enumerate(events):
            _check_integrity_event(index, event)

    stage_names = {result.stage for result in stages}
    orphans = sorted(set(findings) - stage_names)
    if orphans:
        raise ValueError(f"findings_by_stage names stages not present in stage_results: {orphans}")

    if bound_evidence_digest is not None:
        # Recompute over the CALLER'S objects (not the snapshot above):
        # the digest helper re-snapshots the mapping, so a flip-flopping
        # mapping that showed one view to the snapshot and would show
        # another to a later reader fails closed here — exactly the
        # TOCTOU discipline render_verdict applies to its own binding.
        # (The caller's declared ``Iterable`` values are re-validated
        # element-wise by the helper's own snapshot, so the cast only
        # bridges the declared parameter type.)
        recomputed = verdict_evidence_digest(
            stages,
            tuple(sorted(stage_names)),
            cast("Mapping[str, Sequence[Finding]]", findings_by_stage),
            integrity_events=integrity_events,
        )
        if recomputed != bound_evidence_digest:
            raise ValueError(
                f"bound evidence digest mismatch: expected {bound_evidence_digest}, "
                f"computed {recomputed} — the evidence handed to the build changed, "
                "was truncated or was tampered with between the binding and the build"
            )

    return RunReport(
        schema_version=SCHEMA_VERSION,
        run_id=run_id,
        verdict=verdict,
        stage_results=stages,
        findings_by_stage=findings,
        integrity_events=events,
    )


def report_json(run: RunReport) -> str:
    """Serialise one report to deterministic compact JSON (sorted keys)."""
    if type(run) is not RunReport:
        raise TypeError(f"expected a RunReport, got {type(run).__name__}")
    payload: dict[str, Any] = json.loads(run.model_dump_json())
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


# Report writes are atomic: the payload goes to a temporary file in the
# target's own directory (created private, mode 0o600) and is renamed
# over the target, so a failure never truncates the previous report and
# a symlinked or hardlinked target is replaced, never followed.
_REPORT_MODE: int = 0o600


def _reject_symlinked_parents(path: Path) -> None:
    """Fail closed on a symlinked parent component (any depth)."""
    for parent in path.parents:
        if parent.is_symlink():
            raise ValueError(f"report path must not traverse a symlinked directory: {parent}")


def dump_report(run: RunReport, target: Path | str) -> Path:
    """Write the report JSON to ``target`` atomically; return the path.

    Fail closed on ``..`` segments, a NUL byte, a symlinked final
    component, and a symlinked parent component at any depth (the write
    can never be redirected outside the caller's output area). The write
    is atomic — private temporary file (mode ``0o600``) in the target's
    directory, fsync, then ``os.replace`` — so a failed write leaves the
    previous report intact and no partial file, and a hardlinked target
    is replaced rather than clobbered through the shared inode.
    Absolute caller-owned paths are accepted. Path-policy violations
    raise ``ValueError``; I/O failures (missing parent directory,
    permissions, a directory target) raise ``OSError`` for the caller —
    the CLI maps both to a controlled needs_human exit.
    """
    path = Path(target)
    if "\x00" in str(path):
        raise ValueError(f"report path must not contain a NUL byte: {path}")
    if ".." in path.parts:
        raise ValueError(f"report path must not contain '..' segments: {path}")
    if path.is_symlink():
        raise ValueError(f"report path must not be a symlink: {path}")
    _reject_symlinked_parents(path)
    payload = (report_json(run) + "\n").encode("utf-8")
    handle, temp_name = tempfile.mkstemp(dir=path.parent, prefix=".gate-report-", suffix=".tmp")
    temp_path = Path(temp_name)
    fd_open = True
    try:
        os.fchmod(handle, _REPORT_MODE)
        with os.fdopen(handle, "wb") as stream:
            fd_open = False  # the stream owns (and closes) the descriptor now
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, path)
    except BaseException:
        if fd_open:
            with contextlib.suppress(OSError):
                os.close(handle)
        with contextlib.suppress(OSError):
            temp_path.unlink()
        raise
    return path
