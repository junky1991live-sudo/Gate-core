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
  is the pinned literal ``gate-report/3`` (round-5 added the stored
  ``required_stages`` set; round-7 versioned the round-6
  ``run_binding_digest`` shape change off the ambiguous ``/2`` label —
  see below); ``required_stages``
  is the run's required set in its canonical (sorted, deduplicated)
  form, so a reload can re-render the verdict instead of guessing
  requiredness; ``run_binding_digest`` (round-6, notes 2/7) is the
  sha256 over the run id and every stage's ``started``/``ended`` —
  the wall-clock half of the report's two-digest integrity split (the
  verdict's timestamp-free ``evidence_digest`` is the content half).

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
Determinism is precise and split (round-6, owner note 2): the
``evidence_digest`` and the rendered verdict are stable for identical
evidence regardless of the wall-clock time the run executed at (the
verdict's digest never hashes ``started``/``ended``), while the report
additionally carries the real per-stage timestamps and the
``run_binding_digest`` that pins them together with the run id — that
timing surface varies between two real runs at different wall-clock
times by design (it is what the timestamps ARE), and two reports built
from identical stage objects are byte-identical all the same.
``RunReport.model_validate_json`` accepts exactly this serialised form
(round-2 review fix): the reload is lossless — the reloaded report
re-serialises to the identical string — and validated; tampered JSON
(wrong types, extra or missing fields, findings for stages that did not
run, a foreign schema version) is rejected with pydantic's
``ValidationError`` under strict mode: no silent coercion, ever.
Round-5 review hardening (A2/A4) tightened the reload further: the
``evidence_digest`` and (round-6) the ``run_binding_digest`` must be
present and non-empty (a missing or empty digest is a truncation, never
silently recomputed); a duplicate JSON key at ANY depth — a forged
verdict or severity included — raises before validation instead of
last-key-wins; and the carried verdict is RE-RENDERED from the report's
own evidence (stages, stored required set, findings, events) and
compared in full — decision, trace and summary — so an edited
needs_human/block/pass verdict, a forged trace or a pass over empty,
duplicate, optional-skipped or not-required-only stages can never
reload. ``report_json`` applies the same checks at serialisation
time, and (round-6, note 5) the ``model_dump``/``model_dump_json``
overrides re-verify identically, so in-memory tampering after the build
(the ``object.__setattr__`` path past the read-only wrappers included)
fails closed on EVERY serialisation path instead of serialising a
stale digest or an edited run id.

dump_report
-----------
Writes ``report_json`` text to the target path (UTF-8, newline-terminated)
and returns the path. The target must not be empty, contain ``..``
segments, a NUL byte, be a non-regular file (round-5, B3: a FIFO or
special file such as ``/dev/null`` is refused, never REPLACED by a
regular file) or traverse a symlinked component at any depth — the
parent directory is opened through a component-by-component
``O_NOFOLLOW`` walk, so the descriptor the write uses is the descriptor
the walk validated and the check-then-open race is structurally
impossible. The write is atomic: the payload goes to a private
temporary file in the target's directory (mode ``0o600``, fsynced) and
is renamed over the target through the same parent descriptor, so a
failed write leaves the previous report intact, never a partial file,
and a hardlinked target is replaced, never written through.
Absolute caller-owned paths are accepted. Parent directories are NOT
created implicitly — the CLI passes a path in an existing directory.
Path-policy violations raise ``ValueError``; I/O failures raise
``OSError`` (the CLI maps both to a controlled needs_human exit).

Evidence digest trust model (round-4 review hardening, note 9)
---------------------------------------------------------------
``evidence_digest`` is an UNKEYED sha256 over the report's own evidence
(stages — content, not timing, round-6 — findings, integrity events),
and ``run_binding_digest`` (round-6) is an unkeyed sha256 over the run
id and the stage timing — each is an integrity digest, not a signature
and not authentication. What they honestly provide: reload
self-consistency (a report whose carried digest does not recompute over
its own evidence, run id or timestamps was truncated or edited after
the build, and the reload refuses it) and byte-identical serialisation
for identical inputs. What they do NOT prove: origin, author or
identity — anyone who can write the report file can recompute a
matching digest over any evidence they like, so the digests cannot
distinguish an honest report from an attacker-authored one. Who/what
must be trusted: the machine, account and filesystem protections
around the report file, and the caller who produced the evidence (see
``gate_core.cli``'s attestation trust boundary for the tool-output
side of the same boundary). Signature-based verification (signing the
digest, or the whole report, with a key Gate or a verifier holds) is
M1 scope and explicitly deferred — no document in this project claims
the digest is a signature.
"""

from __future__ import annotations

import contextlib
import copy
import errno
import hashlib
import json
import os
import stat
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, Self, TypeVar, cast

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_serializer,
    model_validator,
)

from gate_core.contracts import Finding, IntegrityEvent, StageResult
from gate_core.verdict import Verdict, render_verdict, verdict_evidence_digest

SchemaVersion = Literal["gate-report/3"]

#: Pinned report schema identifier. Bump on any breaking shape change.
#: Round-5 review hardening (A4) bumped ``gate-report/1`` → ``/2``: the
#: report now STORES the run's required-stage set (``required_stages``)
#: so a reload can re-render the verdict from the report's own evidence
#: instead of guessing requiredness. A ``gate-report/1`` document
#: cannot carry that binding, so it is rejected on reload (fail closed)
#: rather than silently accepted with an unverifiable verdict.
#: Round-7 review hardening (owner note 6) bumped ``/2`` → ``/3``: the
#: round-6 fix added ``run_binding_digest`` (the run-id + stage-timing
#: binding) while the shape was still labelled ``gate-report/2``, so
#: two different document shapes shared one label and round-5-era /2
#: documents stopped reloading with a generic truncation message. The
#: /3 label names exactly the current shape (both digests required on
#: reload); a ``gate-report/2`` document of either era is rejected with
#: a clear legacy-schema error that names the change and the rebuild
#: path — there is deliberately NO in-place migration, because a
#: document missing ``run_binding_digest`` is indistinguishable from a
#: truncated current-shape document (fail closed, no silent breakage
#: under one label).
SCHEMA_VERSION: SchemaVersion = "gate-report/3"

_FindingsValue = TypeVar("_FindingsValue")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """``object_pairs_hook`` for report reloads: no repeated keys, ever.

    Round-5 hardening (A4): ``json`` keeps the LAST value for a repeated
    key, so a crafted report could shadow a verdict, downgrade a
    severity or launder a path past any reader comparing only the
    surviving value. A repeated key at ANY nesting depth raises
    ``ValueError`` before validation sees the document (local copy of
    the contracts hook — each module keeps its own private hardening
    helpers, no cross-module private imports).
    """
    seen: set[str] = set()
    for key, _value in pairs:
        if key in seen:
            raise ValueError(f"duplicate JSON key: {key!r}")
        seen.add(key)
    return dict(pairs)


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

    Round-5 review hardening (A1): the storage itself is a
    ``MappingProxyType`` over a private dict — C-level mutation through
    ``_data`` raises ``TypeError`` — and ``__setattr__``/``__delattr__``
    refuse rebinding (``mapping._data = ...`` raises instead of swapping
    the storage under a validated report). The one residual pure-Python
    escape, ``object.__setattr__`` on the wrapper, has the same power
    as rewriting any frozen pydantic model; ``report_json`` re-verifies
    the evidence digest and the verdict binding at serialisation time,
    so such a tamper fails closed there, never serialises with a stale
    digest.
    """

    __slots__ = ("_data",)

    _data: Mapping[str, _FindingsValue]

    def _immutable(self, *args: object, **kwargs: object) -> None:
        raise TypeError("the report findings mapping is read-only")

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
        raise TypeError("the report findings mapping is read-only")

    def __delattr__(self, name: str) -> None:
        raise TypeError("the report findings mapping is read-only")

    def __init__(self, data: Mapping[str, _FindingsValue]) -> None:
        if hasattr(self, "_data"):
            # A re-init call on a live instance would replace the
            # storage past every guard: refuse it like every mutator.
            raise TypeError("the report findings mapping is read-only")
        object.__setattr__(self, "_data", MappingProxyType(dict(data)))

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

    Round-5 hardening (A4): ``model_validate_json`` first runs a
    duplicate-key-rejecting parse over the whole document, so a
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
        the instance without any validation, letting an empty ``run_id``
        or an unknown field into a frozen, already-validated report. The
        override rebuilds through ``__init__`` so every validator runs
        again. Without ``update``, the already-validated frozen value is
        its own copy; ``deep`` only deep-copies the nested mutable
        containers (revalidation reconstructs them anyway).

        Round-7 review hardening (owner note 4): the BASE is verified
        against its own bindings BEFORE any rebuild — a report whose
        in-memory state was tampered with after the build (swapped
        stage results, edited evidence hashes, forged digest, edited
        run id or verdict — the ``object.__setattr__`` path past the
        read-only wrappers) is refused instead of being re-blessed
        with freshly derived digests over the tampered content. A copy
        of an honest report with a legitimate update still rebuilds
        through full validation (pinned by test).
        """
        if not update and not deep:
            return self
        base = copy.deepcopy(self) if deep else self
        _verify_serialisable(cast("RunReport", base))
        if not update:
            return base
        merged: dict[str, Any] = {name: getattr(base, name) for name in type(base).model_fields}
        # Unwrap this module's read-only mapping: it is a non-dict
        # Mapping, and strict dict validation would reject it on the
        # rebuild. The rebuild re-wraps through the model validator.
        for name, value in merged.items():
            if isinstance(value, _ReadOnlyMapping):
                merged[name] = dict(cast("Mapping[str, Any]", value))
        # Round-6 (notes 2/7): the two digests are DERIVED state, not
        # carried data — an update that legitimately changes the run id
        # or the stage timing re-derives its own binding instead of
        # failing against the stale one. An update that supplies a
        # digest EXPLICITLY keeps it: the model validator then verifies
        # it against the new fields (fail closed, never silently
        # accepted).
        update_fields = dict(update)
        for derived in ("evidence_digest", "run_binding_digest"):
            if derived not in update_fields:
                merged.pop(derived, None)
        merged.update(update_fields)
        return type(base)(**merged)


class RunReport(_ValidatedModel):
    """Complete evidence record for one Gate run.

    The ``mode="before"`` validators enforce contract types with
    ``TypeError``: pydantic would otherwise wrap a wrong type into
    ``ValidationError`` (a ``ValueError``), and type confusion is a type
    error, not a value error — the tests pin this, matching the verdict
    engine's documented error taxonomy. The same discipline applies to
    DIRECT construction (round-5, A5): a ``str``/``bytes`` or
    non-sequence container handed to any field raises the structured
    ``TypeError`` exactly like ``build_report`` and the verdict engine,
    never a pydantic ``ValidationError`` from deep inside strict
    validation.

    Round-3 review hardening (Perplexity majors + N5): the report binds
    its verdict to its own evidence. ``evidence_digest`` carries the
    ``verdict_evidence_digest`` over the report's own stages, required
    set, findings and events; direct construction auto-fills it, a
    reload recomputes it and refuses any mismatch (tampered findings, a
    swapped verdict, truncated evidence).

    Round-5 review hardening (A2/A3/A4): the verdict binding is
    EXACT. The report stores the run's ``required_stages`` and the
    model validator re-renders the verdict from the report's own
    evidence — ``render_verdict(stage_results, required_stages,
    findings_by_stage, integrity_events)`` — and refuses any verdict
    whose decision, decision trace or summary counts differ: a
    needs_human edited to pass, a block downgraded, a forged trace or
    a hand-built pass over empty/duplicate/optional-skipped/
    not-required-only evidence can never be carried or reloaded. The
    reload path (``model_validate_json``) is stricter still: the
    ``evidence_digest`` must be present and non-empty (a missing or
    empty digest is a truncation, never silently recomputed), and
    duplicate JSON keys at any depth are rejected before validation.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    schema_version: SchemaVersion
    run_id: str = Field(min_length=1)
    verdict: Verdict
    required_stages: tuple[str, ...]
    stage_results: tuple[StageResult, ...]
    findings_by_stage: dict[str, tuple[Finding, ...]]
    integrity_events: tuple[IntegrityEvent, ...]
    evidence_digest: str = ""
    run_binding_digest: str = ""

    @classmethod
    def model_validate_json(  # type: ignore[override]
        cls, json_data: str | bytes, *, strict: bool | None = None
    ) -> Any:
        """Reload one report, fail closed on truncation and duplicates.

        Round-5 hardening (A2): the reload REQUIRES an explicit
        non-empty ``evidence_digest``. Direct construction auto-fills
        the digest over the caller's evidence, but a reloaded document
        that lost its digest (or carried an empty one) was truncated or
        edited, and recomputing it would silently bless whatever
        evidence survived — the reload refuses instead. Round-6
        hardening (owner notes 2/7): the reload equally REQUIRES an
        explicit non-empty ``run_binding_digest`` — a document that
        lost its run binding was truncated or edited the same way.
        Round-7 hardening (owner note 6): the SCHEMA is checked FIRST
        and a legacy or unknown label is rejected with a clear error
        naming the change and the rebuild path — round 6 changed the
        document shape (``run_binding_digest``) while the shape was
        still labelled ``gate-report/2``, so round-5-era /2 documents
        failed with a generic truncation message; under ``/3`` the
        legacy label is itself the named error, and there is no
        in-place migration (a missing binding is indistinguishable
        from a truncated document). Duplicate JSON keys at any depth
        raise before validation (the base class pre-parse), and the
        model validators then re-verify both digests and re-render
        the verdict binding.
        """
        try:
            parsed: Any = json.loads(json_data, object_pairs_hook=_reject_duplicate_keys)
        except json.JSONDecodeError:
            # Garbage JSON keeps pydantic's own controlled ValidationError
            # (the documented reload taxonomy); only the duplicate-key
            # ValueError raised by the hook pre-empts validation.
            return super().model_validate_json(json_data)
        if not isinstance(parsed, dict):
            msg = "a gate report document must be a JSON object"
            raise ValueError(msg)
        document = cast("dict[str, Any]", parsed)
        schema: object = document.get("schema_version")
        if schema != SCHEMA_VERSION:
            msg = (
                f"legacy or unknown report schema {schema!r}: the current schema is "
                f"{SCHEMA_VERSION!r} — round-6 changed the document shape "
                "(run_binding_digest) while it was still labelled 'gate-report/2', "
                "so a gate-report/2 document may be either shape and is not "
                "migrated in place; rebuild the report from its evidence with the "
                "current code"
            )
            raise ValueError(msg)
        digest: object = document.get("evidence_digest")
        if not isinstance(digest, str) or not digest:
            msg = (
                "the report reload requires an explicit non-empty evidence_digest: "
                "a missing or empty digest is a truncation, never recomputed silently"
            )
            raise ValueError(msg)
        binding: object = document.get("run_binding_digest")
        if not isinstance(binding, str) or not binding:
            msg = (
                "the report reload requires an explicit non-empty run_binding_digest: "
                "a missing or empty run binding is a truncation, never recomputed silently"
            )
            raise ValueError(msg)
        return super().model_validate_json(json_data)

    @field_validator("stage_results", mode="before")
    @classmethod
    def _check_stage_entries(cls, value: object) -> object:
        """Contract types for direct construction; arrays re-frozen for JSON.

        Direct construction must pass contract instances or JSON-shaped
        dicts (``TypeError`` on anything else, including ``str``/
        ``bytes`` containers, as documented). The JSON reload path
        (round-2 review fix) hands this validator plain dicts in a
        materialised list, and pydantic validates each entry with the
        model's own strict rules right after, so accepting dicts here
        cannot launder a wrong type. A materialised list is the one
        shape conversion permitted (arrays re-freeze into the model's
        tuples); every value stays strict-checked.
        """
        if isinstance(value, (str, bytes)):
            raise TypeError(
                f"stage_results must be an iterable of StageResult, not {type(value).__name__}"
            )
        entries: list[object] | tuple[object]
        if isinstance(value, (list, tuple)):
            entries = cast("list[object] | tuple[object]", value)
        else:
            try:
                entries = tuple(value)  # type: ignore[arg-type]
            except TypeError as exc:
                raise TypeError(
                    f"stage_results must be an iterable of StageResult, not {type(value).__name__}"
                ) from exc
        for index, entry in enumerate(entries):
            if type(entry) is not StageResult and type(entry) is not dict:
                raise TypeError(
                    f"stage_results[{index}] must be a StageResult, got {type(entry).__name__}"
                )
        return tuple(entries)

    @field_validator("required_stages", mode="before")
    @classmethod
    def _check_required_stage_entries(cls, value: object) -> object:
        """Validate the stored required set (A4): names, no str container.

        The same discipline as the verdict engine's ``_normalise_required``:
        a ``str``/``bytes`` container would launder characters as stage
        names, a non-string element is type confusion, an empty name is
        a value error. The canonical (sorted, deduplicated) form is
        enforced after validation.
        """
        if isinstance(value, (str, bytes)):
            raise TypeError(
                f"required_stages must be an iterable of stage names, not {type(value).__name__}"
            )
        entries: list[object] | tuple[object]
        if isinstance(value, (list, tuple)):
            entries = cast("list[object] | tuple[object]", value)
        else:
            try:
                entries = tuple(value)  # type: ignore[arg-type]
            except TypeError as exc:
                raise TypeError(
                    f"required_stages must be an iterable of stage names, "
                    f"not {type(value).__name__}"
                ) from exc
        for index, entry in enumerate(entries):
            if not isinstance(entry, str):
                raise TypeError(
                    f"required_stages[{index}] must be a string, got {type(entry).__name__}"
                )
            if not entry:
                raise ValueError("required stage names must not be empty")
        return tuple(entries)

    @field_validator("findings_by_stage", mode="before")
    @classmethod
    def _check_finding_entries(cls, value: object) -> object:
        """Contract findings for direct construction; arrays re-frozen.

        The same discipline as ``stage_results``: instances or JSON
        objects only, and a ``str``/``bytes`` or non-sequence bundle is
        the structured ``TypeError`` (A5) — never a pydantic
        ``ValidationError`` from strict validation deep inside. Lists
        re-freeze into tuples for the strict validation that follows.

        Round-6 review hardening (owner note 6): every MAPPING input
        follows the same taxonomy — a ``MappingProxyType`` or any
        custom ``Mapping`` is accepted and rebuilt through the exact
        per-key checks (previously only a ``dict`` took this path, so
        a non-dict Mapping surfaced as pydantic's ``ValidationError``
        instead of the documented ``TypeError``/acceptance). A
        NON-mapping (a list, string, scalar, bare object) is the
        structured ``TypeError`` naming the actual type.
        """
        if isinstance(value, Mapping):
            mapping = cast("Mapping[object, object]", value)
            rebuilt: dict[Any, object] = {}
            for key, entries in mapping.items():
                _check_str_key(key)
                if isinstance(entries, (str, bytes)) or not isinstance(entries, Sequence):
                    raise TypeError(
                        f"findings_by_stage[{key!r}] must be a sequence of Finding, "
                        f"not {type(entries).__name__}"
                    )
                bundle = tuple(cast("Sequence[object]", entries))
                for index, entry in enumerate(bundle):
                    if type(entry) is not Finding and type(entry) is not dict:
                        raise TypeError(
                            f"findings_by_stage[{key!r}][{index}] must be a Finding, "
                            f"got {type(entry).__name__}"
                        )
                rebuilt[key] = bundle
            return rebuilt
        raise TypeError(
            f"findings_by_stage must be a mapping of stage name to findings, "
            f"not {type(value).__name__}"
        )

    @field_validator("integrity_events", mode="before")
    @classmethod
    def _check_event_entries(cls, value: object) -> object:
        """Contract events for direct construction; arrays re-frozen."""
        if isinstance(value, (str, bytes)):
            raise TypeError(
                f"integrity_events must be an iterable of IntegrityEvent, "
                f"not {type(value).__name__}"
            )
        events: list[object] | tuple[object]
        if isinstance(value, (list, tuple)):
            events = cast("list[object] | tuple[object]", value)
        else:
            try:
                events = tuple(value)  # type: ignore[arg-type]
            except TypeError as exc:
                raise TypeError(
                    f"integrity_events must be an iterable of IntegrityEvent, "
                    f"not {type(value).__name__}"
                ) from exc
        for index, entry in enumerate(events):
            if type(entry) is not IntegrityEvent and type(entry) is not dict:
                raise TypeError(
                    f"integrity_events[{index}] must be an IntegrityEvent, "
                    f"got {type(entry).__name__}"
                )
        return tuple(events)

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
    def _check_required_stages_canonical(self) -> Self:
        """The stored required set carries the canonical render form (A4)."""
        names = self.required_stages
        if names != tuple(sorted(set(names))):
            msg = "required_stages must be sorted and deduplicated (the canonical form)"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _check_evidence_digest(self) -> Self:
        """Bind the report to its own evidence (auto-fill or verify).

        The digest is computed over exactly what the report carries —
        its stage results (content, TIMING-FREE: round-6, note 2 — the
        verdict's evidence digest never hashes the wall clock), its
        STORED required set, its findings and its integrity events —
        with the same validator discipline ``render_verdict`` applies,
        so a report that does not match its own ``evidence_digest`` is
        rejected on reload (tampered findings, a swapped verdict's
        evidence, truncated events): a report that lies about its
        evidence is worthless. Direct construction without a digest is
        auto-filled (the CLI and tests build honest reports); an
        explicit digest is verified.
        """
        if type(self.verdict) is not Verdict:
            raise ValueError(f"verdict must be a Verdict, got {type(self.verdict).__name__}")
        computed = verdict_evidence_digest(
            self.stage_results,
            self.required_stages,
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
    def _check_run_binding_digest(self) -> Self:
        """Bind the run identity and stage timing (round-6, notes 2/7).

        The round-6 review split the report's integrity surface in two:
        the verdict's ``evidence_digest`` is timestamp-FREE (determinstic
        for identical evidence regardless of wall-clock time), so the
        wall-clock surface needs its own binding. ``run_binding_digest``
        is the sha256 over the run id and every stage's
        ``started``/``ended`` in stage order — an edited ``run_id``, an
        edited stage timestamp or a swapped timing surface cannot
        reload or serialise with a stale binding. Direct construction
        without a binding is auto-filled (the honest build paths); an
        explicit binding is verified. Same honest trust model as the
        evidence digest: an unkeyed integrity digest, not a signature
        (see the module docstring's trust-model section).
        """
        computed = _run_binding_digest(self.run_id, self.stage_results)
        if self.run_binding_digest == "":
            object.__setattr__(self, "run_binding_digest", computed)
        elif self.run_binding_digest != computed:
            raise ValueError(
                "run binding digest mismatch: the report's run id or stage "
                f"timing does not match its run_binding_digest field (expected "
                f"{computed}, found {self.run_binding_digest}) — the run "
                "identity or the timestamps changed, were truncated or were "
                "tampered with"
            )
        return self

    @model_validator(mode="after")
    def _check_verdict_binding(self) -> Self:
        """The carried verdict must be exactly what the evidence renders (A3).

        The report re-renders the verdict from its own evidence — the
        stored required set, the stage results, the findings and the
        events — and refuses any verdict whose decision, decision trace
        or summary counts differ. This closes every editing path the
        round-5 review listed: a needs_human edited to pass, a block
        downgraded to needs_human, a forged trace or summary, a pass
        over empty, duplicate, optional-skipped or not-required-only
        stages, and an unrelated verdict handed to ``build_report``.
        A needs_human or block verdict over the same evidence stays
        legitimate only when the evidence really renders it.
        """
        rendered = render_verdict(
            self.stage_results,
            self.required_stages,
            self.findings_by_stage,
            integrity_events=self.integrity_events,
        )
        if rendered != self.verdict:
            if rendered.decision != self.verdict.decision:
                detail = (
                    f"decision {self.verdict.decision!r} cannot sit on this evidence "
                    f"(the evidence renders {rendered.decision!r})"
                )
            else:
                detail = (
                    "the decision matches but the trace or summary counts do not "
                    "(the verdict was edited after the render)"
                )
            raise ValueError(
                f"verdict binding failed: {detail} — the report refuses to carry "
                "a verdict its own evidence does not render"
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

    def model_dump(  # type: ignore[override]
        self, **kwargs: Any
    ) -> dict[str, Any]:
        """Generic serialisation re-verifies the report first (note 5).

        Round-6 review hardening: ``report_json`` already re-verified,
        but pydantic's own ``model_dump`` happily emitted a stale or
        tampered document after an ``object.__setattr__`` bypass. The
        override runs the same three checks (evidence digest, run
        binding digest, verdict re-render) BEFORE any serialisation
        path produces output, so no caller can dump a report whose
        in-memory state no longer matches its own bindings.
        """
        _verify_serialisable(self)
        return super().model_dump(**kwargs)

    def model_dump_json(  # type: ignore[override]
        self, **kwargs: Any
    ) -> str:
        """Generic JSON serialisation re-verifies the report first (note 5).

        The same re-verification as ``model_dump``: a tampered report
        fails closed here instead of emitting a stale or forged
        document through pydantic's default path.
        """
        _verify_serialisable(self)
        return super().model_dump_json(**kwargs)

    @model_serializer(mode="wrap")
    def _verified_serialisation(self, handler: Callable[[Any], Any]):
        """Every core-schema serialisation path re-verifies (round-7, note 3).

        ``model_dump``/``model_dump_json`` re-verified since round 6, but
        the pydantic CORE-schema serialisers bypassed them: a
        ``TypeAdapter(RunReport)`` dump, ``pydantic_core.to_json``, and a
        PARENT model embedding the report each emitted a tampered
        document straight from ``__dict__``. The wrap-mode model
        serializer sits inside the core schema itself, so every one of
        those paths re-verifies (evidence digest, run binding digest,
        verdict re-render) before producing a single byte.

        Round-8 (M2): the function deliberately carries NO return type
        annotation. pydantic builds the model's serialization JSON
        schema from the serializer's return type — an ``Any``/``object``
        annotation collapsed ``model_json_schema(mode='serialization')``
        to ``{}`` (the round-7 regression) — and with the return type
        left undefined pydantic falls back to the model's own FULL
        schema (properties, required, title), which the round-8 suite
        pins against the validation schema. The tamper refusal itself
        is unaffected: it runs inside this body at serialisation time.
        """

        _verify_serialisable(self)
        return handler(self)

    def __iter__(self) -> Iterator[tuple[str, Any]]:  # type: ignore[override]
        """``dict(report)`` re-verifies too (round-7, note 3).

        pydantic's ``__iter__`` yields the field pairs straight from
        ``__dict__``, so ``dict(tampered_report)`` produced the stale
        document without any check. The override runs the same
        re-verification first; the honest document is unchanged.
        """

        _verify_serialisable(self)
        return super().__iter__()


def _check_required_stage_name(index: int, value: object) -> None:
    """Validate one required-stage name; fail closed on non-strings/empties."""
    if not isinstance(value, str):
        raise TypeError(f"required_stages[{index}] must be a string, got {type(value).__name__}")
    if not value:
        raise ValueError("required stage names must not be empty")


def build_report(
    *,
    run_id: str,
    verdict: Verdict,
    required_stages: Iterable[str],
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

    ``required_stages`` (round-5, A4) is the run's required set — the
    exact set handed to ``render_verdict`` — snapshotted and normalised
    (sorted, deduplicated) into the report so a reload can re-render
    the verdict instead of guessing requiredness; a ``str``/``bytes``
    container or non-string element is the same structured
    ``TypeError``.

    Round-3 review hardening: ``verdict`` must be the exact ``Verdict``
    contract (a subclass can lie), every findings key must be a string
    (L2), and ``bound_evidence_digest`` — the digest of a previous render
    over the same evidence — is recomputed over the CALLER'S objects
    (not the snapshot): a findings mapping that presents one view to
    the snapshot and another to the digest cannot smuggle a second view
    into the report, and any mismatch raises ``ValueError`` (fail
    closed, exactly like ``render_verdict``'s own binding check).
    Round-5 (A3): the model validators re-render the verdict binding
    and reject an unrelated verdict — a ``pass`` the evidence does not
    render, a downgraded block, a forged trace — before the report is
    returned.
    """
    if type(verdict) is not Verdict:
        raise TypeError(f"verdict must be a Verdict, got {type(verdict).__name__}")
    if isinstance(required_stages, (str, bytes)):
        raise TypeError(
            "required_stages must be an iterable of stage names, "
            f"not {type(required_stages).__name__}"
        )
    try:
        required = tuple(required_stages)
    except TypeError as exc:
        raise TypeError(
            "required_stages must be an iterable of stage names, "
            f"not {type(required_stages).__name__}"
        ) from exc
    for index, name in enumerate(required):
        _check_required_stage_name(index, name)
    required = tuple(sorted(set(required)))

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
        # Round-9 (Antigravity 1): the caller's bound digest is verified
        # against THE SNAPSHOT the report carries — the same objects the
        # model validators and every later serialisation re-check — not
        # against the caller's original containers. The previous
        # recompute re-snapshotted the caller's mapping, so a
        # flip-flopping mapping could present one view to the report
        # snapshot and another to this digest check: the build verified
        # evidence the report never carried and silently succeeded.
        # ``render_verdict`` already verifies its own binding over its
        # snapshot (the correct discipline this now mirrors); any
        # divergence between what the caller bound and what the report
        # carries — a flip-flop, a mutation between the binding and the
        # build — fails closed here.
        recomputed = verdict_evidence_digest(
            stages,
            required,
            findings,
            integrity_events=events,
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
        required_stages=required,
        stage_results=stages,
        findings_by_stage=findings,
        integrity_events=events,
    )


def _run_binding_digest(run_id: str, stage_results: Sequence[StageResult]) -> str:
    """The sha256 binding the run identity to the stage timing (round-6).

    Round-6 review hardening (owner notes 2/7): the verdict's evidence
    digest is deliberately timestamp-FREE, so the report pins the
    wall-clock surface — the run id and every stage's
    ``started``/``ended`` in stage order — with this separate digest.
    Deterministic: sorted keys, compact separators, ``mode="json"``
    stage dumps (datetimes as canonical ISO strings), so the same run
    id and the same timing always produce the same binding, and any
    edit to either changes it.
    """
    payload = json.dumps(
        {
            "run_id": run_id,
            "stage_timing": [
                [dump["stage"], dump["started"], dump["ended"]]
                for dump in (stage.model_dump(mode="json") for stage in stage_results)
            ],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _verify_serialisable(run: RunReport) -> None:
    """Re-verify a report against its own bindings before serialising.

    One shared implementation for every serialisation entry point
    (``report_json`` and the ``model_dump``/``model_dump_json``
    overrides, round-6 note 5): the evidence digest is recomputed over
    the report's own (timestamp-free) evidence, the run binding digest
    over its run id and stage timing, and the verdict is re-rendered
    and compared — any in-memory tamper after the build (including the
    ``object.__setattr__`` path past the read-only wrappers) fails
    closed here instead of serialising with a stale digest, a forged
    run identity or a verdict the evidence does not render.
    """
    if type(run) is not RunReport:
        raise TypeError(f"expected a RunReport, got {type(run).__name__}")
    computed = verdict_evidence_digest(
        run.stage_results,
        run.required_stages,
        run.findings_by_stage,
        integrity_events=run.integrity_events,
    )
    if computed != run.evidence_digest:
        raise ValueError(
            "evidence digest mismatch at serialisation: the report's evidence "
            f"does not match its evidence_digest field (expected {computed}, "
            f"found {run.evidence_digest}) — the evidence changed after the build"
        )
    binding = _run_binding_digest(run.run_id, run.stage_results)
    if binding != run.run_binding_digest:
        raise ValueError(
            "run binding digest mismatch at serialisation: the report's run id "
            f"or stage timing does not match its run_binding_digest field "
            f"(expected {binding}, found {run.run_binding_digest}) — the run "
            "identity or the timestamps changed after the build"
        )
    rendered = render_verdict(
        run.stage_results,
        run.required_stages,
        run.findings_by_stage,
        integrity_events=run.integrity_events,
    )
    if rendered != run.verdict:
        raise ValueError(
            "verdict binding failed at serialisation: the carried verdict does "
            "not match the verdict its own evidence renders — the verdict "
            "changed after the build"
        )


def report_json(run: RunReport) -> str:
    """Serialise one report to deterministic compact JSON (sorted keys).

    Round-5 review hardening (A1): serialisation RE-VERIFIES the report
    against its own evidence first (``_verify_serialisable``: the
    evidence digest, the round-6 run binding digest, and the verdict
    re-render), so a report whose in-memory state was tampered with
    after the build (including the ``object.__setattr__`` path past the
    read-only wrappers) fails closed here and never serialises with a
    stale digest or a verdict its evidence does not render.
    """
    if type(run) is not RunReport:
        raise TypeError(f"expected a RunReport, got {type(run).__name__}")
    _verify_serialisable(run)
    payload: dict[str, Any] = json.loads(run.model_dump_json())
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


# Report writes are atomic: the payload goes to a temporary file in the
# target's own directory (created private, mode 0o600) and is renamed
# over the target, so a failure never truncates the previous report and
# a symlinked or hardlinked target is replaced, never followed.
_REPORT_MODE: int = 0o600


def _open_parent_dir(path: Path) -> tuple[int, str]:
    """Walk to the target's parent directory, refusing symlinks (TOCTOU-safe).

    Round-5 review hardening (B3): every directory component is opened
    with ``O_NOFOLLOW`` relative to the previous component's file
    descriptor, so a symlinked parent cannot redirect the write — and
    the check-then-open race a path-by-path ``is_symlink()`` walk leaves
    open is structurally impossible: the descriptor the write uses is
    the descriptor the walk validated. A symlinked component raises
    ``ValueError`` (path policy); a missing or unreadable parent stays
    ``OSError`` for the caller.
    """
    parts = list(path.parts)
    if not parts:
        raise ValueError("report path must not be empty")
    name = parts.pop()
    absolute = parts and parts[0] == "/"
    if absolute:
        parts = parts[1:]
    current = os.open("/" if absolute else ".", os.O_RDONLY | os.O_DIRECTORY)
    chain: list[int] = [current]
    try:
        for component in parts:
            if component in ("", "."):
                continue
            previous = chain[-1]
            try:
                nxt = os.open(
                    component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=previous
                )
            except OSError as exc:
                # A symlinked directory fails the O_NOFOLLOW open with
                # ELOOP, or with ENOTDIR on kernels where the O_DIRECTORY
                # check fires first; the lstat re-check is error
                # CLASSIFICATION only (the open already refused the
                # redirect — no TOCTOU window matters here).
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    with contextlib.suppress(OSError):
                        if stat.S_ISLNK(os.lstat(component, dir_fd=previous).st_mode):
                            raise ValueError(
                                f"report path must not traverse a symlinked directory: {path}"
                            ) from exc
                raise
            chain.append(nxt)
        parent_fd = chain.pop()
        return parent_fd, name
    finally:
        for fd in chain:
            with contextlib.suppress(OSError):
                os.close(fd)


def dump_report(run: RunReport, target: Path | str) -> Path:
    """Write the report JSON to ``target`` atomically; return the path.

    Fail closed on ``..`` segments, a NUL byte, an empty path, a
    non-regular target (round-5, B3: a FIFO or special file such as
    ``/dev/null`` is refused, never REPLACED by a regular file), and
    symlinked components at any depth — the parent directory is opened
    through a component-by-component ``O_NOFOLLOW`` walk, and the final
    component must be a regular file or not exist. The write is atomic —
    a private temporary file (mode ``0o600``, fsynced) in the target's
    own directory is renamed over the target through the same parent
    descriptor, so a failed write leaves the previous report intact and
    no partial file, a hardlinked target is replaced rather than
    clobbered through the shared inode, and the write can never be
    redirected outside the caller's output area.
    Absolute caller-owned paths are accepted. Parent directories are NOT
    created implicitly — the CLI passes a path in an existing directory.
    Path-policy violations raise ``ValueError``; I/O failures (missing
    parent directory, permissions, a directory target) raise ``OSError``
    for the caller — the CLI maps both to a controlled needs_human exit.
    """
    raw = target if isinstance(target, str) else str(target)
    if not raw.strip() or raw.strip() == ".":
        raise ValueError(f"report path must not be empty: {raw!r}")
    path = Path(target)
    if "\x00" in raw:
        raise ValueError(f"report path must not contain a NUL byte: {raw}")
    if ".." in path.parts:
        raise ValueError(f"report path must not contain '..' segments: {path}")
    parent_fd, name = _open_parent_dir(path)
    tmp_name = f".gate-report-{os.urandom(8).hex()}.tmp"
    try:
        try:
            info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            info = None
        if info is not None and not stat.S_ISREG(info.st_mode):
            # A FIFO, socket, device or symlink target must never be
            # replaced by os.replace: /dev/null stays /dev/null, a named
            # pipe stays a pipe, and a symlinked target is refused
            # outright (S_ISLNK is not S_ISREG).
            raise ValueError(
                "report target is not a regular file (a FIFO, special file or "
                f"symlink is refused, never replaced): {path}"
            )
        payload = (report_json(run) + "\n").encode("utf-8")
        fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _REPORT_MODE, dir_fd=parent_fd)
        try:
            os.fchmod(fd, _REPORT_MODE)
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=parent_fd)
            raise
    finally:
        with contextlib.suppress(OSError):
            os.close(parent_fd)
    return path
