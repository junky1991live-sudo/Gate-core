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
or an unknown field into a built report.

JSON shape
----------
``report_json`` emits compact JSON (``separators=(",", ":")``) with
sorted keys, so the same run always serialises to the identical string —
byte-identical reports for identical inputs, comparable by digest. The
stage order is the run order; findings keep the order their stage
produced; the verdict trace keeps its documented order. ``started`` and
``ended`` timestamps are aware-UTC and serialise with the ``Z`` suffix,
so reports are comparable across machines and timezone settings.

dump_report
-----------
Writes ``report_json`` text to the target path (UTF-8, newline-terminated)
and returns the path. The target must not contain ``..`` segments and
its final component must not be a symlink (the write opens with
``O_NOFOLLOW``, so a ``gate-report.json`` swapped for a link cannot
redirect the report outside the caller's output area); absolute
caller-owned paths are accepted. Parent directories are NOT created
implicitly — the CLI passes a path in an existing directory. Path-policy
violations raise ``ValueError``; I/O failures raise ``OSError`` (the CLI
maps both to a controlled needs_human exit).
"""

from __future__ import annotations

import copy
import errno
import json
import os
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Literal, Self, cast

from pydantic import BaseModel, ConfigDict, Field, model_validator

from gate_core.contracts import Finding, IntegrityEvent, StageResult
from gate_core.verdict import Verdict

SchemaVersion = Literal["gate-report/1"]

#: Pinned report schema identifier. Bump on any breaking shape change.
SCHEMA_VERSION: SchemaVersion = "gate-report/1"


def _check_stage_result(index: int, value: object) -> None:
    if not isinstance(value, StageResult):
        raise TypeError(f"stage_results[{index}] must be a StageResult, got {type(value).__name__}")


def _check_finding(stage: str, index: int, value: object) -> None:
    if not isinstance(value, Finding):
        raise TypeError(
            f"findings_by_stage[{stage!r}][{index}] must be a Finding, got {type(value).__name__}"
        )


def _check_integrity_event(index: int, value: object) -> None:
    if not isinstance(value, IntegrityEvent):
        raise TypeError(
            f"integrity_events[{index}] must be an IntegrityEvent, got {type(value).__name__}"
        )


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
        merged.update(update)
        return type(base)(**merged)


class RunReport(_ValidatedModel):
    """Complete evidence record for one Gate run.

    The ``mode="before"`` validator enforces contract types with
    ``TypeError``: pydantic would otherwise wrap a wrong type into
    ``ValidationError`` (a ``ValueError``), and type confusion is a type
    error, not a value error — the tests pin this, matching the verdict
    engine's documented error taxonomy.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    schema_version: Literal["gate-report/1"]
    run_id: str = Field(min_length=1)
    verdict: Verdict
    stage_results: tuple[StageResult, ...]
    findings_by_stage: dict[str, tuple[Finding, ...]]
    integrity_events: tuple[IntegrityEvent, ...]

    @model_validator(mode="before")
    @classmethod
    def _check_contract_types(cls, data: object) -> object:
        if not isinstance(data, dict):
            return data
        container = cast("dict[str, Any]", data)
        raw_stages: Any = container.get("stage_results")
        if isinstance(raw_stages, (list, tuple)):
            stages_list: list[Any] = cast("list[Any]", raw_stages)
            for index, value in enumerate(stages_list):
                if not isinstance(value, StageResult):
                    raise TypeError(
                        f"stage_results[{index}] must be a StageResult, got {type(value).__name__}"
                    )
        raw_findings: Any = container.get("findings_by_stage")
        if isinstance(raw_findings, dict):
            findings_map: dict[Any, Any] = cast("dict[Any, Any]", raw_findings)
            stage_names = {
                value.stage
                for value in cast("list[Any]", raw_stages or [])
                if isinstance(value, StageResult)
            }
            for key, entries in findings_map.items():
                if isinstance(entries, (list, tuple)):
                    for index, value in enumerate(cast("list[Any]", entries)):
                        if not isinstance(value, Finding):
                            raise TypeError(
                                f"findings_by_stage[{key!r}][{index}] must be a Finding, "
                                f"got {type(value).__name__}"
                            )
            orphans = sorted(set(findings_map) - stage_names)
            if orphans:
                raise ValueError(
                    f"findings_by_stage names stages not present in stage_results: {orphans}"
                )
        raw_events: Any = container.get("integrity_events")
        if isinstance(raw_events, (list, tuple)):
            for index, value in enumerate(cast("list[Any]", raw_events)):
                if not isinstance(value, IntegrityEvent):
                    raise TypeError(
                        f"integrity_events[{index}] must be an IntegrityEvent, "
                        f"got {type(value).__name__}"
                    )
        return container


def build_report(
    *,
    run_id: str,
    verdict: Verdict,
    stage_results: Iterable[StageResult],
    findings_by_stage: Mapping[str, Iterable[Finding]] | None,
    integrity_events: Iterable[IntegrityEvent] | None,
) -> RunReport:
    """Snapshot, validate and assemble one run report (fail closed).

    Every input is snapshotted in one pass (``tuple()``) BEFORE
    validation — the same TOCTOU discipline as the verdict engine — so a
    one-shot iterable is consumed exactly once and the validated data is
    exactly the data that lands in the report.
    """
    if isinstance(stage_results, (str, bytes)):
        raise TypeError(
            f"stage_results must be an iterable of StageResult, not {type(stage_results).__name__}"
        )
    stages = tuple(stage_results)
    for index, result in enumerate(stages):
        _check_stage_result(index, result)

    findings: dict[str, tuple[Finding, ...]] = {}
    if findings_by_stage is not None:
        # Snapshot the mapping's pairs BEFORE iterating the values: a
        # value whose iteration mutates the mapping can neither raise
        # mid-pass (RuntimeError) nor corrupt attribution — the report is
        # built from exactly the pairs that existed at snapshot time.
        items: list[tuple[str, Iterable[Finding]]] = list(findings_by_stage.items())
        for key, value in items:
            _check_not_str_bytes(key, value)
            entries = tuple(value)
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
        events = tuple(integrity_events)
        for index, event in enumerate(events):
            _check_integrity_event(index, event)

    stage_names = {result.stage for result in stages}
    orphans = sorted(set(findings) - stage_names)
    if orphans:
        raise ValueError(f"findings_by_stage names stages not present in stage_results: {orphans}")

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


# Report writes open with O_NOFOLLOW where the platform provides it, so a
# symlinked final component can never redirect the report elsewhere.
_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
_ELOOP: int = getattr(errno, "ELOOP", 0)


def dump_report(run: RunReport, target: Path | str) -> Path:
    """Write the report JSON to ``target``; return the path written.

    Fail closed on ``..`` segments anywhere in the target path and on a
    symlinked final component (the write opens with ``O_NOFOLLOW`` and a
    link is rejected, never followed). Absolute caller-owned paths are
    accepted. Path-policy violations raise ``ValueError``; I/O failures
    (missing parent directory, permissions, a directory target) raise
    ``OSError`` for the caller — the CLI maps both to a controlled
    needs_human exit.
    """
    path = Path(target)
    if ".." in path.parts:
        raise ValueError(f"report path must not contain '..' segments: {path}")
    payload = (report_json(run) + "\n").encode("utf-8")
    try:
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _NOFOLLOW)
    except OSError as exc:
        if _ELOOP != 0 and exc.errno == _ELOOP:
            raise ValueError(f"report path must not be a symlink: {path}") from exc
        raise
    with os.fdopen(handle, "wb") as stream:
        stream.write(payload)
    return path
