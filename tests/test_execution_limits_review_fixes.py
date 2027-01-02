"""Tests for the execution-limits live-review FAIL notes (Gate, post-Session 5).

Written BEFORE the implementation (test-first rule in AGENTS.md). The
classes map one-to-one onto the execution-limits notes A-H:

A. Dict base bypass: a dict subclass with overridden accessors
   (items/get/keys/__getitem__/__contains__/__iter__/copy) must not
   smuggle unvalidated values into a verdict, digest or report. Audit
   result: every entry point snapshots ``items()`` once and validates,
   digests and renders exactly that snapshot — already correct on the
   starting head (39ad4d5); these tests PIN it (they pass on the
   starting head, as the instructions allow for already-correct notes).
B. Taxonomy string findings: a bare string where a collection of
   findings/stage results is required must never be iterated
   character-by-character nor silently misclassified — an empty string
   must not silently mean "no stages". Findings values as str/bytes were
   already rejected everywhere (pinned here); ``stage_results`` as
   str/bytes/scalar was NOT (the RED cluster below).
C. ``build_report`` non-mapping: a non-mapping ``findings_by_stage``
   (list, string, int, set, plain object) crashed with a bare
   ``AttributeError`` on ``.items()`` — must be the structured
   ``TypeError`` (RED cluster; ``None`` stays the documented "no
   findings" value).
D. Timestamps: every accepted/generated/compared/rendered timestamp is
   fail-closed (aware-only, ordering, wire format, report consistency
   from one injected clock) — already correct; pinned here.
E. Error digest: the CLI error digest binds the schema label AND the
   full error message (which embeds the stage name and the exception
   type), so two different errors never collide and identical errors
   digest identically — already correct; pinned here against an
   independently computed sha256 of the exact canonical input.
F. Stdout trace: diagnostics never leak to stdout; stdout carries
   exactly the contracted decision line + trace under ``--stdout`` and
   nothing otherwise — already correct; pinned here on the error paths
   the previous round did not cover.
G. Evidence binding CLI wiring: ``run_gate`` never bound the evidence
   digest into the verdict render (the library parameter existed but the
   CLI never passed it) — RED cluster: the CLI now binds
   ``verdict_evidence_digest`` over exactly the evidence it hands to
   ``render_verdict``, and a tamper between binding and render fails
   closed with a controlled stderr message and exit 2, never a report.
H. These tests are the deliverable: normal test tree, default pytest
   run, formatted/lint/type clean.

Run: ``uv run pytest``
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import ItemsView, Iterator, Mapping
from datetime import UTC, datetime, timedelta, timezone
from typing import Any, Literal

import pytest

from gate_core import cli, report, verdict
from gate_core.contracts import Finding, StageResult
from gate_core.report import RunReport, build_report
from gate_core.verdict import render_verdict, verdict_evidence_digest

# --- shared building blocks -------------------------------------------------

FIXED_NOW: datetime = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)
HEX64: str = "a" * 64
DIGEST: str = f"sha256:{HEX64}"

_Severity = Literal["info", "low", "medium", "high", "critical"]
_Outcome = Literal["passed", "failed", "skipped", "error", "not_required"]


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


def stage_result(name: str = "lint", outcome: _Outcome = "passed") -> StageResult:
    return StageResult(
        stage=name,
        required=True,
        outcome=outcome,
        stage_config_digest=DIGEST,
        runtime_config_digest=DIGEST,
        evidence_hashes=(HEX64,),
        started=FIXED_NOW,
        ended=FIXED_NOW,
    )


def clean_diff(path: str = "src/a.py") -> str:
    """A minimal well-formed unified diff touching one ordinary file."""
    return (
        f"diff --git a/{path} b/{path}\n"
        "index 1111111..2222222 100644\n"
        f"--- a/{path}\n"
        f"+++ b/{path}\n"
        "@@ -1,1 +1,1 @@\n"
        "-old\n"
        "+new\n"
    )


def write(tmp_path: Any, name: str, text: str) -> str:
    target = tmp_path / name
    target.write_text(text, encoding="utf-8")
    return str(target)


def passing_verdict(
    stage_results: Any = None,
    findings_by_stage: Any = None,
    integrity_events: Any = (),
) -> verdict.Verdict:
    """The verdict the report's own evidence renders (round-5 binding)."""
    stages = list(stage_results) if stage_results is not None else [stage_result()]
    return render_verdict(stages, ["lint"], findings_by_stage, integrity_events=integrity_events)


# --- note A: dict base bypass -------------------------------------------------

GHOST = "ghost"


class _LyingItemsMapping(Mapping[str, tuple[Finding, ...]]):
    """A mapping whose ``items()`` presents a crafted clean view.

    The real content (``__iter__``/``__getitem__``/``__len__``) also
    carries the ``ghost`` pair; only ``items()`` lies. Any code path that
    reads the mapping directly instead of snapshotting ``items()`` would
    see the ghost and fail the pinning tests below.
    """

    def __init__(self, clean: dict[str, tuple[Finding, ...]]) -> None:
        self._clean = clean
        self._full = {**clean, GHOST: (finding("critical"),)}

    def __getitem__(self, key: str) -> tuple[Finding, ...]:
        return self._full[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._full)

    def __len__(self) -> int:
        return len(self._full)

    def items(self) -> ItemsView[str, tuple[Finding, ...]]:
        return ItemsView(self._clean)


class _FlipFlopItemsMapping(Mapping[str, tuple[Finding, ...]]):
    """``items()`` alternates between two views on every call."""

    def __init__(
        self, first: dict[str, tuple[Finding, ...]], second: dict[str, tuple[Finding, ...]]
    ) -> None:
        self._first = first
        self._second = second
        self._merged = {**first, **second}
        self._calls = 0

    def __getitem__(self, key: str) -> tuple[Finding, ...]:
        return self._merged[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._merged)

    def __len__(self) -> int:
        return len(self._merged)

    def items(self) -> ItemsView[str, tuple[Finding, ...]]:
        self._calls += 1
        return ItemsView(self._first if self._calls % 2 else self._second)


class _AccessorGhostDict(dict[str, tuple[Finding, ...]]):
    """A dict subclass whose accessors advertise a ghost entry.

    The real storage — and the inherited C-level ``items()`` view over
    it — holds only the clean content; ``__iter__``/``__getitem__``/
    ``__contains__`` advertise the ghost while ``get``/``copy`` are booby
    traps. No code path may consult any accessor instead of the one-pass
    ``items()`` snapshot: doing so would either smuggle the ghost
    (iteration, lookup, membership) or explode (``get``/``copy``).
    """

    def __iter__(self) -> Iterator[str]:
        yield from super().keys()
        yield GHOST

    def __getitem__(self, key: str) -> tuple[Finding, ...]:
        if key == GHOST:
            return (finding("critical"),)
        return super().__getitem__(key)

    def __contains__(self, key: object) -> bool:
        return key == GHOST or super().__contains__(key)

    def get(self, key: object, default: Any = None) -> tuple[Finding, ...]:
        raise AssertionError("the render must not call get() on the caller mapping")

    def copy(self) -> dict[str, tuple[Finding, ...]]:
        raise AssertionError("the render must not copy() the caller mapping")


class _CustomMapping(Mapping[str, tuple[Finding, ...]]):
    """A non-dict mapping: contract-legal input, same snapshot rule."""

    def __init__(self, data: dict[str, tuple[Finding, ...]]) -> None:
        self._data = data

    def __getitem__(self, key: str) -> tuple[Finding, ...]:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


class TestNoteADictBaseBypass:
    """What is validated is exactly what is digested/rendered (pins)."""

    def test_overridden_items_cannot_smuggle_the_ghost_into_a_verdict(self) -> None:
        clean = {"lint": (finding(),)}
        rendered = render_verdict(
            [stage_result()], ["lint"], _LyingItemsMapping(clean), integrity_events=()
        )
        assert rendered.decision == "pass"
        assert rendered.summary.soft_findings == 1
        assert rendered.summary.hard_findings == 0
        assert not any(GHOST in line for line in rendered.decision_trace)

    def test_overridden_items_cannot_smuggle_the_ghost_into_a_digest(self) -> None:
        clean = {"lint": (finding(),)}
        stages = [stage_result()]
        assert verdict_evidence_digest(
            stages, ["lint"], _LyingItemsMapping(clean), integrity_events=()
        ) == verdict_evidence_digest(stages, ["lint"], clean, integrity_events=())

    def test_overridden_items_re_render_with_bound_digest_verifies(self) -> None:
        clean = {"lint": (finding(),)}
        stages = [stage_result()]
        bound = verdict_evidence_digest(
            stages, ["lint"], _LyingItemsMapping(clean), integrity_events=()
        )
        rendered = render_verdict(
            stages,
            ["lint"],
            _LyingItemsMapping(clean),
            integrity_events=(),
            bound_evidence_digest=bound,
        )
        assert rendered.decision == "pass"

    def test_flip_flop_items_liar_fails_closed_under_the_bound_digest(self) -> None:
        first = {"lint": (finding(),)}
        second = {"lint": (finding(),), GHOST: (finding("critical"),)}
        stages = [stage_result()]
        # ONE shared instance: items() call 1 (the digest) sees the first
        # view, items() call 2 (the render's snapshot) sees the second —
        # the bound digest must fail closed on the change.
        liar = _FlipFlopItemsMapping(first, second)
        bound = verdict_evidence_digest(stages, ["lint"], liar, integrity_events=())
        with pytest.raises(ValueError, match="bound evidence digest mismatch"):
            render_verdict(
                stages,
                ["lint"],
                liar,
                integrity_events=(),
                bound_evidence_digest=bound,
            )

    def test_overridden_items_cannot_smuggle_the_ghost_into_a_report(self) -> None:
        clean = {"lint": (finding(),)}
        built = build_report(
            required_stages=("lint",),
            run_id="2026-12-19T12:00:00Z",
            verdict=passing_verdict(
                stage_results=[stage_result()],
                findings_by_stage=_LyingItemsMapping(clean),
                integrity_events=(),
            ),
            stage_results=[stage_result()],
            findings_by_stage=_LyingItemsMapping(clean),
            integrity_events=(),
        )
        assert dict(built.findings_by_stage).keys() == {"lint"}
        assert GHOST not in report.report_json(built)

    def test_run_report_direct_construction_stores_the_validated_view(self) -> None:
        built = RunReport(
            required_stages=("lint",),
            schema_version="gate-report/3",
            run_id="r",
            verdict=passing_verdict(
                stage_results=(stage_result(),),
                findings_by_stage=_AccessorGhostDict(lint=(finding(),)),
                integrity_events=(),
            ),
            stage_results=(stage_result(),),
            findings_by_stage=_AccessorGhostDict(lint=(finding(),)),
            integrity_events=(),
        )
        assert dict(built.findings_by_stage).keys() == {"lint"}
        assert GHOST not in report.report_json(built)

    def test_model_copy_update_cannot_launder_a_lying_dict(self) -> None:
        base = build_report(
            required_stages=("lint",),
            run_id="r",
            verdict=passing_verdict(
                stage_results=[stage_result()], findings_by_stage={"lint": ()}, integrity_events=()
            ),
            stage_results=[stage_result()],
            findings_by_stage={"lint": ()},
            integrity_events=(),
        )
        copied = base.model_copy(update={"findings_by_stage": _AccessorGhostDict(lint=())})
        assert dict(copied.findings_by_stage).keys() == {"lint"}
        assert GHOST not in report.report_json(copied)

    def test_summary_counts_with_lying_accessors_store_the_validated_view(self) -> None:
        class _CountsGhostDict(dict[str, int]):
            def __init__(self, clean: dict[str, int]) -> None:
                super().__init__(clean)

            def __iter__(self) -> Iterator[str]:
                yield from super().keys()
                yield "zzz"

            def __getitem__(self, key: str) -> int:
                return 99 if key == "zzz" else super().__getitem__(key)

            def __contains__(self, key: object) -> bool:
                return key == "zzz" or super().__contains__(key)

        summary = verdict.VerdictSummary(
            total_stages=1,
            required_stages=1,
            required_missing=0,
            duplicate_stage_names=0,
            stages_by_outcome=_CountsGhostDict({"passed": 1}),
            findings_by_severity={"info": 0},
            hard_findings=0,
            soft_findings=0,
            trace_entries=1,
        )
        assert dict(summary.stages_by_outcome) == {"passed": 1}

    def test_lying_accessors_and_booby_traps_are_never_consulted(self) -> None:
        liar = _AccessorGhostDict(lint=(finding(),))
        rendered = render_verdict([stage_result()], ["lint"], liar, integrity_events=())
        assert rendered.summary.soft_findings == 1
        assert not any(GHOST in line for line in rendered.decision_trace)
        built = build_report(
            required_stages=("lint",),
            run_id="r",
            verdict=passing_verdict(
                stage_results=[stage_result()],
                findings_by_stage=_AccessorGhostDict(lint=(finding(),)),
                integrity_events=(),
            ),
            stage_results=[stage_result()],
            findings_by_stage=_AccessorGhostDict(lint=(finding(),)),
            integrity_events=(),
        )
        assert dict(built.findings_by_stage).keys() == {"lint"}
        assert GHOST not in report.report_json(built)

    def test_non_dict_mapping_is_accepted_and_rendered_consistently(self) -> None:
        rendered = render_verdict(
            [stage_result()], ["lint"], _CustomMapping({"lint": (finding(),)}), integrity_events=()
        )
        assert rendered.summary.soft_findings == 1
        assert rendered.decision == "pass"

    def test_mutation_after_render_leaves_verdict_and_report_unchanged(self) -> None:
        caller: dict[str, tuple[Finding, ...]] = {"lint": (finding(),)}
        rendered = render_verdict([stage_result()], ["lint"], caller, integrity_events=())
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
        assert rendered.summary.soft_findings == 1
        assert rendered.summary.hard_findings == 0
        assert report.report_json(built) == serialised


# --- note B: taxonomy string findings ----------------------------------------


class TestNoteBBareStringsAndScalars:
    """A bare string is never iterated element-wise; scalars fail closed."""

    @pytest.mark.parametrize("bare", ["", "ab", "lint"], ids=["empty", "two-chars", "word"])
    def test_render_verdict_rejects_bare_string_stage_results(self, bare: str) -> None:
        with pytest.raises(TypeError, match="stage_results must be an iterable of StageResult"):
            render_verdict(bare)  # type: ignore[arg-type]

    def test_render_verdict_rejects_bytes_stage_results(self) -> None:
        with pytest.raises(TypeError, match="stage_results must be an iterable of StageResult"):
            render_verdict(b"ab")  # type: ignore[arg-type]

    @pytest.mark.parametrize("bare", ["", "ab"], ids=["empty", "two-chars"])
    def test_verdict_evidence_digest_rejects_bare_string_stage_results(self, bare: str) -> None:
        with pytest.raises(TypeError, match="stage_results must be an iterable of StageResult"):
            verdict_evidence_digest(bare)  # type: ignore[arg-type]

    @pytest.mark.parametrize("scalar", [5, None], ids=["int", "none"])
    def test_render_verdict_rejects_non_iterable_stage_results(self, scalar: Any) -> None:
        with pytest.raises(TypeError, match="stage_results must be an iterable of StageResult"):
            render_verdict(scalar)

    @pytest.mark.parametrize("scalar", [5, None], ids=["int", "none"])
    def test_verdict_evidence_digest_rejects_non_iterable_stage_results(self, scalar: Any) -> None:
        with pytest.raises(TypeError, match="stage_results must be an iterable of StageResult"):
            verdict_evidence_digest(scalar)

    @pytest.mark.parametrize("scalar", [5, None], ids=["int", "none"])
    def test_build_report_rejects_non_iterable_stage_results(self, scalar: Any) -> None:
        with pytest.raises(TypeError, match="stage_results must be an iterable of StageResult"):
            build_report(
                required_stages=("lint",),
                run_id="r",
                verdict=passing_verdict(),
                stage_results=scalar,
                findings_by_stage=None,
                integrity_events=None,
            )

    @pytest.mark.parametrize(
        "entry",
        ["render", "digest", "report"],
        ids=["render_verdict", "verdict_evidence_digest", "build_report"],
    )
    @pytest.mark.parametrize("bad", ["abc", b"abc", 5], ids=["str", "bytes", "int"])
    def test_findings_value_as_bare_string_bytes_or_scalar_rejected(
        self, entry: str, bad: Any
    ) -> None:
        with pytest.raises(TypeError, match="must be a sequence"):
            if entry == "render":
                render_verdict([stage_result()], ["lint"], {"lint": bad})
            elif entry == "digest":
                verdict_evidence_digest([stage_result()], ["lint"], {"lint": bad})
            else:
                build_report(
                    required_stages=("lint",),
                    run_id="r",
                    verdict=passing_verdict(),
                    stage_results=[stage_result()],
                    findings_by_stage={"lint": bad},  # type: ignore[dict-item]
                    integrity_events=None,
                )

    @pytest.mark.parametrize(
        "entry", ["render", "digest", "report"], ids=["render_verdict", "digest", "build_report"]
    )
    @pytest.mark.parametrize("bare", ["abc", b"abc"], ids=["str", "bytes"])
    def test_integrity_events_as_bare_string_or_bytes_rejected(self, entry: str, bare: Any) -> None:
        with pytest.raises(TypeError, match="integrity_events must be an iterable"):
            if entry == "render":
                render_verdict([stage_result()], ["lint"], {"lint": ()}, integrity_events=bare)
            elif entry == "digest":
                verdict_evidence_digest(
                    [stage_result()], ["lint"], {"lint": ()}, integrity_events=bare
                )
            else:
                build_report(
                    required_stages=("lint",),
                    run_id="r",
                    verdict=passing_verdict(
                        stage_results=[stage_result()],
                        findings_by_stage=None,
                        integrity_events=bare,
                    ),
                    stage_results=[stage_result()],
                    findings_by_stage=None,
                    integrity_events=bare,
                )

    @pytest.mark.parametrize(
        "entry", ["render", "digest", "report"], ids=["render_verdict", "digest", "build_report"]
    )
    def test_integrity_events_non_iterable_scalar_is_structured(self, entry: str) -> None:
        with pytest.raises(
            TypeError, match="integrity_events must be an iterable of IntegrityEvent, not int"
        ):
            if entry == "render":
                render_verdict(
                    [stage_result()],
                    ["lint"],
                    {"lint": ()},
                    integrity_events=5,  # type: ignore[arg-type]
                )
            elif entry == "digest":
                verdict_evidence_digest(
                    [stage_result()],
                    ["lint"],
                    {"lint": ()},
                    integrity_events=5,  # type: ignore[arg-type]
                )
            else:
                build_report(
                    required_stages=("lint",),
                    run_id="r",
                    verdict=passing_verdict(
                        stage_results=[stage_result()], findings_by_stage=None, integrity_events=5
                    ),
                    stage_results=[stage_result()],
                    findings_by_stage=None,
                    integrity_events=5,  # type: ignore[arg-type]
                )

    def test_run_report_direct_rejects_string_findings_bundle(self) -> None:
        # Round-5 (A5): the REPORT's own before-validator raises the
        # documented TypeError for a string findings bundle — the verdict
        # renders clean evidence.
        with pytest.raises(Exception, match="findings_by_stage"):
            RunReport(
                required_stages=("lint",),
                schema_version="gate-report/3",
                run_id="r",
                verdict=passing_verdict(),
                stage_results=(stage_result(),),
                findings_by_stage="abc",  # type: ignore[arg-type]
                integrity_events=(),
            )


# --- note C: build_report non-mapping ------------------------------------------


class TestNoteCBuildReportNonMapping:
    """A non-mapping findings bundle is a structured TypeError, never a crash."""

    @pytest.mark.parametrize(
        "bad", [["a", "b"], "abc", 5, {1, 2}, object()], ids=["list", "str", "int", "set", "object"]
    )
    def test_build_report_rejects_non_mapping_findings_by_stage(self, bad: Any) -> None:
        with pytest.raises(TypeError, match="findings_by_stage must be a mapping"):
            build_report(
                required_stages=("lint",),
                run_id="r",
                verdict=passing_verdict(
                    stage_results=[stage_result()], findings_by_stage=bad, integrity_events=None
                ),
                stage_results=[stage_result()],
                findings_by_stage=bad,
                integrity_events=None,
            )

    def test_build_report_none_findings_stays_the_documented_no_findings(self) -> None:
        built = build_report(
            required_stages=("lint",),
            run_id="r",
            verdict=passing_verdict(
                stage_results=[stage_result()], findings_by_stage=None, integrity_events=None
            ),
            stage_results=[stage_result()],
            findings_by_stage=None,
            integrity_events=None,
        )
        assert dict(built.findings_by_stage) == {}

    @pytest.mark.parametrize(
        "bad", [["a", "b"], "abc", 5, {1, 2}], ids=["list", "str", "int", "set"]
    )
    def test_render_verdict_non_mapping_findings_is_structured(self, bad: Any) -> None:
        with pytest.raises(TypeError, match="findings_by_stage must be a mapping, got"):
            render_verdict([stage_result()], ["lint"], bad)

    def test_run_report_direct_non_mapping_findings_rejected(self) -> None:
        # Round-6 (note 6) alignment: a non-mapping findings value is
        # the structured TypeError (the A5 taxonomy), never pydantic's
        # ValidationError, which used to leak out for non-dict inputs.
        with pytest.raises(TypeError, match="findings_by_stage must be a mapping"):
            RunReport(
                required_stages=("lint",),
                schema_version="gate-report/3",
                run_id="r",
                verdict=passing_verdict(),
                stage_results=(stage_result(),),
                findings_by_stage=["a"],  # type: ignore[arg-type]
                integrity_events=(),
            )


# --- note D: timestamps ----------------------------------------------------------


def _parse_wire(timestamp: str) -> datetime:
    return datetime.fromisoformat(timestamp.replace("Z", "+00:00"))


class TestNoteDTimestamps:
    """Aware-only, ordered, wire-validated, one clock per run (pins)."""

    def test_stage_result_rejects_naive_datetimes(self) -> None:
        with pytest.raises(Exception, match="timezone"):
            StageResult(
                stage="s",
                required=True,
                outcome="passed",
                stage_config_digest=DIGEST,
                runtime_config_digest=DIGEST,
                started=datetime(2024, 1, 1),
                ended=datetime(2024, 1, 1, 1),
            )

    def test_stage_result_rejects_naive_aware_mixing(self) -> None:
        with pytest.raises(Exception, match="timezone"):
            StageResult(
                stage="s",
                required=True,
                outcome="passed",
                stage_config_digest=DIGEST,
                runtime_config_digest=DIGEST,
                started=datetime(2024, 1, 1, tzinfo=UTC),
                ended=datetime(2024, 1, 1, 1),
            )

    def test_stage_result_rejects_ended_before_started(self) -> None:
        with pytest.raises(Exception, match="ended must not be earlier than started"):
            StageResult(
                stage="s",
                required=True,
                outcome="passed",
                stage_config_digest=DIGEST,
                runtime_config_digest=DIGEST,
                started=datetime(2024, 1, 2, tzinfo=UTC),
                ended=datetime(2024, 1, 1, tzinfo=UTC),
            )

    @pytest.mark.parametrize(
        "stamp",
        [datetime.min.replace(tzinfo=UTC), datetime.max.replace(tzinfo=UTC)],
        ids=["datetime-min", "datetime-max"],
    )
    def test_stage_result_accepts_representable_boundary_clocks(self, stamp: datetime) -> None:
        result = StageResult(
            stage="s",
            required=True,
            outcome="passed",
            stage_config_digest=DIGEST,
            runtime_config_digest=DIGEST,
            started=stamp,
            ended=stamp,
        )
        assert result.started == stamp

    @pytest.mark.parametrize(
        "bad",
        ["garbage", "2024-01-01T00:00:00", "2024-13-01T00:00:00Z", 5],
        ids=["garbage", "naive-string", "month-out-of-range", "int"],
    )
    def test_wire_datetimes_malformed_or_naive_are_rejected(self, bad: Any) -> None:
        with pytest.raises(ValueError):
            StageResult(
                stage="s",
                required=True,
                outcome="passed",
                stage_config_digest=DIGEST,
                runtime_config_digest=DIGEST,
                started=bad,
                ended=bad,
            )

    def test_wire_datetimes_none_stays_the_documented_no_timestamps(self) -> None:
        result = StageResult(
            stage="s",
            required=True,
            outcome="passed",
            stage_config_digest=DIGEST,
            runtime_config_digest=DIGEST,
            started=None,
            ended=None,
        )
        assert result.started is None
        assert result.ended is None

    def test_wire_datetime_valid_zulu_string_is_accepted(self) -> None:
        result = StageResult(
            stage="s",
            required=True,
            outcome="passed",
            stage_config_digest=DIGEST,
            runtime_config_digest=DIGEST,
            started="2024-01-01T00:00:00Z",  # type: ignore[arg-type]
            ended="2024-01-01T00:00:00Z",  # type: ignore[arg-type]
        )
        assert result.started == datetime(2024, 1, 1, tzinfo=UTC)

    def test_cli_report_timestamps_are_one_consistent_utc_clock(self, tmp_path: Any) -> None:
        clock = datetime(2026, 12, 19, 14, 0, 0, 123456, tzinfo=timezone(timedelta(hours=2)))
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path / "report.json"),
            now=clock,
            stdout=False,
        )
        assert outcome == 0
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        # The run id is the documented canonical second-precision UTC form.
        assert document["run_id"] == "2026-12-19T12:00:00Z"
        # Round-5 (B5): stage timestamps are real UTC observations
        # around each stage's work; the run id stays the canonical
        # second-precision UTC form of the injected clock.
        for entry in document["stage_results"]:
            for field in ("started", "ended"):
                value = entry[field]
                assert isinstance(value, str) and value.endswith("Z")
            assert _parse_wire(entry["ended"]) >= _parse_wire(entry["started"])
        assert document["run_id"] == "2026-12-19T12:00:00Z"

    def test_report_reload_rejects_a_tampered_timestamp(self, tmp_path: Any) -> None:
        built = build_report(
            required_stages=("lint",),
            run_id="r",
            verdict=passing_verdict(
                stage_results=[stage_result()], findings_by_stage={"lint": ()}, integrity_events=()
            ),
            stage_results=[stage_result()],
            findings_by_stage={"lint": ()},
            integrity_events=(),
        )
        payload = json.loads(report.report_json(built))
        payload["stage_results"][0]["started"] = "not-a-timestamp"
        with pytest.raises(Exception, match="invalid ISO-8601 datetime"):
            RunReport.model_validate_json(json.dumps(payload))

    def test_digest_is_deterministic_and_ignores_stage_timing(self) -> None:
        # Round-6 (note 2) alignment: the evidence digest is
        # timestamp-FREE (the timing surface is bound by the report's
        # run_binding_digest instead), so "binds the actual timestamps"
        # no longer describes it — the rename says what it now pins.
        first = verdict_evidence_digest(
            [stage_result()], ["lint"], {"lint": ()}, integrity_events=()
        )
        second = verdict_evidence_digest(
            [stage_result()], ["lint"], {"lint": ()}, integrity_events=()
        )
        assert first == second
        # Round-3 review hardening (L4): the same instant expressed in a
        # non-UTC offset is canonicalised to UTC at validation, so it is
        # the SAME validated input — one digest (a naive clock is still
        # rejected; only the serialised spelling changes with the offset,
        # never the bound instant).
        fields = {name: getattr(stage_result(), name) for name in StageResult.model_fields}
        shifted = FIXED_NOW.astimezone(timezone(timedelta(hours=2)))
        fields["started"] = shifted
        fields["ended"] = shifted
        offset_stage = StageResult(**fields)
        offset_digest = verdict_evidence_digest(
            [offset_stage], ["lint"], {"lint": ()}, integrity_events=()
        )
        assert offset_digest == first
        assert offset_digest == verdict_evidence_digest(
            [StageResult(**fields)], ["lint"], {"lint": ()}, integrity_events=()
        )


# --- note E: error digest binds content, not config only -------------------------


def _first_error_stage(tmp_path: Any, report_name: str) -> dict[str, Any]:
    """Run over a missing diff file; return the error stage of the report."""
    missing = str(tmp_path / "definitely-missing.diff")
    cli.run_gate(
        diff_path=missing,
        static_paths=(),
        report_path=str(tmp_path / report_name),
        now=FIXED_NOW,
        stdout=False,
    )
    document = json.loads((tmp_path / report_name).read_text(encoding="utf-8"))
    entry = document["stage_results"][0]
    assert entry["outcome"] == "error"
    return entry


class TestNoteEErrorDigest:
    """The CLI error digest binds the schema label AND the full error message
    (which embeds the stage name and the exception type): two different
    errors under the same config never collide; identical errors digest
    identically. Pinned end to end — no private helper is touched, the
    digests are recomputed independently from the canonical input.
    """

    def test_error_digest_binds_the_message_not_the_config_only(self, tmp_path: Any) -> None:
        entry = _first_error_stage(tmp_path, "r.json")
        message = (
            f"diff_guard: FileNotFoundError: [Errno 2] No such file or directory: "
            f"{str(tmp_path / 'definitely-missing.diff')!r}"
        )
        # Round-5 (B5): the runtime digest is CONFIGURATION only — the
        # fixed CLI error schema, never the error text. The message is
        # evidence: its sha256 rides in evidence_hashes instead.
        canonical = "gate-cli-error/1"
        expected = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        assert entry["runtime_config_digest"] == expected
        # The evidence hash binds the error content (surrogate-safe UTF-8).
        expected_hash = hashlib.sha256(message.encode("utf-8", "surrogatepass")).hexdigest()
        assert tuple(entry["evidence_hashes"]) == (expected_hash,)

    def test_error_digest_binds_stage_name_and_exception_type(self, tmp_path: Any) -> None:
        cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"ruff={write(tmp_path, 'r.json', '')}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        entry = next(
            stage for stage in document["stage_results"] if stage["stage"] == "static_analysis_ruff"
        )
        assert entry["outcome"] == "error"
        # Round-5 (B5): config-only — the same schema digest for every
        # error stage; the distinct message stays in evidence_hashes.
        canonical = "gate-cli-error/1"
        expected = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        assert entry["runtime_config_digest"] == expected
        message = "static_analysis_ruff: StaticAnalysisParseError: ruff: empty tool output"
        expected_hash = hashlib.sha256(message.encode("utf-8", "surrogatepass")).hexdigest()
        assert tuple(entry["evidence_hashes"]) == (expected_hash,)

    def test_different_errors_never_collide_and_identical_errors_match(self, tmp_path: Any) -> None:
        def error_identity(missing: str) -> tuple[Any, ...]:
            cli.run_gate(
                diff_path=str(tmp_path / missing),
                static_paths=(),
                report_path=str(tmp_path / f"r-{missing}.json"),
                now=FIXED_NOW,
                stdout=False,
            )
            document = json.loads((tmp_path / f"r-{missing}.json").read_text(encoding="utf-8"))
            entry = document["stage_results"][0]
            return (entry["runtime_config_digest"], tuple(entry["evidence_hashes"]))

        first = error_identity("one-missing.diff")
        second = error_identity("two-missing.diff")
        repeat = error_identity("one-missing.diff")
        assert first != second
        assert first == repeat


# --- note F: stdout trace -----------------------------------------------------------


class TestNoteFStdoutTrace:
    """stdout carries only the contracted payload; diagnostics go to stderr."""

    def test_argument_error_writes_stderr_only(self, capsys: Any) -> None:
        with pytest.raises(SystemExit) as excinfo:
            cli.parse_arguments(["--diff", "d.txt", "--static", "bogus=f.json"])
        assert excinfo.value.code == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err.startswith("gate: error:")

    def test_stage_error_path_keeps_stdout_contracted(self, tmp_path: Any, capsys: Any) -> None:
        outcome = cli.run_gate(
            diff_path=str(tmp_path / "missing.diff"),
            static_paths=(),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=True,
        )
        assert outcome == 2
        captured = capsys.readouterr()
        lines = captured.out.splitlines()
        assert lines[0] == "gate: decision=needs_human"
        assert any("outcome=error" in line for line in lines[1:])
        assert captured.err == ""

    def test_block_run_stdout_is_exactly_the_reported_trace(
        self, tmp_path: Any, capsys: Any
    ) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff(".github/workflows/ci.yml")),
            static_paths=(),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=True,
        )
        assert outcome == 1
        captured = capsys.readouterr()
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        trace = list(document["verdict"]["decision_trace"])
        # Round-11 (review note I1): the channel ends with the report's bound
        # evidence digest — the printed verdict is pinnable to its
        # evidence; the trace lines themselves are unchanged.
        assert captured.out == (
            "gate: decision=block\n"
            + "".join(f"{line}\n" for line in trace)
            + f"gate: evidence_digest={document['evidence_digest']}\n"
        )
        assert captured.err == ""

    def test_report_write_failure_keeps_stdout_empty_even_with_the_flag(
        self, tmp_path: Any, capsys: Any
    ) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path),  # a directory: the write must fail
            now=FIXED_NOW,
            stdout=True,
        )
        assert outcome == 2
        captured = capsys.readouterr()
        # Round-5 (B2): --stdout promises the decision and trace, so they
        # print BEFORE the write — a failed write (exit 2, stderr) must
        # not silently suppress them.
        assert "gate: decision=" in captured.out
        assert "cannot write report" in captured.err


# --- note G: evidence binding CLI wiring --------------------------------------------


class TestNoteGEvidenceBindingCliWiring:
    """The CLI binds the evidence digest into the verdict it renders."""

    def test_run_gate_binds_the_evidence_digest_of_its_own_inputs(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        captured: dict[str, Any] = {}

        def spy(
            stage_results: Any,
            required_stages: Any = (),
            findings_by_stage: Any = None,
            **kwargs: Any,
        ) -> verdict.Verdict:
            captured["stage_results"] = stage_results
            captured["required_stages"] = required_stages
            captured["findings_by_stage"] = findings_by_stage
            captured["kwargs"] = kwargs
            return verdict.render_verdict(
                stage_results, required_stages, findings_by_stage, **kwargs
            )

        monkeypatch.setattr(cli, "render_verdict", spy)
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 0
        expected = verdict_evidence_digest(
            captured["stage_results"],
            captured["required_stages"],
            captured["findings_by_stage"],
            integrity_events=captured["kwargs"]["integrity_events"],
        )
        assert captured["kwargs"].get("bound_evidence_digest") == expected

    def test_tampered_evidence_fails_closed_with_no_report(
        self, tmp_path: Any, monkeypatch: Any, capsys: Any
    ) -> None:
        def tamper(
            stage_results: Any,
            required_stages: Any = (),
            findings_by_stage: Any = None,
            **kwargs: Any,
        ) -> verdict.Verdict:
            bundle: dict[str, tuple[Finding, ...]] = findings_by_stage
            bundle[GHOST] = (finding("critical"),)
            return verdict.render_verdict(stage_results, required_stages, bundle, **kwargs)

        monkeypatch.setattr(cli, "render_verdict", tamper)
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "gate: error:" in captured.err
        assert not (tmp_path / "report.json").exists()

    def test_missing_diff_evidence_fails_closed_with_a_report(
        self, tmp_path: Any, capsys: Any
    ) -> None:
        outcome = cli.run_gate(
            diff_path=str(tmp_path / "missing.diff"),
            static_paths=(),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 2
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "needs_human"
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == ""
