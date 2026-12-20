"""Tests for the M0 Session 5 report writer.

Written BEFORE the implementation (test-first rule in AGENTS.md): the
first run of this suite is red (missing module ``gate_core.report``),
then green after ``src/gate_core/report.py`` is implemented.

Session 5 scope (CLI/report): a frozen ``RunReport`` model carrying the
full evidence of one Gate run — the verdict, per-stage results, per-stage
findings, integrity events, digests and a UTC run id — plus a
deterministic JSON serialisation (``build_report`` / ``dump_report`` /
``report_json``). No network, no LLM, no filesystem writes (the CLI
layer owns the file); pure data + ``str`` in, data/``str`` out.

Extended in the Session 5 consolidated review round (Claude 10 +
DeepSeek 13 + adversarial 6): 7 new tests written BEFORE the fixes
(red first). New coverage: ``dump_report`` refusing a symlinked target
(the write must not follow a link that escapes the caller's output
area), ``build_report`` snapshotting the findings mapping before
iterating (a mapping mutated mid-iteration can neither raise nor
corrupt attribution), ``model_copy`` validated exactly like ``__init__``
on the report models (pydantic's default copies bypass validation and
let invalid state into a built report), and the UTC timestamp format
in the serialised report pinned (``Z`` suffix, aware-only).

Run: ``uv run pytest``
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from gate_core import report
from gate_core.contracts import Finding, IntegrityEvent, StageResult
from gate_core.verdict import Verdict, render_verdict

HEX64: str = "b" * 64
DIGEST: str = f"sha256:{HEX64}"
UTC_RUN_ID: str = "2026-12-19T12:00:00+00:00"
AWARE_NOW: datetime = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)


def make_stage_result(**overrides: Any) -> StageResult:
    """Return a valid passed required StageResult named 'diff_guard'."""
    data: dict[str, Any] = {
        "stage": "diff_guard",
        "required": True,
        "outcome": "passed",
        "stage_config_digest": DIGEST,
        "runtime_config_digest": DIGEST,
        "evidence_hashes": (HEX64,),
    }
    data.update(overrides)
    return StageResult(**data)


def make_finding(**overrides: Any) -> Finding:
    """Return a valid low-severity Finding on src/main.py line 10."""
    data: dict[str, Any] = {
        "fingerprint": "RUF-F401:src/main.py:10",
        "severity": "low",
        "status": "new",
        "rule_id": "RUF-F401",
        "path": "src/main.py",
        "line": 10,
        "message": "unused import",
    }
    data.update(overrides)
    return Finding(**data)


def make_event(**overrides: Any) -> IntegrityEvent:
    """Return a valid hard finding event."""
    data: dict[str, Any] = {
        "event_class": "hard",
        "kind": "finding",
        "evidence_hash": HEX64,
    }
    data.update(overrides)
    return IntegrityEvent(**data)


def make_verdict(stage_results: list[StageResult] | None = None) -> Verdict:
    """Return a rendered verdict over one passed stage (default)."""
    stages = stage_results if stage_results is not None else [make_stage_result()]
    return render_verdict(stages, ("diff_guard",))


class TestRunReportModel:
    def test_module_exists_and_exports(self) -> None:
        assert report.RunReport is not None
        assert report.build_report is not None
        assert report.dump_report is not None
        assert report.report_json is not None

    def test_run_report_is_frozen_strict_extra_forbid(self) -> None:
        run = report.RunReport(
            schema_version=report.SCHEMA_VERSION,
            run_id=UTC_RUN_ID,
            verdict=make_verdict(),
            stage_results=(make_stage_result(),),
            findings_by_stage={"diff_guard": (make_finding(),)},
            integrity_events=(make_event(),),
        )
        with pytest.raises(ValidationError):
            run.run_id = "2026-12-19T13:00:00+00:00"  # type: ignore[misc]
        with pytest.raises(ValidationError):
            report.RunReport(
                schema_version=report.SCHEMA_VERSION,
                run_id=UTC_RUN_ID,
                verdict=make_verdict(),
                stage_results=(make_stage_result(),),
                findings_by_stage={"diff_guard": (make_finding(),)},
                integrity_events=(make_event(),),
                extra_field="no",  # type: ignore[call-overload]
            )

    def test_schema_version_is_pinned_literal(self) -> None:
        assert report.SCHEMA_VERSION == "gate-report/1"

    def test_run_report_rejects_non_stage_result_entries(self) -> None:
        with pytest.raises(TypeError):
            report.RunReport(
                schema_version=report.SCHEMA_VERSION,
                run_id=UTC_RUN_ID,
                verdict=make_verdict(),
                stage_results=("diff_guard",),  # type: ignore[list-item]
                findings_by_stage={},
                integrity_events=(),
            )

    def test_run_report_rejects_non_finding_entries(self) -> None:
        with pytest.raises(TypeError):
            report.RunReport(
                schema_version=report.SCHEMA_VERSION,
                run_id=UTC_RUN_ID,
                verdict=make_verdict(),
                stage_results=(),
                findings_by_stage={"diff_guard": ("x",)},  # type: ignore[dict-item]
                integrity_events=(),
            )

    def test_run_report_rejects_non_integrity_events(self) -> None:
        with pytest.raises(TypeError):
            report.RunReport(
                schema_version=report.SCHEMA_VERSION,
                run_id=UTC_RUN_ID,
                verdict=make_verdict(),
                stage_results=(),
                findings_by_stage={},
                integrity_events=("x",),  # type: ignore[list-item]
            )

    def test_run_report_rejects_findings_for_unknown_stages(self) -> None:
        with pytest.raises(ValidationError):
            report.RunReport(
                schema_version=report.SCHEMA_VERSION,
                run_id=UTC_RUN_ID,
                verdict=make_verdict(),
                stage_results=(make_stage_result(),),
                findings_by_stage={"ghost": ()},
                integrity_events=(),
            )


class TestBuildReport:
    def test_build_report_assembles_contract_evidence(self) -> None:
        stage = make_stage_result()
        finding = make_finding()
        event = make_event()
        run = report.build_report(
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage]),
            stage_results=[stage],
            findings_by_stage={"diff_guard": [finding]},
            integrity_events=[event],
        )
        assert run.run_id == UTC_RUN_ID
        assert run.schema_version == report.SCHEMA_VERSION
        assert run.verdict.decision == "pass"
        assert run.stage_results == (stage,)
        assert run.findings_by_stage == {"diff_guard": (finding,)}
        assert run.integrity_events == (event,)

    def test_build_report_snapshots_iterables_once(self) -> None:
        stage = make_stage_result()
        consumed: list[int] = []

        def one_shot() -> Any:
            consumed.append(1)
            yield stage

        run = report.build_report(
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage]),
            stage_results=one_shot(),
            findings_by_stage=None,
            integrity_events=None,
        )
        assert consumed == [1]
        assert run.stage_results == (stage,)
        assert run.findings_by_stage == {}
        assert run.integrity_events == ()

    def test_build_report_rejects_findings_for_unknown_stages(self) -> None:
        stage = make_stage_result()
        with pytest.raises(ValueError):
            report.build_report(
                run_id=UTC_RUN_ID,
                verdict=make_verdict([stage]),
                stage_results=[stage],
                findings_by_stage={"ghost": []},
                integrity_events=[],
            )

    def test_build_report_rejects_str_findings_containers(self) -> None:
        stage = make_stage_result()
        with pytest.raises(TypeError):
            report.build_report(
                run_id=UTC_RUN_ID,
                verdict=make_verdict([stage]),
                stage_results=[stage],
                findings_by_stage={"diff_guard": "no"},  # type: ignore[dict-item]
                integrity_events=[],
            )

    def test_build_report_rejects_str_stage_results(self) -> None:
        with pytest.raises(TypeError):
            report.build_report(
                run_id=UTC_RUN_ID,
                verdict=make_verdict([make_stage_result()]),
                stage_results="diff_guard",  # type: ignore[arg-type]
                findings_by_stage=None,
                integrity_events=None,
            )


class TestReportJson:
    def test_report_json_round_trips(self) -> None:
        stage = make_stage_result()
        finding = make_finding()
        run = report.build_report(
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage]),
            stage_results=[stage],
            findings_by_stage={"diff_guard": [finding]},
            integrity_events=[make_event()],
        )
        text = report.report_json(run)
        parsed = json.loads(text)
        assert parsed["schema_version"] == "gate-report/1"
        assert parsed["run_id"] == UTC_RUN_ID
        assert parsed["verdict"]["decision"] == "pass"
        assert parsed["verdict"]["summary"]["total_stages"] == 1
        assert parsed["stage_results"][0]["stage"] == "diff_guard"
        assert parsed["findings_by_stage"]["diff_guard"][0]["rule_id"] == "RUF-F401"
        assert parsed["integrity_events"][0]["kind"] == "finding"

    def test_report_json_is_deterministic(self) -> None:
        stage = make_stage_result()
        run = report.build_report(
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage]),
            stage_results=[stage],
            findings_by_stage={"diff_guard": [make_finding()]},
            integrity_events=[make_event()],
        )
        assert report.report_json(run) == report.report_json(run)

    def test_report_json_is_compact_sorted(self) -> None:
        stage = make_stage_result()
        run = report.build_report(
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage]),
            stage_results=[stage],
            findings_by_stage={"diff_guard": [make_finding()]},
            integrity_events=[make_event()],
        )
        text = report.report_json(run)
        assert text == json.dumps(json.loads(text), sort_keys=True, separators=(",", ":"))

    def test_report_json_rejects_wrong_object(self) -> None:
        with pytest.raises(TypeError):
            report.report_json("not a report")  # type: ignore[arg-type]


class TestDumpReport:
    def test_dump_report_writes_file_and_returns_path(self, tmp_path: Any) -> None:
        stage = make_stage_result()
        run = report.build_report(
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage]),
            stage_results=[stage],
            findings_by_stage={"diff_guard": [make_finding()]},
            integrity_events=[make_event()],
        )
        target = tmp_path / "report.json"
        written = report.dump_report(run, target)
        assert written == target
        assert target.exists()
        assert json.loads(target.read_text(encoding="utf-8")) == json.loads(report.report_json(run))

    def test_dump_report_refuses_parent_traversal(self, tmp_path: Any) -> None:
        stage = make_stage_result()
        run = report.build_report(
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage]),
            stage_results=[stage],
            findings_by_stage=None,
            integrity_events=None,
        )
        with pytest.raises(ValueError):
            report.dump_report(run, tmp_path / "out" / ".." / "escape.json")


class TestDumpReportHardening:
    """Review fix: the write never follows a symlinked final target.

    A ``gate-report.json`` swapped for a symlink would otherwise write
    the report wherever the link points (a classic escape of the
    caller's output area). The write must fail closed and the victim
    file must be untouched.
    """

    def test_dump_report_refuses_symlink_target(self, tmp_path: Any) -> None:
        stage = make_stage_result()
        run = report.build_report(
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage]),
            stage_results=[stage],
            findings_by_stage=None,
            integrity_events=None,
        )
        victim = tmp_path / "victim.txt"
        victim.write_text("do not clobber", encoding="utf-8")
        link = tmp_path / "link.json"
        link.symlink_to(victim)
        with pytest.raises(ValueError):
            report.dump_report(run, link)
        assert victim.read_text(encoding="utf-8") == "do not clobber"


class TestBuildReportSnapshotRobustness:
    """Review fix: the findings mapping is snapshotted before iteration.

    ``build_report`` used to iterate ``findings_by_stage.items()``
    directly, so a value whose iteration mutated the mapping raised an
    uncontrolled ``RuntimeError``. The snapshot list is taken first, so
    the report is built from exactly the data that existed at snapshot
    time and later mutation can neither crash nor corrupt attribution.
    """

    def test_mapping_mutated_during_iteration_cannot_corrupt_the_report(self) -> None:
        stage = make_stage_result()
        finding = make_finding()
        mapping: dict[str, Any] = {}

        class EvilIterable:
            """Yields the finding, inserting a stray mapping key mid-iteration."""

            def __iter__(self) -> Any:
                mapping["ghost"] = ()
                yield finding

        mapping["diff_guard"] = EvilIterable()
        run = report.build_report(
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage]),
            stage_results=[stage],
            findings_by_stage=mapping,
            integrity_events=None,
        )
        assert run.findings_by_stage == {"diff_guard": (finding,)}


class TestModelCopyHardening:
    """Review fix: ``model_copy`` validates exactly like ``__init__``.

    pydantic's default ``model_copy`` writes ``update`` fields without
    any validation, letting an empty ``run_id`` or an unknown field into
    a frozen, already-validated report. The override rebuilds through
    the constructor.
    """

    @staticmethod
    def _run() -> report.RunReport:
        stage = make_stage_result()
        return report.build_report(
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage]),
            stage_results=[stage],
            findings_by_stage={"diff_guard": [make_finding()]},
            integrity_events=[make_event()],
        )

    def test_model_copy_update_is_validated(self) -> None:
        run = self._run()
        with pytest.raises(ValidationError):
            run.model_copy(update={"run_id": ""})
        with pytest.raises(ValidationError):
            run.model_copy(update={"surprise": 1})  # type: ignore[dict-item]

    def test_model_copy_valid_update_round_trips(self) -> None:
        run = self._run()
        clone = run.model_copy(update={"run_id": "2026-12-20T00:00:00Z"})
        assert clone.run_id == "2026-12-20T00:00:00Z"
        assert clone.stage_results == run.stage_results
        assert clone.findings_by_stage == run.findings_by_stage

    def test_model_copy_without_update_returns_valid_value(self) -> None:
        run = self._run()
        assert run.model_copy() == run

    def test_model_copy_deep_is_independent_of_nested_mutables(self) -> None:
        run = self._run()
        deep = run.model_copy(deep=True)
        assert deep == run
        assert deep.verdict is not run.verdict
        assert deep.verdict.summary.stages_by_outcome is not run.verdict.summary.stages_by_outcome


class TestReportJsonTimestamps:
    """Review pin: report timestamps are aware UTC with a ``Z`` suffix.

    ``StageResult.started``/``ended`` are ``AwareDatetime`` fields; the
    serialised report must carry the canonical UTC ``Z`` form so the
    report is comparable across machines and timezone settings.
    """

    def test_aware_utc_datetimes_serialise_with_z_suffix(self) -> None:
        stage = make_stage_result(started=AWARE_NOW, ended=AWARE_NOW)
        run = report.build_report(
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage]),
            stage_results=[stage],
            findings_by_stage=None,
            integrity_events=None,
        )
        text = report.report_json(run)
        assert '"started":"2026-12-19T12:00:00Z"' in text
        assert '"ended":"2026-12-19T12:00:00Z"' in text
