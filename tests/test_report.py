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
import os
import stat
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
    """Return a valid info finding event.

    Round-3 review hardening: a hard or soft event makes a ``pass``
    verdict over it a lie the report refuses to carry, so the structural
    filler events here are ``info`` citations (cited, non-blocking — a
    pass verdict over them is legitimate); tests that need a
    decision-driving event pass ``event_class`` explicitly.
    """
    data: dict[str, Any] = {
        "event_class": "info",
        "kind": "finding",
        "evidence_hash": HEX64,
    }
    data.update(overrides)
    return IntegrityEvent(**data)


def make_verdict(
    stage_results: Any = None,
    findings_by_stage: Any = None,
    integrity_events: Any = (),
) -> Verdict:
    """Return a rendered verdict over the evidence the report will carry."""
    stages = list(stage_results) if stage_results is not None else [make_stage_result()]
    return render_verdict(
        stages, ("diff_guard",), findings_by_stage, integrity_events=integrity_events
    )


class TestRunReportModel:
    def test_module_exists_and_exports(self) -> None:
        assert report.RunReport is not None
        assert report.build_report is not None
        assert report.dump_report is not None
        assert report.report_json is not None

    def test_run_report_is_frozen_strict_extra_forbid(self) -> None:
        run = report.RunReport(
            required_stages=("diff_guard",),
            schema_version=report.SCHEMA_VERSION,
            run_id=UTC_RUN_ID,
            verdict=make_verdict(
                stage_results=(make_stage_result(),),
                findings_by_stage={"diff_guard": (make_finding(),)},
                integrity_events=(make_event(),),
            ),
            stage_results=(make_stage_result(),),
            findings_by_stage={"diff_guard": (make_finding(),)},
            integrity_events=(make_event(),),
        )
        with pytest.raises(ValidationError):
            run.run_id = "2026-12-19T13:00:00+00:00"  # type: ignore[misc]
        with pytest.raises(ValidationError):
            report.RunReport(
                required_stages=("diff_guard",),
                schema_version=report.SCHEMA_VERSION,
                run_id=UTC_RUN_ID,
                verdict=make_verdict(
                    stage_results=(make_stage_result(),),
                    findings_by_stage={"diff_guard": (make_finding(),)},
                    integrity_events=(make_event(),),
                ),
                stage_results=(make_stage_result(),),
                findings_by_stage={"diff_guard": (make_finding(),)},
                integrity_events=(make_event(),),
                extra_field="no",  # type: ignore[call-overload]
            )

    def test_schema_version_is_pinned_literal(self) -> None:
        assert report.SCHEMA_VERSION == "gate-report/3"

    def test_run_report_rejects_non_stage_result_entries(self) -> None:
        with pytest.raises(TypeError):
            report.RunReport(
                required_stages=("diff_guard",),
                schema_version=report.SCHEMA_VERSION,
                run_id=UTC_RUN_ID,
                verdict=make_verdict(
                    stage_results=("diff_guard",), findings_by_stage={}, integrity_events=()
                ),
                stage_results=("diff_guard",),  # type: ignore[list-item]
                findings_by_stage={},
                integrity_events=(),
            )

    def test_run_report_rejects_non_finding_entries(self) -> None:
        with pytest.raises(TypeError):
            report.RunReport(
                required_stages=("diff_guard",),
                schema_version=report.SCHEMA_VERSION,
                run_id=UTC_RUN_ID,
                verdict=make_verdict(
                    stage_results=(), findings_by_stage={"diff_guard": ("x",)}, integrity_events=()
                ),
                stage_results=(),
                findings_by_stage={"diff_guard": ("x",)},  # type: ignore[dict-item]
                integrity_events=(),
            )

    def test_run_report_rejects_non_integrity_events(self) -> None:
        with pytest.raises(TypeError):
            report.RunReport(
                required_stages=("diff_guard",),
                schema_version=report.SCHEMA_VERSION,
                run_id=UTC_RUN_ID,
                verdict=make_verdict(
                    stage_results=(), findings_by_stage={}, integrity_events=("x",)
                ),
                stage_results=(),
                findings_by_stage={},
                integrity_events=("x",),  # type: ignore[list-item]
            )

    def test_run_report_rejects_findings_for_unknown_stages(self) -> None:
        with pytest.raises(ValidationError):
            report.RunReport(
                required_stages=("diff_guard",),
                schema_version=report.SCHEMA_VERSION,
                run_id=UTC_RUN_ID,
                verdict=make_verdict(
                    stage_results=(make_stage_result(),),
                    findings_by_stage={"ghost": ()},
                    integrity_events=(),
                ),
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
            required_stages=("diff_guard",),
            run_id=UTC_RUN_ID,
            verdict=make_verdict(
                [stage], findings_by_stage={"diff_guard": [finding]}, integrity_events=[event]
            ),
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
            required_stages=("diff_guard",),
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage], findings_by_stage=None, integrity_events=None),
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
                required_stages=("diff_guard",),
                run_id=UTC_RUN_ID,
                verdict=make_verdict([stage], findings_by_stage={"ghost": []}, integrity_events=[]),
                stage_results=[stage],
                findings_by_stage={"ghost": []},
                integrity_events=[],
            )

    def test_build_report_rejects_str_findings_containers(self) -> None:
        stage = make_stage_result()
        with pytest.raises(TypeError):
            report.build_report(
                required_stages=("diff_guard",),
                run_id=UTC_RUN_ID,
                verdict=make_verdict(
                    [stage], findings_by_stage={"diff_guard": "no"}, integrity_events=[]
                ),
                stage_results=[stage],
                findings_by_stage={"diff_guard": "no"},  # type: ignore[dict-item]
                integrity_events=[],
            )

    def test_build_report_rejects_str_stage_results(self) -> None:
        with pytest.raises(TypeError):
            report.build_report(
                required_stages=("diff_guard",),
                run_id=UTC_RUN_ID,
                verdict=make_verdict(
                    [make_stage_result()], findings_by_stage=None, integrity_events=None
                ),
                stage_results="diff_guard",  # type: ignore[arg-type]
                findings_by_stage=None,
                integrity_events=None,
            )


class TestReportJson:
    def test_report_json_round_trips(self) -> None:
        stage = make_stage_result()
        finding = make_finding()
        run = report.build_report(
            required_stages=("diff_guard",),
            run_id=UTC_RUN_ID,
            verdict=make_verdict(
                [stage],
                findings_by_stage={"diff_guard": [finding]},
                integrity_events=[make_event()],
            ),
            stage_results=[stage],
            findings_by_stage={"diff_guard": [finding]},
            integrity_events=[make_event()],
        )
        text = report.report_json(run)
        parsed = json.loads(text)
        assert parsed["schema_version"] == "gate-report/3"
        assert parsed["run_id"] == UTC_RUN_ID
        assert parsed["verdict"]["decision"] == "pass"
        assert parsed["verdict"]["summary"]["total_stages"] == 1
        assert parsed["stage_results"][0]["stage"] == "diff_guard"
        assert parsed["findings_by_stage"]["diff_guard"][0]["rule_id"] == "RUF-F401"
        assert parsed["integrity_events"][0]["kind"] == "finding"

    def test_report_json_is_deterministic(self) -> None:
        stage = make_stage_result()
        run = report.build_report(
            required_stages=("diff_guard",),
            run_id=UTC_RUN_ID,
            verdict=make_verdict(
                [stage],
                findings_by_stage={"diff_guard": [make_finding()]},
                integrity_events=[make_event()],
            ),
            stage_results=[stage],
            findings_by_stage={"diff_guard": [make_finding()]},
            integrity_events=[make_event()],
        )
        assert report.report_json(run) == report.report_json(run)

    def test_report_json_is_compact_sorted(self) -> None:
        stage = make_stage_result()
        run = report.build_report(
            required_stages=("diff_guard",),
            run_id=UTC_RUN_ID,
            verdict=make_verdict(
                [stage],
                findings_by_stage={"diff_guard": [make_finding()]},
                integrity_events=[make_event()],
            ),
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
            required_stages=("diff_guard",),
            run_id=UTC_RUN_ID,
            verdict=make_verdict(
                [stage],
                findings_by_stage={"diff_guard": [make_finding()]},
                integrity_events=[make_event()],
            ),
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
            required_stages=("diff_guard",),
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage], findings_by_stage=None, integrity_events=None),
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
            required_stages=("diff_guard",),
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage], findings_by_stage=None, integrity_events=None),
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
            required_stages=("diff_guard",),
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage], findings_by_stage={"diff_guard": (finding,)}),
            stage_results=[stage],
            findings_by_stage=mapping,
            integrity_events=None,
        )
        # The verdict renders the CLEAN bundle the snapshot will freeze;
        # the EVIL mapping goes only to build_report, whose one-pass
        # snapshot discipline is what this test targets.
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
            required_stages=("diff_guard",),
            run_id=UTC_RUN_ID,
            verdict=make_verdict(
                [stage],
                findings_by_stage={"diff_guard": [make_finding()]},
                integrity_events=[make_event()],
            ),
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
            required_stages=("diff_guard",),
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage], findings_by_stage=None, integrity_events=None),
            stage_results=[stage],
            findings_by_stage=None,
            integrity_events=None,
        )
        text = report.report_json(run)
        assert '"started":"2026-12-19T12:00:00Z"' in text
        assert '"ended":"2026-12-19T12:00:00Z"' in text


# --- Session 5 round-2 review fixes (Claude + DeepSeek notes; written first) --


class TestRound2ReadOnlyFindingsExposure:
    """Review fix (round 2, note 3): the report findings mapping is read-only.

    ``RunReport.findings_by_stage`` was a plain ``dict``: mutating it
    after the build (adding a ghost stage, say) changed the serialised
    report and bypassed the orphan-attribution invariant. The built
    report must expose an immutable mapping.
    """

    @staticmethod
    def _run() -> report.RunReport:
        stage = make_stage_result()
        return report.build_report(
            required_stages=("diff_guard",),
            run_id=UTC_RUN_ID,
            verdict=make_verdict(
                [stage],
                findings_by_stage={"diff_guard": [make_finding()]},
                integrity_events=[make_event()],
            ),
            stage_results=[stage],
            findings_by_stage={"diff_guard": [make_finding()]},
            integrity_events=[make_event()],
        )

    def test_findings_mapping_rejects_mutation(self) -> None:
        run = self._run()
        with pytest.raises(TypeError):
            run.findings_by_stage["ghost"] = ()  # type: ignore[index]
        with pytest.raises(TypeError):
            run.findings_by_stage.pop("diff_guard")  # type: ignore[misc]

    def test_mutation_attempt_cannot_change_the_serialised_report(self) -> None:
        run = self._run()
        before = report.report_json(run)
        with pytest.raises(TypeError):
            run.findings_by_stage["ghost"] = ()  # type: ignore[index]
        assert report.report_json(run) == before

    def test_findings_mapping_still_reads_like_a_plain_dict(self) -> None:
        run = self._run()
        assert run.findings_by_stage == {"diff_guard": (make_finding(),)}
        assert dict(run.findings_by_stage) == run.findings_by_stage


class TestRound2AtomicDumpReport:
    """Review fix (round 2, note 9): atomic, mode-pinned, hardlink-safe writes.

    ``dump_report`` opened the target with ``O_TRUNC``: a failed rewrite
    destroyed the previous report mid-write, the mode was umask-dependent,
    and a hardlinked target was clobbered through the shared inode. The
    write must go through a temporary file + atomic rename, with an
    explicit private file mode, leaving the prior report intact on
    failure and never writing through links.
    """

    @staticmethod
    def _run(run_id: str = "2026-12-19T12:00:00+00:00") -> report.RunReport:
        stage = make_stage_result()
        return report.build_report(
            required_stages=("diff_guard",),
            run_id=run_id,
            verdict=make_verdict([stage], findings_by_stage=None, integrity_events=None),
            stage_results=[stage],
            findings_by_stage=None,
            integrity_events=None,
        )

    def test_report_file_mode_is_private_regardless_of_umask(self, tmp_path: Any) -> None:
        for umask in (0o000, 0o077):
            target = tmp_path / f"mode-{umask:o}.json"
            old_umask = os.umask(umask)
            try:
                report.dump_report(self._run(), target)
            finally:
                os.umask(old_umask)
            assert stat.S_IMODE(os.stat(target).st_mode) == 0o600, f"umask {umask:o}"

    def test_failed_rename_leaves_prior_report_intact_and_no_litter(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        target = tmp_path / "report.json"
        report.dump_report(self._run("first-run"), target)
        before = target.read_text(encoding="utf-8")

        def boom(*args: Any, **kwargs: Any) -> None:
            raise OSError("simulated failure before the rename")

        monkeypatch.setattr(report.os, "replace", boom)
        with pytest.raises(OSError):
            report.dump_report(self._run("second-run"), target)
        monkeypatch.undo()
        assert target.read_text(encoding="utf-8") == before
        assert [entry.name for entry in tmp_path.iterdir()] == ["report.json"]

    def test_hardlinked_report_target_is_never_clobbered(self, tmp_path: Any) -> None:
        outside = tmp_path / "outside.json"
        outside.write_text("outside evidence", encoding="utf-8")
        target = tmp_path / "report.json"
        os.link(outside, target)
        report.dump_report(self._run(), target)
        assert outside.read_text(encoding="utf-8") == "outside evidence"
        assert target.read_text(encoding="utf-8") != "outside evidence"


class TestRound2DumpReportPathPolicy:
    """Review fixes (round 2, notes 19 and 7): parent components and NUL.

    The ``..`` and final-component checks miss a symlinked PARENT
    directory, which redirects the write outside the caller's output
    area just as effectively. Every parent component must be checked,
    and a NUL byte in the target must fail as a controlled ``ValueError``
    (pinned; it already failed closed through the OS layer).
    """

    @staticmethod
    def _run() -> report.RunReport:
        stage = make_stage_result()
        return report.build_report(
            required_stages=("diff_guard",),
            run_id=UTC_RUN_ID,
            verdict=make_verdict([stage], findings_by_stage=None, integrity_events=None),
            stage_results=[stage],
            findings_by_stage=None,
            integrity_events=None,
        )

    def test_nul_byte_in_target_is_rejected_controlled(self, tmp_path: Any) -> None:
        with pytest.raises(ValueError):
            report.dump_report(self._run(), tmp_path / "bad\x00name.json")

    def test_symlinked_parent_directory_is_rejected(self, tmp_path: Any) -> None:
        real = tmp_path / "real"
        real.mkdir()
        victim = real / "victim.txt"
        victim.write_text("do not touch", encoding="utf-8")
        link = tmp_path / "link"
        link.symlink_to(real)
        with pytest.raises(ValueError):
            report.dump_report(self._run(), link / "report.json")
        assert victim.read_text(encoding="utf-8") == "do not touch"
        assert not (real / "report.json").exists()


class TestRound2ReportJsonReload:
    """Review fix (round 2, note 12): report JSON round-trips losslessly.

    ``RunReport.model_validate_json`` rejected its own serialised form
    (the contract-type validator refused JSON objects), so a written
    report could never be reloaded, let alone validated. The reload must
    be lossless (byte-identical canonical re-serialisation) and tampered
    or invalid JSON must be rejected in a controlled way, with no silent
    coercion (strict mode).
    """

    @staticmethod
    def _full_run() -> report.RunReport:
        stage = make_stage_result(started=AWARE_NOW, ended=AWARE_NOW)
        return report.build_report(
            required_stages=("diff_guard",),
            run_id="2026-12-19T12:00:00Z",
            verdict=make_verdict(
                [stage],
                findings_by_stage={"diff_guard": [make_finding()]},
                integrity_events=[make_event()],
            ),
            stage_results=[stage],
            findings_by_stage={"diff_guard": [make_finding()]},
            integrity_events=[make_event()],
        )

    @staticmethod
    def _tampered(run: report.RunReport, mutate: Any) -> str:
        document = json.loads(report.report_json(run))
        mutate(document)
        return json.dumps(document, sort_keys=True, separators=(",", ":"))

    def test_report_json_round_trips_losslessly(self) -> None:
        run = self._full_run()
        text = report.report_json(run)
        reloaded = report.RunReport.model_validate_json(text)
        assert reloaded == run
        assert report.report_json(reloaded) == text

    def test_reloaded_findings_are_still_read_only(self) -> None:
        reloaded = report.RunReport.model_validate_json(report.report_json(self._full_run()))
        with pytest.raises(TypeError):
            reloaded.findings_by_stage["ghost"] = ()  # type: ignore[index]

    def test_garbage_json_is_rejected_controlled(self) -> None:
        with pytest.raises(ValidationError):
            report.RunReport.model_validate_json("{not json")

    def test_wrong_typed_value_is_rejected_without_coercion(self) -> None:
        def mutate(document: Any) -> None:
            document["verdict"]["summary"]["total_stages"] = "1"

        with pytest.raises(ValidationError):
            report.RunReport.model_validate_json(self._tampered(self._full_run(), mutate))

    def test_extra_field_is_rejected(self) -> None:
        def mutate(document: Any) -> None:
            document["surprise"] = 1

        with pytest.raises(ValidationError):
            report.RunReport.model_validate_json(self._tampered(self._full_run(), mutate))

    def test_missing_required_field_is_rejected(self) -> None:
        def mutate(document: Any) -> None:
            del document["run_id"]

        with pytest.raises(ValidationError):
            report.RunReport.model_validate_json(self._tampered(self._full_run(), mutate))

    def test_orphan_findings_in_json_are_rejected(self) -> None:
        def mutate(document: Any) -> None:
            document["findings_by_stage"]["ghost"] = []

        with pytest.raises(ValidationError):
            report.RunReport.model_validate_json(self._tampered(self._full_run(), mutate))

    def test_wrong_schema_version_is_rejected(self) -> None:
        # Round-7 (note 6) alignment: a foreign schema label is the
        # clear legacy-schema ValueError naming the current schema and
        # the rebuild path, not pydantic's ValidationError.
        def mutate(document: Any) -> None:
            document["schema_version"] = "gate-report/1"

        with pytest.raises(ValueError, match="gate-report/3"):
            report.RunReport.model_validate_json(self._tampered(self._full_run(), mutate))

    def test_tampered_stage_name_breaking_attribution_is_rejected(self) -> None:
        def mutate(document: Any) -> None:
            document["stage_results"][0]["stage"] = "renamed"

        with pytest.raises(ValidationError):
            report.RunReport.model_validate_json(self._tampered(self._full_run(), mutate))
