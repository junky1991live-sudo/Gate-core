"""Session 5 round-5 consolidated review hardening (tests written first).

This file maps onto the round-5 consolidated review notes (DeepSeek /
Antigravity / Claude, 2026-12-23) on the head
``eb8c8af502db244256bb49ad3be4cb46ad4e2f03`` (1034 tests green, the five
gates clean at the baseline, reproduced locally before this suite was
written). Every genuinely new expectation below is verified RED against
that starting head BEFORE the fixes land; tests that pin already-correct
behaviour are labelled "(pin)". Existing tests that pinned superseded
behaviour are aligned in the same commits as the fixes, each justified
note-by-note in the round-5 disposition table (delivered with the
round-5 session's final report, a file outside this repository — the
round-6 review note 9 corrected the citation; the round-6 table lives
in NOW.md in this repo).

Note clusters (see the disposition table for the full mapping):

- A. Immutable report/verdict integrity: the read-only wrappers must not
  expose a mutable ``_data`` or allow rebinding (object-level setattr
  included where pure Python allows a guard), and serialisation must
  re-verify the evidence digest and the verdict binding so a tampered
  report can never serialise with a stale digest.
- A. Reload fail-closed: ``model_validate_json`` must reject a missing
  or empty ``evidence_digest`` (never silently recompute it), duplicate
  JSON keys at any depth (forged verdict/severity included), and a
  stale ``gate-report/1`` schema; the verdict must be RE-RENDERED from
  the report's own evidence on reload and compared (decision, trace,
  summary), with the run's required stages STORED in the report.
- A. Verdict binding: ``pass`` must not be accepted over empty,
  duplicate, optional-skipped or not-required-only stages; a needs_human
  or block verdict must not be editable to pass/needs_human; direct
  ``RunReport`` construction must raise the documented ``TypeError`` for
  string findings/stages/events (A5).
- B. CLI and evidence writing: the evidence-digest binding ValueError
  must be contained (never escape ``cli.main``); ``--stdout`` must
  still print the decision/trace when the report write fails and must
  survive a closed pipe (BrokenPipeError); ``--report`` must never
  replace a FIFO or special file (``/dev/null``) with a regular file,
  never overwrite a ``--diff`` input, and reject an empty path; a
  symlinked evidence file (final component included) must map to the
  stage's error outcome, never a redirected read or a hidden pass;
  ``--require-static`` makes the static stage required (absence is
  needs_human, never pass); static low findings are non-blocking in
  decision AND wording (finding events are info citations, duplicates
  are soft human decision points, the stage fails only on hard
  severities); stage timestamps are real and distinct, and the
  error-stage runtime-config digest is config-only (no error text).
- C. Diff Guard: the full suppression inventory (``# NOQA``,
  ``# NoQA: S602``, ``# ruff: noqa[: S602]``, ``# flake8: noqa``,
  ``# ruff: disable[S602]``, ``# bandit: nosec``, ``# mypy:
  ignore-errors``, ``# pyright: basic``, lowercase and spaceless
  variants) is detected as a soft event (visible, needs_human — never
  a hidden pass); the full test-weakening inventory (container and
  aliased pytestmark, skipIf/skipUnless, SkipTest, ``__test__ =
  False``, imported skip, early/valued/comment returns, os._exit,
  collection clearing, duplicate test-function shadowing, multiline
  empty parametrize, moves into ``src/tests``) is detected; assertion
  removal in ``tests/helpers.py``, deletion of ``.test.js`` files and
  edits to golden/snapshot files signal; ``.pytest.toml`` and the
  requirements family classify as tool config, and an added
  ``addopts = ["--collect-only"]`` emits a named weakening signal;
  tab-terminated and mixed-quoted ``---/+++``/header paths parse, so
  deleting a test while adding ``my notes.md`` blocks instead of
  erroring.
- D. Validation edges: ``Finding.path`` rejects non-canonical forms
  (``.``/empty segments, backslash, trailing space, Unicode format
  characters), wire datetimes must match the strict ISO form (no
  compact or space-separated spellings), integrity-event kinds must be
  single clean lines for EVERY event class, and the secret-like
  inventory covers ``id_dsa``/``kubeconfig``/``.envrc``/
  ``credentials``/``.pgpass``/``.kdbx``/``.ovpn``.

Fixture convention (self-gating, review note E2): the literal spellings
of weakening markers and suppression comments are ASSEMBLED from
fragments (``_spell``) so this file's own added lines never match Diff
Guard's marker rules — the detector itself is never weakened; the
indirection is explicit, narrow (this file only) and auditable.

Run: ``uv run pytest``.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest
from pydantic import ValidationError

from gate_core import cli, static_analysis
from gate_core.contracts import Finding, IntegrityEvent, StageResult
from gate_core.diff_guard import classify_path, parse_unified_diff, run_diff_guard
from gate_core.report import SCHEMA_VERSION, RunReport, build_report, dump_report, report_json
from gate_core.verdict import Verdict, VerdictSummary, render_verdict

FIXED_NOW: datetime = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)
HEX64: str = "c" * 64
DIGEST: str = f"sha256:{HEX64}"
UTC_RUN_ID: str = "2026-12-19T12:00:00Z"


def _spell(*parts: str) -> str:
    """Assemble a marker/suppression literal from fragments.

    The gate's own test fixtures must not carry contiguous weakening or
    suppression spellings: this file's ADDED lines are part of the
    branch diff Diff Guard reviews (self-gating), and the honest way to
    keep the detector untouched is to build the fixtures from pieces —
    explicit, narrow (this file only), auditable in review.
    """
    return "".join(parts)


def make_stage_result(**overrides: Any) -> StageResult:
    """A valid passed required StageResult named 'diff_guard'."""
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
    """A valid low-severity Finding on src/main.py line 10."""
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
    """A valid info 'finding' event."""
    data: dict[str, Any] = {
        "event_class": "info",
        "kind": "finding",
        "evidence_hash": HEX64,
    }
    data.update(overrides)
    return IntegrityEvent(**data)


def make_run(stages: Sequence[StageResult] | None = None, **overrides: Any) -> RunReport:
    """An honest report over the given stages (verdict = real render)."""
    stage_list = [make_stage_result()] if stages is None else list(stages)
    required = tuple(sorted({stage.stage for stage in stage_list}))
    data: dict[str, Any] = {
        "required_stages": required,
        "stage_results": stage_list,
        "findings_by_stage": {stage.stage: () for stage in stage_list},
        "integrity_events": (),
    }
    data.update(overrides)
    if "verdict" not in overrides:
        data["verdict"] = render_verdict(
            stage_list,
            required,
            data["findings_by_stage"],
            integrity_events=data["integrity_events"],
        )
    data["run_id"] = UTC_RUN_ID
    return build_report(**data)


def make_modified_diff(path: str, added: Sequence[str], removed: Sequence[str] = ()) -> str:
    """A valid in-place modification diff for ``path``."""
    context = ("keep1", "keep2")
    tail = "keep3"
    old_body = list(context) + list(removed) + [tail]
    new_body = list(context) + list(added) + [tail]
    lines = [
        f"diff --git a/{path} b/{path}",
        f"--- a/{path}",
        f"+++ b/{path}",
        f"@@ -1,{len(old_body)} +1,{len(new_body)} @@",
    ]
    lines += [" " + line for line in context]
    lines += ["-" + line for line in removed]
    lines += ["+" + line for line in added]
    lines += [" " + tail]
    return "\n".join(lines) + "\n"


def make_deleted_diff(path: str, removed: Sequence[str] = ("assert True",)) -> str:
    """A valid deletion diff for ``path``."""
    lines = [
        f"diff --git a/{path} b/{path}",
        "deleted file mode 100644",
        f"--- a/{path}",
        "+++ /dev/null",
        f"@@ -1,{len(removed)} +0,0 @@",
    ]
    lines += ["-" + line for line in removed]
    return "\n".join(lines) + "\n"


def make_added_diff(path: str, added: Sequence[str]) -> str:
    """A valid new-file diff for ``path``."""
    lines = [
        f"diff --git a/{path} b/{path}",
        "new file mode 100644",
        "--- /dev/null",
        f"+++ b/{path}",
        f"@@ -0,0 +1,{len(added)} @@",
    ]
    lines += ["+" + line for line in added]
    return "\n".join(lines) + "\n"


def make_rename_diff(
    old: str, new: str, added: Sequence[str] = (), removed: Sequence[str] = ()
) -> str:
    """A valid rename diff with an optional hunk."""
    lines = [
        f"diff --git a/{old} b/{new}",
        f"rename from {old}",
        f"rename to {new}",
    ]
    body = ["+" + line for line in added] + ["-" + line for line in removed]
    if body:
        lines.append(f"--- a/{old}")
        lines.append(f"+++ b/{new}")
        lines.append(f"@@ -1,{1 + len(removed)} +1,{1 + len(added)} @@")
        lines.append(" context")
        lines += body
    return "\n".join(lines) + "\n"


CLEAN_DIFF: str = make_modified_diff("src/a.py", ("new line",))


def write_file(tmp_path: Path, name: str, text: str) -> str:
    target = tmp_path / name
    target.write_text(text, encoding="utf-8")
    return str(target)


RUFF_CLEAN: str = "[]"
RUFF_ONE_ERROR: str = json.dumps(
    [
        {
            "code": "F401",
            "filename": "src/main.py",
            "location": {"row": 10},
            "message": "unused import",
            "severity": "error",
        }
    ]
)


# ---------------------------------------------------------------------------
# A. Immutable report/verdict integrity (read-only wrappers, serialisation)
# ---------------------------------------------------------------------------


class TestReadOnlyStorage:
    """The exposure wrappers must be immutable at the storage level."""

    def test_findings_mapping_data_is_not_mutable(self) -> None:
        run = make_run()
        mapping = run.findings_by_stage
        with pytest.raises(TypeError):
            mapping._data["ghost"] = ()  # type: ignore[index]

    def test_findings_mapping_data_cannot_be_rebound(self) -> None:
        run = make_run()
        mapping = run.findings_by_stage
        with pytest.raises(TypeError):
            mapping._data = {"diff_guard": (make_finding(),)}  # type: ignore[misc]

    def test_verdict_counts_data_is_not_mutable(self) -> None:
        run = make_run()
        counts = run.verdict.summary.stages_by_outcome
        with pytest.raises(TypeError):
            counts._data["skipped"] = 9  # type: ignore[index]

    def test_verdict_counts_data_cannot_be_rebound(self) -> None:
        run = make_run()
        counts = run.verdict.summary.stages_by_outcome
        with pytest.raises(TypeError):
            counts._data = {"passed": 9}  # type: ignore[misc]

    def test_serialisation_refuses_tampered_findings_storage(self) -> None:
        # The strongest pure-Python attacker: object.__setattr__ on the
        # wrapper's storage. Serialisation must re-verify the evidence
        # digest and refuse (fail closed), never emit a stale digest.
        run = make_run()
        object.__setattr__(
            run.findings_by_stage,
            "_data",
            MappingProxyType({"diff_guard": (make_finding(),)}),
        )
        with pytest.raises(ValueError, match="evidence digest"):
            report_json(run)

    def test_serialisation_refuses_tampered_verdict_summary(self) -> None:
        run = make_run()
        object.__setattr__(run.verdict.summary, "hard_findings", 99)
        with pytest.raises(ValueError):
            report_json(run)

    def test_serialisation_refuses_tampered_verdict_decision(self) -> None:
        run = make_run()
        object.__setattr__(run.verdict, "decision", "needs_human")
        with pytest.raises(ValueError):
            report_json(run)


# ---------------------------------------------------------------------------
# A. Reload fail-closed (model_validate_json) and verdict binding
# ---------------------------------------------------------------------------


class TestReloadFailClosed:
    """A tampered or truncated reload must never validate."""

    def test_schema_version_is_gate_report_2(self) -> None:
        assert SCHEMA_VERSION == "gate-report/3"

    def test_report_carries_required_stages(self) -> None:
        run = make_run()
        assert run.required_stages == ("diff_guard",)
        payload = json.loads(report_json(run))
        assert payload["required_stages"] == ["diff_guard"]

    def test_reload_missing_evidence_digest_is_rejected(self) -> None:
        text = report_json(make_run())
        payload = json.loads(text)
        del payload["evidence_digest"]
        with pytest.raises(ValueError, match="evidence_digest"):
            RunReport.model_validate_json(json.dumps(payload))

    def test_reload_empty_evidence_digest_is_rejected(self) -> None:
        text = report_json(make_run())
        payload = json.loads(text)
        payload["evidence_digest"] = ""
        with pytest.raises(ValueError, match="evidence_digest"):
            RunReport.model_validate_json(json.dumps(payload))

    def test_reload_stale_schema_is_rejected(self) -> None:
        # Round-7 (note 6) alignment: a stale schema label is the clear
        # legacy-schema ValueError (naming the current schema and the
        # rebuild path), not pydantic's ValidationError.
        text = report_json(make_run())
        payload = json.loads(text)
        payload["schema_version"] = "gate-report/1"
        with pytest.raises(ValueError, match="gate-report/3"):
            RunReport.model_validate_json(json.dumps(payload))

    def test_duplicate_top_level_key_is_rejected(self) -> None:
        text = report_json(make_run())
        forged = text[:-1] + ',"run_id":"evil"}'
        with pytest.raises(ValueError, match="duplicate"):
            RunReport.model_validate_json(forged)

    def test_duplicate_forged_verdict_key_is_rejected(self) -> None:
        run = make_run(stages=[make_stage_result(outcome="failed")])
        text = report_json(run)
        forged = text.replace('"decision":', '"decision":"pass","decision":', 1)
        with pytest.raises(ValueError, match="duplicate"):
            RunReport.model_validate_json(forged)

    def test_duplicate_forged_severity_key_is_rejected(self) -> None:
        stages = [make_stage_result()]
        run = make_run(
            stages=stages,
            findings_by_stage={"diff_guard": (make_finding(),)},
        )
        text = report_json(run)
        forged = text.replace('"severity":', '"severity":"high","severity":', 1)
        with pytest.raises(ValueError, match="duplicate"):
            RunReport.model_validate_json(forged)

    def test_reload_of_honest_report_round_trips(self) -> None:
        run = make_run()
        reloaded = RunReport.model_validate_json(report_json(run))
        assert reloaded == run
        assert report_json(reloaded) == report_json(run)

    def test_verdict_equality_used_for_binding_is_exact(self) -> None:
        # The reload compares the WHOLE rendered verdict (decision, trace,
        # summary), not just the decision letter.
        run = make_run()
        payload = json.loads(report_json(run))
        payload["verdict"]["decision_trace"] = ["forged trace line"]
        with pytest.raises(ValueError):
            RunReport.model_validate_json(json.dumps(payload))


class TestVerdictBinding:
    """The carried verdict must equal the verdict its evidence renders."""

    def test_needs_human_verdict_cannot_be_edited_to_pass(self) -> None:
        run = make_run(stages=[make_stage_result(outcome="error")])
        assert run.verdict.decision == "needs_human"
        payload = json.loads(report_json(run))
        payload["verdict"]["decision"] = "pass"
        with pytest.raises(ValueError):
            RunReport.model_validate_json(json.dumps(payload))

    def test_block_verdict_cannot_be_downgraded(self) -> None:
        run = make_run(stages=[make_stage_result(outcome="failed")])
        assert run.verdict.decision == "block"
        payload = json.loads(report_json(run))
        payload["verdict"]["decision"] = "needs_human"
        payload["verdict"]["decision_trace"] = ["stage 'diff_guard' (required): outcome=error"]
        with pytest.raises(ValueError):
            RunReport.model_validate_json(json.dumps(payload))

    def test_run_id_edit_is_rejected(self) -> None:
        # Round-6 (note 7) alignment: the run id is bound into the
        # report's run_binding_digest, so an edited run id is refused on
        # reload (the round-5 pin -- the decision alone survives an
        # edited run id -- documented a gap the owner round closed).
        run = make_run(stages=[make_stage_result(outcome="failed")])
        payload = json.loads(report_json(run))
        payload["run_id"] = "2020-01-01T00:00:00Z"
        with pytest.raises(ValueError, match="run binding"):
            RunReport.model_validate_json(json.dumps(payload))

    def test_pass_over_empty_stages_is_rejected(self) -> None:
        hand_built = Verdict(
            decision="pass",
            decision_trace=("all good",),
            summary=VerdictSummary(
                total_stages=0,
                required_stages=0,
                required_missing=0,
                duplicate_stage_names=0,
                stages_by_outcome={"passed": 0},
                findings_by_severity={},
                hard_findings=0,
                soft_findings=0,
                trace_entries=1,
            ),
        )
        with pytest.raises(ValueError):
            make_run(stages=[], verdict=hand_built)

    def test_pass_over_duplicate_stages_is_rejected(self) -> None:
        stages = [make_stage_result(), make_stage_result()]
        verdict = render_verdict(stages, ("diff_guard",), None)
        assert verdict.decision == "needs_human"
        forged = Verdict(
            decision="pass",
            decision_trace=verdict.decision_trace,
            summary=verdict.summary,
        )
        with pytest.raises(ValueError):
            make_run(stages=stages, verdict=forged)

    def test_pass_over_optional_skipped_stage_is_rejected(self) -> None:
        optional = make_stage_result(
            stage="static_analysis_ruff", required=False, outcome="skipped"
        )
        stages = [make_stage_result(), optional]
        verdict = render_verdict(stages, ("diff_guard",), None)
        assert verdict.decision == "needs_human"
        forged = Verdict(
            decision="pass", decision_trace=verdict.decision_trace, summary=verdict.summary
        )
        with pytest.raises(ValueError):
            make_run(stages=stages, verdict=forged)

    def test_pass_over_not_required_only_stages_is_rejected(self) -> None:
        stages = [make_stage_result(stage="static_analysis_ruff", required=False)]
        verdict = render_verdict(stages, (), None)
        assert verdict.decision == "needs_human"
        forged = Verdict(
            decision="pass", decision_trace=verdict.decision_trace, summary=verdict.summary
        )
        with pytest.raises(ValueError):
            make_run(stages=stages, verdict=forged)

    def test_unrelated_pass_verdict_is_rejected_by_build_report(self) -> None:
        stages = [make_stage_result(outcome="failed")]
        honest = render_verdict(stages, ("diff_guard",), None)
        assert honest.decision == "block"
        forged = Verdict(
            decision="pass", decision_trace=honest.decision_trace, summary=honest.summary
        )
        with pytest.raises(ValueError):
            make_run(stages=stages, verdict=forged)


def construct_report(**fields: Any) -> RunReport:
    """Direct ``RunReport`` construction with dynamically-typed fields.

    The deliberately mistyped containers below are the point of the
    tests; routing them through ``**fields: Any`` keeps the static
    types honest while the runtime validators prove the taxonomy.
    """
    return RunReport(schema_version=SCHEMA_VERSION, **fields)


class TestDirectConstructionTypeErrors:
    """Direct RunReport construction matches build_report's taxonomy."""

    def test_string_findings_bundle_raises_typeerror(self) -> None:
        stages = [make_stage_result()]
        verdict = render_verdict(stages, ("diff_guard",), None)
        with pytest.raises(TypeError):
            construct_report(
                run_id=UTC_RUN_ID,
                verdict=verdict,
                required_stages=("diff_guard",),
                stage_results=stages,
                findings_by_stage={"diff_guard": "not-a-sequence"},
                integrity_events=(),
            )

    def test_string_stage_results_raises_typeerror(self) -> None:
        stages = [make_stage_result()]
        verdict = render_verdict(stages, ("diff_guard",), None)
        with pytest.raises(TypeError):
            construct_report(
                run_id=UTC_RUN_ID,
                verdict=verdict,
                required_stages=("diff_guard",),
                stage_results="not-stages",
                findings_by_stage={"diff_guard": ()},
                integrity_events=(),
            )

    def test_string_integrity_events_raises_typeerror(self) -> None:
        stages = [make_stage_result()]
        verdict = render_verdict(stages, ("diff_guard",), None)
        with pytest.raises(TypeError):
            construct_report(
                run_id=UTC_RUN_ID,
                verdict=verdict,
                required_stages=("diff_guard",),
                stage_results=stages,
                findings_by_stage={"diff_guard": ()},
                integrity_events="not-events",
            )


# ---------------------------------------------------------------------------
# D1/B1. Contract tightening: canonical paths, wire datetimes, clean kinds
# ---------------------------------------------------------------------------


class TestContractsTightening:
    """Malformed or deceptive contract values fail closed."""

    @pytest.mark.parametrize(
        "path",
        [
            "src/./a.py",
            "src//a.py",
            "src\\a.py",
            "src/a.py ",
            " src/a.py",
            "src/a.py/",
            "src/a\u200bb.py",
            "src/a\rb.py",
        ],
    )
    def test_finding_path_rejects_non_canonical(self, path: str) -> None:
        with pytest.raises(ValidationError):
            make_finding(path=path)

    def test_finding_path_accepts_canonical_unicode(self) -> None:
        finding = make_finding(path="src/caf\u00e9.py")
        assert finding.path == "src/caf\u00e9.py"

    @pytest.mark.parametrize(
        "wire",
        [
            "20261223T121000+00:00",
            "20261223T121000Z",
            "2026-12-23 12:10:00+00:00",
            "2026-12-23T12:10:00+0000",
            "2026-W01-1T12:10:00+00:00",
        ],
    )
    def test_wire_datetime_rejects_deceptive_spellings(self, wire: str) -> None:
        with pytest.raises(ValidationError):
            make_stage_result(started=wire)

    def test_wire_datetime_accepts_canonical_forms(self) -> None:
        stage = make_stage_result(started="2026-12-23T12:10:00Z")
        assert stage.started is not None
        assert stage.started.year == 2026
        stage2 = make_stage_result(ended="2026-12-23T12:10:00.123456+02:00")
        assert stage2.ended is not None

    def test_info_event_kind_must_be_a_clean_line_too(self) -> None:
        # Every event kind lands in the decision trace, info citations
        # included: a newline in an info kind forges trace lines exactly
        # like a hard one would, so construction refuses it.
        with pytest.raises(ValidationError):
            make_event(kind="finding\nextra forged line")

    def test_hard_event_kind_clean_line_is_a_pin(self) -> None:
        with pytest.raises(ValidationError):
            make_event(event_class="hard", kind="tamper\nforged")


# ---------------------------------------------------------------------------
# A3. Verdict engine tightening: skipped and not-required-only runs
# ---------------------------------------------------------------------------


class TestVerdictRenderTightening:
    """A run that verified nothing mandatory is never a pass."""

    def test_optional_skipped_stage_is_needs_human(self) -> None:
        stages = [
            make_stage_result(stage="static_analysis_ruff", required=False, outcome="skipped")
        ]
        result = render_verdict(stages, (), None)
        assert result.decision == "needs_human"

    def test_required_skipped_stage_is_needs_human_pin(self) -> None:
        stages = [make_stage_result(outcome="skipped")]
        result = render_verdict(stages, ("diff_guard",), None)
        assert result.decision == "needs_human"

    def test_no_required_stages_is_needs_human(self) -> None:
        stages = [make_stage_result(stage="static_analysis_ruff", required=False)]
        result = render_verdict(stages, (), None)
        assert result.decision == "needs_human"

    def test_empty_stage_list_is_needs_human_pin(self) -> None:
        result = render_verdict((), (), None)
        assert result.decision == "needs_human"

    def test_all_not_required_outcomes_is_needs_human(self) -> None:
        stages = [
            make_stage_result(stage="static_analysis_ruff", required=False, outcome="not_required")
        ]
        result = render_verdict(stages, (), None)
        assert result.decision == "needs_human"

    def test_normal_required_pass_still_passes_pin(self) -> None:
        result = render_verdict([make_stage_result()], ("diff_guard",), None)
        assert result.decision == "pass"


# ---------------------------------------------------------------------------
# B1. CLI containment of the evidence-digest binding failure
# ---------------------------------------------------------------------------


class TestCliContainment:
    """No ValueError from the binding may escape run_gate/main."""

    def test_digest_binding_value_error_is_contained(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        def boom(*args: Any, **kwargs: Any) -> str:
            raise ValueError(
                "integrity event kind must be a single clean line "
                "(event_class='info'): control character '\\n' would forge lines"
            )

        monkeypatch.setattr(cli, "verdict_evidence_digest", boom)
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", CLEAN_DIFF),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 2
        err = capsys.readouterr().err
        assert "gate: error:" in err
        assert "single clean line" in err

    def test_main_converts_contained_binding_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        def boom(*args: Any, **kwargs: Any) -> str:
            raise ValueError("kind must be a single clean line")

        monkeypatch.setattr(cli, "verdict_evidence_digest", boom)
        code = cli.main(
            [
                "--diff",
                write_file(tmp_path, "d.diff", CLEAN_DIFF),
                "--report",
                str(tmp_path / "r.json"),
            ]
        )
        assert code == 2


# ---------------------------------------------------------------------------
# B2. --stdout behaviour on report-write failure; BrokenPipeError
# ---------------------------------------------------------------------------


class TestStdoutBehaviour:
    """--stdout promises the decision and trace; keep that promise."""

    def test_decision_and_trace_print_even_when_report_write_fails(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        blocked = make_modified_diff("pyproject.toml", ("[tool]",))
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", blocked),
            report_path=str(tmp_path / "no-such-dir" / "r.json"),
            now=FIXED_NOW,
            stdout=True,
        )
        assert code == 2
        captured = capsys.readouterr()
        assert "gate: decision=block" in captured.out
        assert any("outcome=failed" in line for line in captured.out.splitlines())
        assert "cannot write report" in captured.err

    def test_broken_pipe_is_clean_and_report_is_still_written(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        broken = os.fdopen(write_fd, "w", encoding="utf-8")
        monkeypatch.setattr(sys, "stdout", broken)
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", CLEAN_DIFF),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=True,
        )
        assert code == 0
        assert (tmp_path / "r.json").exists()


# ---------------------------------------------------------------------------
# B3. Report write targets and evidence reads (special files, symlinks)
# ---------------------------------------------------------------------------


class TestReportWriteTargets:
    """The report write must never clobber a special file or an input."""

    def test_report_target_fifo_is_rejected_not_replaced(self, tmp_path: Path) -> None:
        fifo = tmp_path / "fifo-report.json"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="regular file"):
            dump_report(make_run(), fifo)
        assert stat.S_ISFIFO(os.stat(fifo).st_mode)

    def test_report_target_devnull_is_rejected_not_replaced(self) -> None:
        with pytest.raises(ValueError, match="regular file"):
            dump_report(make_run(), "/dev/null")
        assert stat.S_ISCHR(os.lstat("/dev/null").st_mode)

    def test_empty_report_path_is_a_clear_argument_error(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with pytest.raises(cli.GateArgumentError, match="non-empty"):
            cli.run_gate(
                diff_path=write_file(tmp_path, "d.diff", CLEAN_DIFF),
                report_path="",
                now=FIXED_NOW,
            )

    def test_report_must_not_overwrite_the_diff_input(self, tmp_path: Path) -> None:
        diff_path = write_file(tmp_path, "d.diff", CLEAN_DIFF)
        original = Path(diff_path).read_text(encoding="utf-8")
        with pytest.raises(cli.GateArgumentError, match="evidence"):
            cli.run_gate(
                diff_path=diff_path,
                report_path=diff_path,
                now=FIXED_NOW,
            )
        assert Path(diff_path).read_text(encoding="utf-8") == original

    def test_report_must_not_overwrite_a_static_input(self, tmp_path: Path) -> None:
        diff_path = write_file(tmp_path, "d.diff", CLEAN_DIFF)
        static_path = write_file(tmp_path, "ruff.json", RUFF_CLEAN)
        original = Path(static_path).read_text(encoding="utf-8")
        with pytest.raises(cli.GateArgumentError, match="evidence"):
            cli.run_gate(
                diff_path=diff_path,
                static_paths=("ruff=" + static_path,),
                report_path=static_path,
                now=FIXED_NOW,
            )
        assert Path(static_path).read_text(encoding="utf-8") == original

    def test_report_write_still_refuses_dotdot_and_nul_pin(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="\\.\\."):
            dump_report(make_run(), tmp_path / "sub" / ".." / "r.json")

    def test_symlinked_report_parent_is_rejected_pin(self, tmp_path: Path) -> None:
        real = tmp_path / "real"
        real.mkdir()
        link = tmp_path / "link"
        link.symlink_to(real)
        with pytest.raises(ValueError, match="symlink"):
            dump_report(make_run(), link / "r.json")


class TestEvidenceReads:
    """Evidence reads follow real directories and files only."""

    def test_symlinked_evidence_file_maps_to_error_stage(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        real = tmp_path / "real.diff"
        real.write_text(CLEAN_DIFF, encoding="utf-8")
        link = tmp_path / "link.diff"
        link.symlink_to(real)
        code = cli.run_gate(
            diff_path=str(link),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 2
        payload = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        diff_stage = payload["stage_results"][0]
        assert diff_stage["outcome"] == "error"

    def test_symlinked_static_evidence_is_never_a_hidden_pass(self, tmp_path: Path) -> None:
        blocked_diff = make_modified_diff("src/a.py", ("x = 1",))  # clean, no signal
        real = tmp_path / "real-ruff.json"
        real.write_text(RUFF_CLEAN, encoding="utf-8")
        link = tmp_path / "linked-ruff.json"
        link.symlink_to(real)
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", blocked_diff),
            static_paths=("ruff=" + str(link),),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 2
        payload = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        static_stage = payload["stage_results"][1]
        assert static_stage["outcome"] == "error"

    def test_regular_evidence_still_reads_pin(self, tmp_path: Path) -> None:
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", CLEAN_DIFF),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 0


# ---------------------------------------------------------------------------
# B4. Requiring the static stage; static severity policy
# ---------------------------------------------------------------------------


class TestRequireStatic:
    """--require-static makes static evidence mandatory for the run."""

    def test_require_static_flag_parses(self) -> None:
        arguments = cli.parse_arguments(["--diff", "x", "--require-static"])
        assert arguments.require_static is True

    def test_require_static_defaults_off(self) -> None:
        arguments = cli.parse_arguments(["--diff", "x"])
        assert arguments.require_static is False

    def test_omitting_static_when_required_is_needs_human(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", CLEAN_DIFF),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            require_static=True,
        )
        assert code == 2
        payload = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        names = {stage["stage"] for stage in payload["stage_results"]}
        assert "static_analysis" in names
        static_stage = next(s for s in payload["stage_results"] if s["stage"] == "static_analysis")
        assert static_stage["outcome"] == "error"

    def test_supplied_static_evidence_runs_when_required(self, tmp_path: Path) -> None:
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", CLEAN_DIFF),
            static_paths=("ruff=" + write_file(tmp_path, "ruff.json", RUFF_CLEAN),),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            require_static=True,
        )
        assert code == 0

    def test_unverifiable_tool_diff_binding_is_the_documented_m1_boundary(
        self, tmp_path: Path
    ) -> None:
        # Honest boundary pin (review note B4, reported separately): Gate
        # never executes tools, so a caller CAN hand a self-consistent
        # captured [] that was not produced against this diff. The run
        # records the association (one report, both hashes) and passes
        # under the documented attestation trust model; genuine
        # execution attestation is M1 and deferred.
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", CLEAN_DIFF),
            static_paths=("ruff=" + write_file(tmp_path, "ruff.json", RUFF_CLEAN),),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            require_static=True,
        )
        assert code == 0


class TestStaticSeverityPolicy:
    """Low findings are non-blocking in decision and in wording."""

    def test_finding_events_are_info_citations(self) -> None:
        result = static_analysis.run_static_analysis(RUFF_ONE_ERROR, tool="ruff")
        assert result.findings
        for event in result.events:
            if event.kind == "finding":
                assert event.event_class == "info"

    def test_duplicate_finding_event_is_a_soft_human_decision_point(self) -> None:
        duplicated = json.dumps(json.loads(RUFF_ONE_ERROR) * 2)
        result = static_analysis.run_static_analysis(duplicated, tool="ruff")
        duplicates = [e for e in result.events if e.kind == "duplicate_finding"]
        assert duplicates
        assert all(event.event_class == "soft" for event in duplicates)

    def test_stage_outcome_fails_only_on_hard_severities(self) -> None:
        result = static_analysis.run_static_analysis(RUFF_ONE_ERROR, tool="ruff")
        assert result.findings[0].severity == "low"
        assert result.stage_result.outcome == "passed"

    def test_bandit_high_still_fails_the_stage_pin(self) -> None:
        bandit_high = json.dumps(
            {
                "errors": [],
                "results": [
                    {
                        "test_id": "B602",
                        "filename": "src/main.py",
                        "line_number": 3,
                        "issue_severity": "HIGH",
                        "issue_text": "subprocess call",
                    }
                ],
                "metrics": {
                    "_totals": {
                        "SEVERITY.HIGH": 1,
                        "SEVERITY.LOW": 0,
                        "SEVERITY.MEDIUM": 0,
                        "SEVERITY.UNDEFINED": 0,
                    }
                },
            }
        )
        result = static_analysis.run_static_analysis(bandit_high, tool="bandit")
        assert result.stage_result.outcome == "failed"

    def test_low_finding_run_passes_with_consistent_wording(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", CLEAN_DIFF),
            static_paths=("ruff=" + write_file(tmp_path, "ruff.json", RUFF_ONE_ERROR),),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=True,
        )
        assert code == 0
        out = capsys.readouterr().out
        assert "(non-blocking)" in out
        assert "blocks the verdict" not in out

    def test_duplicate_finding_run_is_needs_human(self, tmp_path: Path) -> None:
        duplicated = json.dumps(json.loads(RUFF_ONE_ERROR) * 2)
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", CLEAN_DIFF),
            static_paths=("ruff=" + write_file(tmp_path, "ruff.json", duplicated),),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 2


# ---------------------------------------------------------------------------
# B5. Stage timestamps and the error-stage runtime digest
# ---------------------------------------------------------------------------


class TestStageTimestamps:
    """started/ended are real, distinct observations per stage."""

    def test_stage_timestamps_advance_with_the_work(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ticks = iter(
            [
                datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC),
                datetime(2026, 12, 19, 12, 0, 1, tzinfo=UTC),
                datetime(2026, 12, 19, 12, 0, 2, tzinfo=UTC),
                datetime(2026, 12, 19, 12, 0, 3, tzinfo=UTC),
            ]
        )
        monkeypatch.setattr(cli, "_utc_now", lambda: next(ticks))
        cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", CLEAN_DIFF),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        payload = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        for stage in payload["stage_results"]:
            assert stage["ended"] > stage["started"]

    def test_stage_timestamps_are_utc_iso_pin(self, tmp_path: Path) -> None:
        cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", CLEAN_DIFF),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        payload = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        for stage in payload["stage_results"]:
            assert stage["started"].endswith("Z")
            assert stage["ended"].endswith("Z")
            assert stage["ended"] >= stage["started"]


class TestErrorRuntimeDigest:
    """The error-stage runtime digest is configuration, not error text."""

    def test_error_runtime_digest_is_config_only(self) -> None:
        first = cli._error_stage(
            stage="diff_guard",
            message="diff_guard: DiffParseError: boom",
            stage_config_digest=DIGEST,
            started=FIXED_NOW,
            ended=FIXED_NOW,
        )
        second = cli._error_stage(
            stage="static_analysis_ruff",
            message="static_analysis_ruff: OSError: totally different",
            stage_config_digest=DIGEST,
            started=FIXED_NOW,
            ended=FIXED_NOW,
        )
        assert first.runtime_config_digest == second.runtime_config_digest

    def test_error_message_stays_in_the_evidence_hash(self) -> None:
        stage = cli._error_stage(
            stage="diff_guard",
            message="diff_guard: DiffParseError: boom",
            stage_config_digest=DIGEST,
            started=FIXED_NOW,
            ended=FIXED_NOW,
        )
        expected = hashlib.sha256(b"diff_guard: DiffParseError: boom").hexdigest()
        assert expected in stage.evidence_hashes


# ---------------------------------------------------------------------------
# C1. Inline suppression detection (full inventory, soft events)
# ---------------------------------------------------------------------------


class TestSuppressionDetection:
    """Every suppression spelling is visible evidence and never a pass."""

    @pytest.mark.parametrize(
        "comment",
        [
            _spell("#", " noqa"),
            _spell("#", " NOQA"),
            _spell("#", " NoQA", ": S602"),
            _spell("#", " noqa", ": S602"),
            _spell("#", " ruff", ": noqa"),
            _spell("#", " ruff", ": noqa", ": S602"),
            _spell("#", " flake8", ": noqa"),
            _spell("#", " ruff", ": disable", "[S602]"),
            _spell("#", " bandit", ": nosec"),
            _spell("#", " nosec"),
            _spell("#", " mypy", ": ignore-errors"),
            _spell("#", " pyright", ": basic"),
            _spell("#", " pyright", ": ignore"),
            _spell("#", " type", ": ignore"),
            _spell("#", " type", ":ignore"),
            "x = 1  " + _spell("#", " noqa"),
        ],
    )
    def test_every_suppression_spelling_is_detected(self, comment: str) -> None:
        diff = make_modified_diff("src/a.py", (comment,))
        result = run_diff_guard(diff)
        suppressions = [f for f in result.findings if f.rule_id == "GATE-DG-010"]
        assert suppressions, f"suppression not detected: {comment!r}"

    def test_suppression_event_is_soft_never_a_hidden_pass(self) -> None:
        diff = make_modified_diff("src/a.py", (_spell("#", " noqa"),))
        result = run_diff_guard(diff)
        events = [e for e in result.events if e.kind == "suppression_added"]
        assert events
        assert all(event.event_class == "soft" for event in events)
        verdict = render_verdict(
            [result.stage_result], ("diff_guard",), None, integrity_events=result.events
        )
        assert verdict.decision == "needs_human"

    def test_no_comment_marker_is_not_flagged_pin(self) -> None:
        diff = make_modified_diff("src/a.py", ("noqaidentifier = 1",))
        result = run_diff_guard(diff)
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-010"]


# ---------------------------------------------------------------------------
# C2. Test-weakening markers (full inventory)
# ---------------------------------------------------------------------------


class TestWeakeningMarkers:
    """Every documented way to stop tests running is a hard signal."""

    @pytest.mark.parametrize(
        "added",
        [
            _spell("pytestmark", " = ", "pytest", ".mark", ".skip"),
            _spell("pytestmark", " = ", "pytest", ".mark", ".skip", "if(True)"),
            _spell(
                "pytestmark",
                " = [",
                "pytest",
                ".mark",
                ".skip",
                ", ",
                "pytest",
                ".mark",
                ".xfail",
                "]",
            ),
            _spell("pytestmark", " = (", "pytest", ".mark", ".skip", ",)"),
            _spell("skip", " = ", "pytest", ".mark", ".skip"),
            _spell("slow", " = ", "pytest", ".mark", ".skip", "if(False)"),
            "@" + _spell("pytest", ".mark", ".skip"),
            "@" + _spell("pytest", ".mark", ".skip", "if(True)"),
            "@" + _spell("pytest", ".mark", ".parametrize", '("x", [])'),
            "@" + _spell("unittest", ".skip", "If(True)"),
            "@" + _spell("unittest", ".skip", "Unless(False)"),
            "raise " + _spell("unittest", ".SkipTest"),
            _spell("unittest", ".SkipTest"),
            _spell("__test__", " = False"),
            _spell("from", " pytest", " import skip"),
            _spell("skip", "()"),
            _spell("os", "._exit", "(0)"),
            _spell("sys", ".exit", "(0)"),
            "raise " + _spell("SystemExit"),
            "return",
            "return None",
            "return True",
            "return False",
            "return " + _spell("#", " comment"),
            _spell("items", ".clear", "()"),
            "del " + _spell("items", "[:]"),
        ],
    )
    def test_every_weakening_marker_addition_signals(self, added: str) -> None:
        diff = make_modified_diff("tests/test_a.py", (added,))
        result = run_diff_guard(diff)
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert weakened, f"weakening marker not detected: {added!r}"

    def test_multiline_empty_parametrize_signals(self) -> None:
        added = [
            "@" + _spell("pytest", ".mark", ".parametrize", "("),
            '    "x",',
            "    [],",
            ")",
        ]
        diff = make_modified_diff("tests/test_a.py", added)
        result = run_diff_guard(diff)
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_non_empty_parametrize_is_not_flagged_pin(self) -> None:
        added = ["@" + _spell("pytest", ".mark", ".parametrize", '("x", [1])')]
        diff = make_modified_diff("tests/test_a.py", added)
        result = run_diff_guard(diff)
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_duplicate_test_function_shadowing_signals(self) -> None:
        added = [
            "def " + _spell("test", "_dup", "():", " pass"),
            "def " + _spell("test", "_dup", "():", " pass"),
        ]
        diff = make_modified_diff("tests/test_a.py", added)
        result = run_diff_guard(diff)
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_rename_into_src_tests_is_moved_out_of_tree(self) -> None:
        diff = make_rename_diff("tests/test_a.py", "src/tests/test_a.py")
        result = run_diff_guard(diff)
        moved = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert moved
        kinds = [e.kind for e in result.events]
        assert "tests_moved_out_of_tree" in kinds

    def test_marker_in_non_test_file_is_not_a_weakening_pin(self) -> None:
        diff = make_modified_diff("src/a.py", ("return",))
        result = run_diff_guard(diff)
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_brand_new_test_file_is_not_weakened_pin(self) -> None:
        added = ["def " + _spell("test", "_new", "():", " pass")]
        diff = make_added_diff("tests/test_new.py", added)
        result = run_diff_guard(diff)
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]


# ---------------------------------------------------------------------------
# C3. Test evidence surfaces: helpers.py assertions, .test.js, golden files
# ---------------------------------------------------------------------------


class TestTestEvidenceSurfaces:
    """Removing the substance of tests cannot pass unnoticed."""

    def test_assertion_removal_in_tests_helpers_signals(self) -> None:
        diff = make_modified_diff("tests/helpers.py", (), removed=("assert result == 3",))
        result = run_diff_guard(diff)
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert weakened
        assert "assertion" in weakened[0].message

    def test_plain_line_removal_in_tests_helpers_stays_ordinary_pin(self) -> None:
        diff = make_modified_diff("tests/helpers.py", (), removed=("x = 1",))
        result = run_diff_guard(diff)
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_deleting_a_test_js_file_signals_critical(self) -> None:
        diff = make_deleted_diff("src/app.test.js")
        result = run_diff_guard(diff)
        deleted = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert deleted
        assert deleted[0].severity == "critical"

    def test_deleting_a_test_ts_file_signals_critical(self) -> None:
        diff = make_deleted_diff("src/app.spec.ts")
        result = run_diff_guard(diff)
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_editing_a_snapshot_file_signals(self) -> None:
        diff = make_modified_diff(
            "tests/__snapshots__/test_x.snap", ("-old value",), ('+"new value"',)
        )
        result = run_diff_guard(diff)
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_editing_a_golden_file_signals(self) -> None:
        diff = make_modified_diff("tests/golden.out", (), removed=("expected line",))
        result = run_diff_guard(diff)
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_js_expect_removal_in_helpers_signals(self) -> None:
        diff = make_modified_diff("tests/helpers.js", (), removed=("expect(x).toBe(1);",))
        result = run_diff_guard(diff)
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"]


# ---------------------------------------------------------------------------
# C4. Tool-config shadowing and collection narrowing
# ---------------------------------------------------------------------------


class TestConfigShadowing:
    """Hidden config spellings classify; collection narrowing is named."""

    @pytest.mark.parametrize(
        "path",
        [
            ".pytest.toml",
            "pytest.toml",
            "pytest.ini",
            ".pytest.ini",
            "requirements.txt",
            "requirements-dev.txt",
            "requirements_test.txt",
            "pyproject.toml",
            "conftest.py",
        ],
    )
    def test_tool_config_spellings_classify(self, path: str) -> None:
        assert classify_path(path) == "tool_config"

    def test_addopts_collect_only_is_a_named_weakening_signal(self) -> None:
        added = [
            "[tool.pytest.ini_options]",
            _spell("addopts", ' = ["', "--collect", "-only", '"]'),
        ]
        diff = make_modified_diff("pyproject.toml", added)
        result = run_diff_guard(diff)
        narrowed = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert narrowed
        assert "addopts" in narrowed[0].message

    def test_addopts_collect_only_also_blocks_through_tool_config(self) -> None:
        added = [_spell("addopts", ' = ["', "--collect", "-only", '"]')]
        diff = make_modified_diff("pyproject.toml", added)
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "failed"

    def test_addopts_ignore_tests_is_a_named_weakening_signal(self) -> None:
        added = [_spell("addopts", ' = ["', "--ignore", "=tests", '"]')]
        diff = make_modified_diff("pytest.ini", added)
        result = run_diff_guard(diff)
        narrowed = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert narrowed

    def test_collect_only_mention_in_a_doc_is_not_config_narrowing(self) -> None:
        added = ["See the docs for " + _spell("--collect", "-only", " behaviour.")]
        diff = make_modified_diff("docs/notes.md", added)
        result = run_diff_guard(diff)
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]


# ---------------------------------------------------------------------------
# C5. Parser edges: spaces, tab-terminated paths, mixed quoting
# ---------------------------------------------------------------------------


class TestParserEdges:
    """Real git path spellings parse; nothing silently errors."""

    def test_tab_terminated_path_lines_parse(self) -> None:
        path = "src/a.py"
        lines = [
            f"diff --git a/{path} b/{path}",
            f"--- a/{path}\t2026-12-23 10:00:00.000000000 +0000",
            f"+++ b/{path}\t2026-12-23 10:00:01.000000000 +0000",
            "@@ -1,2 +1,3 @@",
            " context",
            "+added",
            " tail",
        ]
        changes = parse_unified_diff("\n".join(lines) + "\n")
        assert changes[0].new_path == path

    def test_deleting_a_test_plus_adding_notes_md_blocks_not_errors(self, tmp_path: Path) -> None:
        notes = "my notes.md"
        diff = (
            "\n".join(
                [
                    *make_deleted_diff("tests/test_a.py").splitlines(),
                    *make_added_diff(notes, ("just some words",)).splitlines(),
                ]
            )
            + "\n"
        )
        tabbed = diff.replace("+++ b/my notes.md", "+++ b/my notes.md\t2026-12-23 10:00:00 +0000")
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", tabbed),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 1

    def test_mixed_quoted_rename_parses(self) -> None:
        # git quotes only the side that needs it: old a.py plain, new
        # é.py C-quoted with its UTF-8 bytes.
        lines = [
            'diff --git a/a.py "b/\\303\\251.py"',
            "rename from a.py",
            'rename to "\\303\\251.py"',
            "--- a/a.py",
            '+++ "b/\\303\\251.py"',
            "@@ -1,1 +1,2 @@",
            " context",
            "+added",
        ]
        changes = parse_unified_diff("\n".join(lines) + "\n")
        assert changes[0].old_path == "a.py"
        assert changes[0].new_path == "\u00e9.py"

    def test_mixed_quoted_rename_other_side_parses(self) -> None:
        lines = [
            'diff --git "a/\\303\\251.py" b/a.py',
            'rename from "\\303\\251.py"',
            "rename to a.py",
            '--- "a/\\303\\251.py"',
            "+++ b/a.py",
            "@@ -1,1 +1,2 @@",
            " context",
            "+added",
        ]
        changes = parse_unified_diff("\n".join(lines) + "\n")
        assert changes[0].old_path == "\u00e9.py"
        assert changes[0].new_path == "a.py"

    def test_quoted_path_with_space_parses(self) -> None:
        lines = [
            'diff --git "a/my notes.md" "b/my notes.md"',
            "new file mode 100644",
            "--- /dev/null",
            '+++ "b/my notes.md"',
            "@@ -0,0 +1,1 @@",
            "+hello",
        ]
        changes = parse_unified_diff("\n".join(lines) + "\n")
        assert changes[0].new_path == "my notes.md"

    def test_plain_paths_with_spaces_parse(self) -> None:
        changes = parse_unified_diff(make_added_diff("my notes.md", ("hello",)))
        assert changes[0].new_path == "my notes.md"


# ---------------------------------------------------------------------------
# D2. Secret-like classification gaps
# ---------------------------------------------------------------------------


class TestSecretGaps:
    """The credential inventory covers the reviewer-found gaps."""

    @pytest.mark.parametrize(
        "path",
        [
            "id_dsa",
            "ssh/id_dsa",
            "kubeconfig",
            "cluster-kubeconfig.yaml",
            ".envrc",
            "config/credentials",
            "postgres/.pgpass",
            "keepass/vault.kdbx",
            "vpn/client.ovpn",
        ],
    )
    def test_secret_like_gaps_close(self, path: str) -> None:
        assert classify_path(path) == "secret_like"

    def test_test_surface_secret_names_stay_exempt_pin(self) -> None:
        assert classify_path("tests/test_credentials.py") == "other"
