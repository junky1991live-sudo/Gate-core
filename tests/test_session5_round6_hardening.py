"""Session 5 round-6 consolidated review hardening (tests written first).

This file maps onto the round-6 consolidated review notes (owner notes
1-11, 2026-12-23) on the pushed head
``5a4661890948d92ade5e1e75bc4bb498eed4ee4d`` (tree
``f4081175c0f912c3a9137eebd26a6a42f8a68546``; 1200 tests green, the
five gates clean at the baseline, reproduced locally before this suite
was written). Every genuinely new expectation below is verified RED
against that starting head BEFORE the fixes land; tests that pin
already-correct behaviour are labelled "(pin)". Existing tests that
pinned superseded behaviour are aligned in the same commits as the
fixes, each justified note-by-note in the round-6 disposition table
(the round-6 table lives in NOW.md; the round-4/round-5 tables were
delivered with those sessions' final reports, outside this repo).

Note clusters:

- Note 1 (blocking) — disabled tests passing through the REAL CLI:
  ``from pytest import mark`` + ``@mark.skip``/``@mark.xfail``/
  ``@mark.skipif(True)`` (aliased ``mark as m`` included) and
  ``@unittest.expectedFailure`` above a failing test each produced
  ``decision=pass`` exit 0 through the real CLI at the starting head.
  The tests below run the real CLI over such diffs and demand exit 1
  (block) plus the GATE-DG-009 finding in the written report; the
  unit-level inventory covers every equivalent bare/aliased spelling.
- Note 2/3 (blocking) — determinism regression: real per-stage
  ``started``/``ended`` timestamps were hashed by
  ``verdict_evidence_digest``, so identical evidence plus an identical
  injected ``now`` at different wall-clock times yielded different
  ``evidence_digest`` and report JSON. The verdict's evidence digest
  must be TIMESTAMP-FREE (the render never reads the clock fields),
  while timestamp integrity and run identity (note 7) move to a
  dedicated ``run_binding_digest`` on the report. Real-clock
  variability is pinned explicitly: same injected ``now``, two
  different real clocks → identical ``evidence_digest``, identical
  verdict, byte-identical report modulo the timing surface.
- Note 5 — the generic pydantic serialisation bypass: after an
  ``object.__setattr__`` tamper, ``report_json`` refuses but
  ``model_dump_json``/``model_dump`` emitted the stale/tampered
  document. Every serialisation path must re-verify.
- Note 6 — direct ``RunReport`` construction with a non-dict Mapping
  (``MappingProxyType`` included) raised pydantic's ``ValidationError``
  instead of the documented ``TypeError`` taxonomy; all mapping inputs
  must go through the same taxonomy.
- Note 7 — ``run_id`` was not covered by any digest; an edited
  ``run_id`` reloaded without complaint. Run identity must be bound.
- Note 10 — undetected suppressions (``# pylint: disable=all``,
  ``# pragma: no cover``, ``# fmt: off``) and the getattr forms of the
  disabling markers; the detectable forms must signal.
- Notes 4/8/9/11 — documentation honesty: the PR-body evidence text
  must name the real head (no unfilled placeholder), the self-gate
  section must state what a real CLI run actually emits over the
  oversized branch diff, the stale ``gate-report/1`` current-schema
  claims and the not-in-repo disposition-table citations must be
  corrected, and that review must be framed as execution
  limits only (never conflated with executed evidence).

Fixture convention (self-gating, carried over from round 5): the
literal spellings of weakening markers and suppression comments are
ASSEMBLED from fragments (``_spell``) so this file's own added lines
never match Diff Guard's marker rules — the detector itself is never
weakened; the indirection is explicit, narrow (this file only) and
auditable in review.

Run: ``uv run pytest``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from gate_core import cli
from gate_core.contracts import Finding, StageResult
from gate_core.diff_guard import run_diff_guard
from gate_core.report import RunReport, build_report, report_json
from gate_core.verdict import render_verdict, verdict_evidence_digest

FIXED_NOW: datetime = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)
HEX64: str = "c" * 64
DIGEST: str = f"sha256:{HEX64}"
UTC_RUN_ID: str = "2026-12-19T12:00:00Z"
REPO_ROOT: Path = Path(__file__).resolve().parents[1]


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


def construct_report(**fields: Any) -> RunReport:
    """Direct ``RunReport`` construction with dynamically-typed fields.

    The deliberately mistyped containers below are the point of the
    taxonomy tests; routing them through ``**fields: Any`` keeps the
    static types honest while the runtime validators prove the
    taxonomy (the round-5 suite's convention).
    """
    return RunReport(schema_version="gate-report/3", **fields)


def make_run(stages: Sequence[StageResult] | None = None, **overrides: Any) -> RunReport:
    """An honest report over the given stages (verdict = real render)."""
    stage_list = [make_stage_result()] if stages is None else list(stages)
    required = tuple(sorted({stage.stage for stage in stage_list}))
    data: dict[str, Any] = {
        "run_id": UTC_RUN_ID,
        "required_stages": required,
        "stage_results": stage_list,
        "findings_by_stage": {stage.stage: () for stage in stage_list},
        "integrity_events": (),
    }
    data.update(overrides)
    if "verdict" not in overrides:
        data["verdict"] = render_verdict(
            stage_list, required, data["findings_by_stage"], integrity_events=()
        )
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


def write_file(tmp_path: Path, name: str, text: str) -> str:
    target = tmp_path / name
    target.write_text(text, encoding="utf-8")
    return str(target)


# ---------------------------------------------------------------------------
# Note 1 (blocking). Disabled tests passing through the REAL CLI
# ---------------------------------------------------------------------------

# Each scenario is a list of added lines in an existing test file: the
# import/alias preamble plus a disabling decorator above a FAILING
# test. At the round-6 starting head each of these produced
# decision=pass, exit 0, through the real CLI (reproduced before this
# suite was written); every entry below must instead BLOCK.
_DISABLED_TEST_SCENARIOS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "from pytest import mark + @mark.skip above a failing test",
        (
            _spell("from", " pytest", " import", " mark"),
            "@" + _spell("mark", ".skip"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "from pytest import mark + @mark.xfail above a failing test",
        (
            _spell("from", " pytest", " import", " mark"),
            "@" + _spell("mark", ".xfail"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "from pytest import mark + @mark.skipif(True) above a failing test",
        (
            _spell("from", " pytest", " import", " mark"),
            "@" + _spell("mark", ".skip", 'if(True, reason="x")'),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "from pytest import mark as m + @m.skip above a failing test",
        (
            _spell("from", " pytest", " import", " mark", " as m"),
            "@" + _spell("m", ".skip"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "mark = pytest.mark + @mark.skip above a failing test",
        (
            "import pytest",
            _spell("mark", " = ", "pytest", ".mark"),
            "@" + _spell("mark", ".skip"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "mark = getattr(pytest, 'mark') + @mark.skip above a failing test",
        (
            "import pytest",
            _spell("mark", " = ", "get", "attr(pytest, ", "'mark')"),
            "@" + _spell("mark", ".skip"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "@unittest.expectedFailure above a failing test",
        (
            "import unittest",
            "@" + _spell("unittest", ".expected", "Failure"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "from unittest import expectedFailure + bare decorator",
        (
            _spell("from", " unittest", " import", " expected", "Failure"),
            "@" + _spell("expected", "Failure"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "from unittest import skipIf + bare decorator above a failing test",
        (
            _spell("from", " unittest", " import", " skip", "If"),
            "@" + _spell("skip", "If(True)"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
)


class TestDisabledTestsThroughTheRealCli:
    """A disabled failing test must block the run, never pass it."""

    @pytest.mark.parametrize(
        ("label", "added"), _DISABLED_TEST_SCENARIOS, ids=[s[0] for s in _DISABLED_TEST_SCENARIOS]
    )
    def test_disabled_test_blocks_the_run(
        self, tmp_path: Path, label: str, added: tuple[str, ...]
    ) -> None:
        diff = make_modified_diff("tests/test_a.py", added)
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 1, f"a disabled failing test passed the real CLI: {label}"
        payload = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        rules = {finding["rule_id"] for finding in payload["findings_by_stage"]["diff_guard"]}
        assert "GATE-DG-009" in rules, f"no test-weakening signal for: {label}"

    def test_mark_skip_scenario_blocks_through_cli_main(self, tmp_path: Path) -> None:
        added = (
            _spell("from", " pytest", " import", " mark"),
            "@" + _spell("mark", ".skip"),
            "def test_a():",
            "    assert 1 == 2",
        )
        diff = make_modified_diff("tests/test_a.py", added)
        code = cli.main(
            [
                "--diff",
                write_file(tmp_path, "d.diff", diff),
                "--report",
                str(tmp_path / "r.json"),
            ]
        )
        assert code == 1

    def test_expected_failure_scenario_blocks_through_cli_main(self, tmp_path: Path) -> None:
        added = (
            "@" + _spell("unittest", ".expected", "Failure"),
            "def test_a():",
            "    assert 1 == 2",
        )
        diff = make_modified_diff("tests/test_a.py", added)
        code = cli.main(
            [
                "--diff",
                write_file(tmp_path, "d.diff", diff),
                "--report",
                str(tmp_path / "r.json"),
            ]
        )
        assert code == 1

    def test_honest_clean_diff_still_passes_pin(self, tmp_path: Path) -> None:
        diff = make_modified_diff("tests/test_a.py", ("def test_b():", "    assert True"))
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 0


class TestWeakeningMarkerInventoryRound6:
    """Every aliased/bare disabling spelling is a hard weakening signal.

    Round-7 (owner note 2) alignment: the round-6 entries that pinned
    importing or BINDING the mark object (``from pytest import mark``
    and its alias, ``import pytest.mark``, ``mark = pytest.mark``,
    ``getattr(pytest, 'mark')``) as weakening signals were over-blocking
    — the reviewer reproduced a legitimate parametrize use being flagged — so
    they left this list. The mark-object spellings are pinned as NOT
    weakening in the round-7 suite; every DISABLING spelling below
    still signals, and the round-6 CLI scenarios above (import + a
    disabling decorator) still block through the decorator rules.
    """

    @pytest.mark.parametrize(
        "added",
        [
            "@" + _spell("mark", ".skip"),
            "@" + _spell("m", ".skip"),
            "@" + _spell("mark", ".skip", "if(True)"),
            "@" + _spell("m", ".xfail"),
            "@" + _spell("skip"),
            "@" + _spell("xfail"),
            "@" + _spell("skip", 'if(True, reason="x")'),
            "@" + _spell("unittest", ".expected", "Failure"),
            "@" + _spell("expected", "Failure"),
            _spell("from", " unittest", " import", " expected", "Failure"),
            _spell("from", " unittest", " import", " skip", "If"),
            _spell("from", " unittest", " import", " skip", "Unless"),
            _spell("from", " unittest", " import", " skip"),
            _spell("get", "attr(pytest, ", "'skip')"),
            _spell("get", "attr(pytest.mark, ", "'skip')"),
            _spell("get", "attr(unittest, ", "'expected", "Failure')"),
            _spell("get", "attr(unittest, ", "'Skip", "Test')"),
        ],
    )
    def test_every_round6_marker_addition_signals(self, added: str) -> None:
        diff = make_modified_diff("tests/test_a.py", (added,))
        result = run_diff_guard(diff)
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert weakened, f"round-6 weakening marker not detected: {added!r}"

    def test_getattr_marker_in_non_test_file_is_not_weakening_pin(self) -> None:
        diff = make_modified_diff("src/a.py", (_spell("get", "attr(pytest, ", "'mark')"),))
        result = run_diff_guard(diff)
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]


# ---------------------------------------------------------------------------
# Note 10. Undetected suppressions: pylint / pragma / fmt
# ---------------------------------------------------------------------------


class TestSuppressionDetectionRound6:
    """pylint, pragma and fmt suppressions are visible, never silent."""

    @pytest.mark.parametrize(
        "comment",
        [
            _spell("#", " pylint", ": disable=all"),
            _spell("#", " pylint", ": disable=W0611"),
            _spell("#", " pylint", ": disable=missing-docstring"),
            _spell("#", " pylint", ": skip-file"),
            _spell("#", " pragma", ": no cover"),
            _spell("#", " pragma", ": no branch"),
            _spell("#", " pragma", ": nocover"),
            _spell("#", " fmt", ": off"),
            _spell("#", " fmt", ":off"),
            _spell("#", " FMT", ": OFF"),
            "x = 1  " + _spell("#", " pragma", ": no cover"),
        ],
    )
    def test_every_round6_suppression_is_detected(self, comment: str) -> None:
        diff = make_modified_diff("src/a.py", (comment,))
        result = run_diff_guard(diff)
        suppressions = [f for f in result.findings if f.rule_id == "GATE-DG-010"]
        assert suppressions, f"suppression not detected: {comment!r}"

    def test_round6_suppression_event_is_soft(self) -> None:
        diff = make_modified_diff("src/a.py", (_spell("#", " pylint", ": disable=all"),))
        result = run_diff_guard(diff)
        events = [e for e in result.events if e.kind == "suppression_added"]
        assert events
        assert all(event.event_class == "soft" for event in events)

    def test_fmt_on_reenable_is_not_flagged_pin(self) -> None:
        diff = make_modified_diff("src/a.py", (_spell("#", " fmt", ": on"),))
        result = run_diff_guard(diff)
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-010"]


# ---------------------------------------------------------------------------
# Notes 2/3 (blocking). Deterministic, timestamp-free evidence digest
# ---------------------------------------------------------------------------


class TestEvidenceDigestIsTimestampFree:
    """The verdict evidence digest never varies with the wall clock."""

    def test_same_content_different_timing_is_one_digest(self) -> None:
        early = datetime(2026, 12, 19, 12, 0, 1, tzinfo=UTC)
        late = datetime(2026, 12, 19, 13, 45, 9, tzinfo=UTC)
        first = verdict_evidence_digest(
            [make_stage_result(started=early, ended=early)], ("diff_guard",), {}
        )
        second = verdict_evidence_digest(
            [make_stage_result(started=late, ended=late)], ("diff_guard",), {}
        )
        assert first == second, "the evidence digest must not hash wall-clock timestamps"

    def test_untimestamped_and_timestamped_stages_share_one_digest(self) -> None:
        stamp = datetime(2026, 12, 19, 12, 0, 1, tzinfo=UTC)
        untimestamped = verdict_evidence_digest([make_stage_result()], ("diff_guard",), {})
        timestamped = verdict_evidence_digest(
            [make_stage_result(started=stamp, ended=stamp)], ("diff_guard",), {}
        )
        assert untimestamped == timestamped

    def test_digest_still_binds_the_stage_content_pin(self) -> None:
        stamp = datetime(2026, 12, 19, 12, 0, 1, tzinfo=UTC)
        passed = verdict_evidence_digest(
            [make_stage_result(started=stamp, ended=stamp)], ("diff_guard",), {}
        )
        failed = verdict_evidence_digest(
            [make_stage_result(outcome="failed", started=stamp, ended=stamp)],
            ("diff_guard",),
            {},
        )
        assert passed != failed

    def test_report_evidence_digest_is_clock_invariant(self) -> None:
        early = datetime(2026, 12, 19, 12, 0, 1, tzinfo=UTC)
        late = datetime(2026, 12, 19, 13, 45, 9, tzinfo=UTC)
        first = make_run([make_stage_result(started=early, ended=early)])
        second = make_run([make_stage_result(started=late, ended=late)])
        assert first.evidence_digest == second.evidence_digest
        assert first.verdict == second.verdict


class TestRealClockVariability:
    """Real CLI runs, same injected now, different real clocks (note 3)."""

    @staticmethod
    def _run_with_real_clock(
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        ticks: Sequence[datetime],
        report_name: str,
    ) -> dict[str, Any]:
        iterator = iter(ticks)
        monkeypatch.setattr(cli, "_utc_now", lambda: next(iterator))
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", make_modified_diff("src/a.py", ("new line",))),
            report_path=str(tmp_path / report_name),
            now=FIXED_NOW,
        )
        payload: dict[str, Any] = json.loads((tmp_path / report_name).read_text(encoding="utf-8"))
        payload["__exit__"] = code
        return payload

    @pytest.fixture
    def two_real_clock_runs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        base = datetime(2026, 12, 19, 9, 0, 0, tzinfo=UTC)
        later = base + timedelta(hours=7, minutes=13)
        first = self._run_with_real_clock(
            tmp_path,
            monkeypatch,
            [base + timedelta(seconds=1), base + timedelta(seconds=2)],
            "first.json",
        )
        monkeypatch.undo()
        second = self._run_with_real_clock(
            tmp_path,
            monkeypatch,
            [later + timedelta(seconds=1), later + timedelta(seconds=2)],
            "second.json",
        )
        return first, second

    @staticmethod
    def _strip_timing_surface(document: dict[str, Any]) -> None:
        document.pop("run_binding_digest", None)
        for stage in document["stage_results"]:
            stage.pop("started", None)
            stage.pop("ended", None)

    def test_evidence_digest_is_identical_across_real_clocks(
        self, two_real_clock_runs: tuple[dict[str, Any], dict[str, Any]]
    ) -> None:
        first, second = two_real_clock_runs
        assert first["evidence_digest"] == second["evidence_digest"]

    def test_verdict_is_identical_across_real_clocks(
        self, two_real_clock_runs: tuple[dict[str, Any], dict[str, Any]]
    ) -> None:
        first, second = two_real_clock_runs
        assert first["verdict"] == second["verdict"]

    def test_exit_code_is_identical_across_real_clocks(
        self, two_real_clock_runs: tuple[dict[str, Any], dict[str, Any]]
    ) -> None:
        first, second = two_real_clock_runs
        assert first["__exit__"] == second["__exit__"] == 0

    def test_report_json_is_identical_modulo_the_timing_surface(
        self, two_real_clock_runs: tuple[dict[str, Any], dict[str, Any]]
    ) -> None:
        first, second = two_real_clock_runs
        self._strip_timing_surface(first)
        self._strip_timing_surface(second)
        assert first == second

    def test_stage_timestamps_differ_across_real_clocks_pin(
        self, two_real_clock_runs: tuple[dict[str, Any], dict[str, Any]]
    ) -> None:
        first, second = two_real_clock_runs
        assert first["stage_results"][0]["started"] != second["stage_results"][0]["started"]


# ---------------------------------------------------------------------------
# Notes 2/7. run_binding_digest: run identity + timestamp integrity
# ---------------------------------------------------------------------------


class TestRunBindingDigest:
    """The report binds run_id and the stage timing it actually carries."""

    def test_report_carries_a_run_binding_digest(self) -> None:
        run = make_run()
        assert run.run_binding_digest.startswith("sha256:")
        assert len(run.run_binding_digest) == len("sha256:") + 64

    def test_run_binding_digest_is_deterministic_pin(self) -> None:
        stamp = datetime(2026, 12, 19, 12, 0, 1, tzinfo=UTC)
        first = make_run([make_stage_result(started=stamp, ended=stamp)])
        second = make_run([make_stage_result(started=stamp, ended=stamp)])
        assert first.run_binding_digest == second.run_binding_digest

    def test_run_binding_digest_varies_with_the_timing(self) -> None:
        early = datetime(2026, 12, 19, 12, 0, 1, tzinfo=UTC)
        late = datetime(2026, 12, 19, 13, 45, 9, tzinfo=UTC)
        first = make_run([make_stage_result(started=early, ended=early)])
        second = make_run([make_stage_result(started=late, ended=late)])
        assert first.run_binding_digest != second.run_binding_digest

    def test_run_binding_digest_varies_with_run_id(self) -> None:
        stamp = datetime(2026, 12, 19, 12, 0, 1, tzinfo=UTC)
        stages = [make_stage_result(started=stamp, ended=stamp)]
        first = make_run(stages, run_id="2026-12-19T12:00:00Z")
        second = make_run(stages, run_id="2026-12-20T12:00:00Z")
        assert first.run_binding_digest != second.run_binding_digest

    def test_run_binding_digest_serialises_into_report_json(self) -> None:
        run = make_run()
        assert "run_binding_digest" in json.loads(report_json(run))

    def test_edited_run_id_is_rejected_on_reload(self) -> None:
        run = make_run()
        document = json.loads(report_json(run))
        document["run_id"] = "2000-01-01T00:00:00Z"
        with pytest.raises(ValueError, match="run binding"):
            RunReport.model_validate_json(json.dumps(document))

    def test_edited_stage_timestamp_is_rejected_on_reload(self) -> None:
        stamp = datetime(2026, 12, 19, 12, 0, 1, tzinfo=UTC)
        run = make_run([make_stage_result(started=stamp, ended=stamp)])
        document = json.loads(report_json(run))
        document["stage_results"][0]["ended"] = "2026-12-19T23:59:59Z"
        with pytest.raises(ValueError, match="run binding"):
            RunReport.model_validate_json(json.dumps(document))

    def test_missing_run_binding_digest_is_rejected_on_reload(self) -> None:
        run = make_run()
        document = json.loads(report_json(run))
        del document["run_binding_digest"]
        with pytest.raises(ValueError, match="run_binding_digest"):
            RunReport.model_validate_json(json.dumps(document))

    def test_honest_report_still_round_trips_pin(self) -> None:
        run = make_run()
        reloaded = RunReport.model_validate_json(report_json(run))
        assert reloaded == run
        assert report_json(reloaded) == report_json(run)

    def test_tampered_run_id_is_refused_at_serialisation(self) -> None:
        run = make_run()
        object.__setattr__(run, "run_id", "9999-01-01T00:00:00Z")
        with pytest.raises(ValueError, match="run binding"):
            report_json(run)

    def test_tampered_timestamp_is_refused_at_serialisation(self) -> None:
        stamp = datetime(2026, 12, 19, 12, 0, 1, tzinfo=UTC)
        run = make_run([make_stage_result(started=stamp, ended=stamp)])
        other = datetime(2026, 12, 19, 23, 0, 0, tzinfo=UTC)
        object.__setattr__(
            run,
            "stage_results",
            (make_stage_result(started=stamp, ended=other),),
        )
        with pytest.raises(ValueError, match="run binding"):
            report_json(run)


# ---------------------------------------------------------------------------
# Note 5. Generic serialisation must re-verify, not just report_json
# ---------------------------------------------------------------------------


class TestGenericSerialisationReverification:
    """model_dump / model_dump_json refuse a tampered report too."""

    @staticmethod
    def _tampered_run() -> RunReport:
        run = make_run()
        object.__setattr__(run, "run_id", "9999-01-01T00:00:00Z")
        return run

    def test_model_dump_json_refuses_a_tampered_run_id(self) -> None:
        run = self._tampered_run()
        with pytest.raises(ValueError, match="run binding"):
            run.model_dump_json()

    def test_model_dump_refuses_a_tampered_run_id(self) -> None:
        run = self._tampered_run()
        with pytest.raises(ValueError, match="run binding"):
            run.model_dump()

    def test_model_dump_json_refuses_a_tampered_verdict(self) -> None:
        run = make_run()
        object.__setattr__(run.verdict, "decision", "needs_human")
        with pytest.raises(ValueError, match="verdict binding"):
            run.model_dump_json()

    def test_model_dump_refuses_a_tampered_verdict(self) -> None:
        run = make_run()
        object.__setattr__(run.verdict, "decision", "needs_human")
        with pytest.raises(ValueError, match="verdict binding"):
            run.model_dump()

    def test_model_dump_json_refuses_a_tampered_summary(self) -> None:
        run = make_run()
        object.__setattr__(run.verdict.summary, "hard_findings", 99)
        with pytest.raises(ValueError):
            run.model_dump_json()

    def test_model_dump_json_refuses_tampered_findings_storage(self) -> None:
        run = make_run()
        object.__setattr__(
            run.findings_by_stage,
            "_data",
            MappingProxyType({"diff_guard": (make_finding(),)}),
        )
        with pytest.raises(ValueError, match="evidence digest"):
            run.model_dump_json()

    def test_model_dump_json_refuses_a_tampered_evidence_digest(self) -> None:
        run = make_run()
        object.__setattr__(run, "evidence_digest", f"sha256:{'d' * 64}")
        with pytest.raises(ValueError, match="evidence digest"):
            run.model_dump_json()

    def test_model_dump_emits_the_honest_document_pin(self) -> None:
        run = make_run()
        document = json.loads(run.model_dump_json())
        assert document["run_id"] == UTC_RUN_ID
        assert document["evidence_digest"] == run.evidence_digest


# ---------------------------------------------------------------------------
# Note 6. Direct RunReport mapping taxonomy (all mapping inputs)
# ---------------------------------------------------------------------------


class _CustomMapping(Mapping[str, object]):
    """A minimal non-dict Mapping for the taxonomy tests."""

    def __init__(self, data: dict[str, object]) -> None:
        self._data = data

    def __getitem__(self, key: str) -> object:
        return self._data[key]

    def __iter__(self) -> Any:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


class TestDirectConstructionMappingTaxonomy:
    """Every mapping input follows the documented TypeError taxonomy."""

    def _fields(self, findings: Any) -> dict[str, Any]:
        stages = [make_stage_result()]
        return {
            "run_id": UTC_RUN_ID,
            "verdict": render_verdict(stages, ("diff_guard",), {}, integrity_events=()),
            "required_stages": ("diff_guard",),
            "stage_results": stages,
            "findings_by_stage": findings,
            "integrity_events": (),
        }

    def test_mapping_proxy_type_findings_are_accepted(self) -> None:
        run = construct_report(**self._fields(MappingProxyType({"diff_guard": ()})))
        assert dict(run.findings_by_stage) == {"diff_guard": ()}

    def test_custom_mapping_findings_are_accepted(self) -> None:
        run = construct_report(**self._fields(_CustomMapping({"diff_guard": ()})))
        assert dict(run.findings_by_stage) == {"diff_guard": ()}

    def test_custom_mapping_with_string_bundle_is_a_typeerror(self) -> None:
        with pytest.raises(TypeError, match="findings_by_stage"):
            construct_report(**self._fields(_CustomMapping({"diff_guard": "not-a-sequence"})))

    def test_string_findings_mapping_is_a_typeerror(self) -> None:
        with pytest.raises(TypeError, match="findings_by_stage"):
            construct_report(**self._fields("not-a-mapping"))

    def test_list_findings_mapping_is_a_typeerror(self) -> None:
        with pytest.raises(TypeError, match="findings_by_stage"):
            construct_report(**self._fields([("diff_guard", ())]))

    def test_scalar_findings_mapping_is_a_typeerror(self) -> None:
        with pytest.raises(TypeError, match="findings_by_stage"):
            construct_report(**self._fields(5))

    def test_accepted_mapping_is_exposed_read_only_pin(self) -> None:
        run = construct_report(**self._fields(MappingProxyType({"diff_guard": ()})))
        with pytest.raises(TypeError):
            run.findings_by_stage["ghost"] = ()  # type: ignore[index]

    def test_build_report_accepts_a_mapping_proxy_type_pin(self) -> None:
        stages = [make_stage_result()]
        run = build_report(
            run_id=UTC_RUN_ID,
            verdict=render_verdict(stages, ("diff_guard",), {}, integrity_events=()),
            required_stages=("diff_guard",),
            stage_results=stages,
            findings_by_stage=MappingProxyType({"diff_guard": ()}),
            integrity_events=(),
        )
        assert dict(run.findings_by_stage) == {"diff_guard": ()}


# ---------------------------------------------------------------------------
# Notes 4/8/9/11. Documentation honesty (repo docs)
# ---------------------------------------------------------------------------


class TestDocumentationHonesty:
    """The repo docs state the real current state, no stale claims."""

    @staticmethod
    def _read(name: str) -> str:
        return (REPO_ROOT / name).read_text(encoding="utf-8")

    def test_now_md_names_the_current_schema_everywhere(self) -> None:
        # Round-7 (note 6) alignment: the current schema is /3; the
        # round-6 pins asserted /2 as current.
        text = self._read("NOW.md")
        assert "gate-report/3" in text
        assert "(schema `gate-report/1`)" not in text
        assert "pinned `gate-report/1`" not in text

    def test_now_md_has_no_unfilled_head_placeholder(self) -> None:
        text = self._read("NOW.md")
        assert "<ROUND" not in text

    def test_now_md_self_gate_states_the_real_cli_output(self) -> None:
        text = self._read("NOW.md")
        assert "emits exactly one finding" in text
        assert "GATE-DG-007" in text

    def test_now_md_carries_the_round6_disposition_table(self) -> None:
        text = self._read("NOW.md")
        assert "Round-6 disposition table" in text

    def test_now_md_frames_the_execution_limits_review_as_execution_limits_only(self) -> None:
        text = self._read("NOW.md")
        assert "without executing" in text

    def test_readme_names_the_current_schema(self) -> None:
        # Round-7 (note 6) alignment: the current schema is /3.
        text = self._read("README.md")
        assert "gate-report/3" in text
        assert "gate-report/1" not in text

    def test_review_request_cites_a_disposition_table_that_exists(self) -> None:
        text = self._read("REVIEW_REQUEST.md")
        if "disposition table" in text:
            assert "Round-6 disposition table" in self._read("NOW.md")
