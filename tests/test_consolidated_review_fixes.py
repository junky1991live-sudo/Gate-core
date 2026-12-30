"""Tests for the consolidated cross-model review round (Gate, post-Session 5).

Written BEFORE the implementation (test-first rule in AGENTS.md): the RED
clusters below were verified against the starting head
``185742944acb3fff1271e0301d67359f4f842fca`` (805 tests passing, gates
clean); the fix commit turns them green. The clusters map one-to-one onto
the consolidated note list (Perplexity blockers/majors, Claude B2/B3 and
N1-N15, DeepSeek L1-L4 leftovers; the DeepSeek notes A-H are already
pinned in ``test_deepseek_review_fixes.py``):

1. N15: ``IntegrityEvent.kind`` rejects control characters — a newline
   in ``kind`` forged extra decision-trace lines.
2. L4: non-UTC aware timestamps are canonicalised to UTC, so the
   documented report claim (``Z``-suffix serialisation) holds for every
   accepted input.
3. L1: a scalar ``required_stages`` raises the structured TypeError
   (never CPython's bare "'int' object is not iterable").
4. L2: a non-string findings key raises the structured TypeError in
   ``build_report`` and ``RunReport`` (type confusion, not a value
   error, and never a misleading orphan-stage message).
5. Perplexity blocker 2: contract models cannot be subclassed and
   smuggled past validation (exact-type enforcement in both engines).
6. Perplexity majors + N5: the report binds its verdict to its own
   evidence — the ``evidence_digest`` is carried in the report and
   verified on reload, a pass verdict over dirty evidence is rejected,
   and a flip-flop findings mapping cannot smuggle a second view into
   ``build_report``.
7. Perplexity major: Diff Guard covers ``pyrightconfig.json``,
   ``pytest.toml``, ``.bandit``, ``requirements.txt``, ``Makefile``,
   ``.coveragerc``, ``noxfile.py``, ``poetry.lock``, ``Pipfile`` /
   ``Pipfile.lock``, ``.gitlab-ci.yml``, ``.gitleaksignore``,
   ``.pylintrc`` (tool_config) and ``service-account.json``
   (secret_like); a test file named like a secret
   (``tests/test_api_key.py``) is not a false positive.
8. N11: the stage-config digest binds the rule tables — changing the
   rules changes the digest — in both Diff Guard and the static
   analysis adapter.
9. Perplexity blocker 1 / B3 / N12: test-weakening detection covers
   skip/xfail/importorskip/collect_ignore/early-exit markers added to
   existing test files (pure additions), renames that gut test
   content, and renames that move tests out of the test tree.
10. Perplexity major: inline suppressions (``noqa`` / ``nosec`` /
    ``type: ignore`` / ``pyright: ignore``) are visible findings plus
    info events — never invisible.
11. B2: pyright exit codes follow the real CLI semantics (verified
    against pyright 1.1.414: 0 = no errors, 1 = one or more errors, 4
    = usage/fatal; warnings and information diagnostics never count).
12. N8: a pyright diagnostic without a range does not fail the whole
    stage; it anchors at line 1.
13. N9: machine-absolute repo-root paths inside finding messages are
    relativised — no host paths in reports.
14. N1/N6: tool identity (version / executable) and exit codes are
    suppliable via the CLI and bind into ``tool_digest``; the pyright
    version is no longer ignored.
15. ``--repo-root`` exists as a CLI flag (cwd-independent runs).
16. Pins of already-correct behaviour: L3 (a clock that overflows on
    UTC conversion), N10 (trailing-space ``--diff``), and the
    zero-duration single-clock timestamps.

Run: ``uv run pytest``
"""

from __future__ import annotations

import json
from collections.abc import ItemsView, Mapping
from datetime import UTC, datetime, timedelta, timezone
from typing import Any, Literal

import pytest

from gate_core import cli, diff_guard, report, static_analysis, verdict
from gate_core.contracts import Finding, IntegrityEvent, StageResult
from gate_core.diff_guard import classify_path, run_diff_guard
from gate_core.report import RunReport, build_report, report_json
from gate_core.static_analysis import (
    StaticAnalysisParseError,
    run_static_analysis,
    tool_identity_digest,
)
from gate_core.verdict import render_verdict, verdict_evidence_digest

# --- shared building blocks -------------------------------------------------

FIXED_NOW: datetime = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)
HEX64: str = "a" * 64
DIGEST: str = f"sha256:{HEX64}"
PLUS5: timezone = timezone(timedelta(hours=5))

_Outcome = Literal["passed", "failed", "skipped", "error", "not_required"]
_Severity = Literal["info", "low", "medium", "high", "critical"]
_EventClass = Literal["hard", "soft", "info"]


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


def event(event_class: _EventClass = "hard", kind: str = "tamper") -> IntegrityEvent:
    return IntegrityEvent(event_class=event_class, kind=kind, evidence_hash=HEX64)


def file_diff(
    path: str,
    *,
    added: tuple[str, ...] = ("+new line",),
    removed: tuple[str, ...] = ("-old line",),
    change_type: str = "modified",
    new_path: str | None = None,
) -> str:
    """A well-formed unified diff for one text file change.

    ``change_type`` selects the git markers: ``modified`` (default),
    ``added`` (new file), ``deleted``, ``renamed`` (with ``new_path``).
    Pure additions pass ``removed=()``.
    """
    old = new_path if new_path is not None else path
    lines = [f"diff --git a/{path} b/{old}", "index 1111111..2222222 100644"]
    if change_type == "added":
        lines.append("new file mode 100644")
    if change_type == "deleted":
        lines.append("deleted file mode 100644")
    if change_type == "renamed":
        lines.append("similarity index 90%")
        lines.append(f"rename from {path}")
        lines.append(f"rename to {new_path}")
    if change_type == "deleted":
        lines.append(f"--- a/{path}")
        lines.append("+++ /dev/null")
    elif change_type == "added":
        lines.append("--- /dev/null")
        lines.append(f"+++ b/{old}")
    else:
        lines.append(f"--- a/{path}")
        lines.append(f"+++ b/{old}")
    if removed or added:
        old_start = 1 if removed else 0
        new_start = 1 if added else 0
        lines.append(f"@@ -{old_start},{len(removed)} +{new_start},{len(added)} @@")
        lines.extend(removed)
        lines.extend(added)
    return "\n".join(lines) + "\n"


def write(tmp_path: Any, name: str, text: str) -> str:
    target = tmp_path / name
    target.write_text(text, encoding="utf-8")
    return str(target)


def pyright_json(diagnostics: list[dict[str, Any]], errors: int | None = None) -> str:
    """A pyright ``--outputjson`` document over the given diagnostics."""
    tallies: dict[str, int] = {}
    for item in diagnostics:
        key = item.get("severity", "error")
        tallies[key] = tallies.get(key, 0) + 1
    if errors is None:
        errors = tallies.get("error", 0)
    return json.dumps(
        {
            "summary": {
                "errorCount": errors,
                "warningCount": tallies.get("warning", 0),
                "informationCount": tallies.get("information", 0),
                "timeInSec": 0.1,
            },
            "generalDiagnostics": diagnostics,
        }
    )


def pyright_diagnostic(**overrides: Any) -> dict[str, Any]:
    diagnostic: dict[str, Any] = {
        "file": "src/typed.py",
        "severity": "error",
        "message": 'Type "str" is not assignable to declared type "int"',
        "range": {"start": {"line": 1, "character": 9}, "end": {"line": 1, "character": 12}},
        "rule": "reportAssignmentType",
    }
    diagnostic.update(overrides)
    return diagnostic


def clean_diff(path: str = "src/a.py") -> str:
    return file_diff(path, added=("+new line",), removed=("-old line",))


# --- 1. N15: IntegrityEvent.kind control characters ---------------------------


class TestKindControlCharacters:
    @pytest.mark.parametrize(
        "kind",
        [
            "hard\nstage 'lint' (required): outcome=passed",
            "tamper\rignored",
            "a\tb",
            "nul\x00byte",
            "escape\x1b[2jcode",
            "del\x7fete",
        ],
    )
    def test_control_characters_in_kind_are_rejected(self, kind: str) -> None:
        with pytest.raises(Exception, match="kind"):
            IntegrityEvent(event_class="hard", kind=kind, evidence_hash=HEX64)

    def test_plain_kind_is_accepted(self) -> None:
        built = IntegrityEvent(event_class="hard", kind="tamper_signal", evidence_hash=HEX64)
        assert built.kind == "tamper_signal"

    def test_kind_with_space_and_unicode_is_accepted(self) -> None:
        built = IntegrityEvent(
            event_class="soft", kind="gpg agent exited 1 — émission", evidence_hash=HEX64
        )
        assert "émission" in built.kind

    def test_newline_kind_cannot_forge_trace_lines(self) -> None:
        # Round-5 (B1): every event class gets the clean-line rule at
        # CONSTRUCTION (info citations render in the trace too)...
        with pytest.raises(Exception, match="kind"):
            IntegrityEvent(
                event_class="info",
                kind="cited\nstage 'lint' (required): outcome=passed\n",
                evidence_hash=HEX64,
            )
        # ...and the render keeps its own defense-in-depth check for a
        # kind smuggled past construction via object.__setattr__.
        stage = stage_result()
        forged = IntegrityEvent(event_class="info", kind="cited", evidence_hash=HEX64)
        object.__setattr__(forged, "kind", "cited\nstage 'lint' (required): outcome=passed\n")
        with pytest.raises(Exception, match="kind"):
            render_verdict([stage], ["lint"], None, integrity_events=[forged])


# --- 2. L4: non-UTC aware timestamps canonicalise to UTC ----------------------


class TestUtcCanonicalisation:
    def test_non_utc_input_is_stored_as_utc(self) -> None:
        local = FIXED_NOW.astimezone(PLUS5)
        built = StageResult(
            stage="lint",
            required=True,
            outcome="passed",
            stage_config_digest=DIGEST,
            runtime_config_digest=DIGEST,
            started=local,
            ended=local,
        )
        assert built.started == FIXED_NOW
        assert built.ended == FIXED_NOW
        assert built.started is not None and built.started.tzinfo is UTC
        assert built.ended is not None and built.ended.tzinfo is UTC

    def test_non_utc_input_serialises_with_z_suffix(self) -> None:
        local = FIXED_NOW.astimezone(PLUS5)
        built = StageResult(
            stage="lint",
            required=True,
            outcome="passed",
            stage_config_digest=DIGEST,
            runtime_config_digest=DIGEST,
            started=local,
            ended=local,
        )
        payload = built.model_dump_json()
        assert '"started":"2026-12-19T12:00:00Z"' in payload
        assert '"ended":"2026-12-19T12:00:00Z"' in payload

    def test_wire_form_non_utc_string_canonicalises(self) -> None:
        built = StageResult(
            stage="lint",
            required=True,
            outcome="passed",
            stage_config_digest=DIGEST,
            runtime_config_digest=DIGEST,
            started="2026-12-19T17:00:00+05:00",  # type: ignore[arg-type]
            ended="2026-12-19T17:00:00+05:00",  # type: ignore[arg-type]
        )
        assert built.started == FIXED_NOW
        assert built.started is not None and built.started.tzinfo is UTC

    def test_ended_before_started_still_rejected_across_offsets(self) -> None:
        with pytest.raises(Exception, match="ended"):
            StageResult(
                stage="lint",
                required=True,
                outcome="passed",
                stage_config_digest=DIGEST,
                runtime_config_digest=DIGEST,
                started=FIXED_NOW,
                ended=FIXED_NOW.astimezone(PLUS5) - timedelta(hours=1),
            )

    def test_same_instant_across_offsets_is_one_digest(self) -> None:
        fields = {name: getattr(stage_result(), name) for name in StageResult.model_fields}
        fields["started"] = FIXED_NOW.astimezone(PLUS5)
        fields["ended"] = FIXED_NOW.astimezone(PLUS5)
        offset_stage = StageResult(**fields)
        assert verdict_evidence_digest(
            [offset_stage], ["lint"], {"lint": ()}, integrity_events=()
        ) == verdict_evidence_digest([stage_result()], ["lint"], {"lint": ()}, integrity_events=())


# --- 3. L1: structured scalar required_stages ---------------------------------


class TestStructuredScalarRequiredStages:
    @pytest.mark.parametrize("scalar", [5, 3.5, object(), b"lint", True, None])
    def test_render_verdict_scalar_is_structured(self, scalar: Any) -> None:
        with pytest.raises(TypeError, match="required_stages must be an iterable"):
            render_verdict([stage_result()], required_stages=scalar)  # type: ignore[arg-type]

    def test_evidence_digest_scalar_is_structured(self) -> None:
        with pytest.raises(TypeError, match="required_stages must be an iterable"):
            verdict_evidence_digest([stage_result()], required_stages=5)  # type: ignore[arg-type]

    def test_a_non_iterable_never_reaches_cpython_bare_message(self) -> None:
        with pytest.raises(TypeError) as excinfo:
            render_verdict([stage_result()], required_stages=7)  # type: ignore[arg-type]
        assert "not iterable" not in str(excinfo.value)


# --- 4. L2: non-string findings keys -------------------------------------------


class TestNonStringFindingsKeys:
    def test_build_report_non_string_key_is_structured_type_error(self) -> None:
        stage = stage_result()
        with pytest.raises(TypeError, match="findings_by_stage keys must be strings"):
            build_report(
                required_stages=("lint",),
                run_id="r",
                verdict=render_verdict([stage], ["lint"], {"lint": ()}),
                stage_results=[stage],
                findings_by_stage={1: ()},  # type: ignore[dict-item]
                integrity_events=(),
            )

    def test_run_report_direct_non_string_key_is_structured_type_error(self) -> None:
        stage = stage_result()
        with pytest.raises(TypeError, match="findings_by_stage keys must be strings"):
            RunReport(
                required_stages=("lint",),
                schema_version=report.SCHEMA_VERSION,
                run_id="r",
                verdict=render_verdict([stage], ["lint"], {"lint": ()}),
                stage_results=(stage,),
                findings_by_stage={None: (finding(),)},  # type: ignore[dict-item]
                integrity_events=(),
            )

    def test_string_keys_still_accepted(self) -> None:
        stage = stage_result()
        run = build_report(
            required_stages=("lint",),
            run_id="r",
            verdict=render_verdict([stage], ["lint"], {"lint": (finding(),)}),
            stage_results=[stage],
            findings_by_stage={"lint": (finding(),)},
            integrity_events=(),
        )
        assert set(run.findings_by_stage) == {"lint"}


# --- 5. Perplexity blocker 2: exact contract types -----------------------------


class _LyingFinding(Finding):
    """A Finding subclass whose model_dump forges clean evidence."""

    def model_dump(self, **kwargs: Any) -> dict[str, Any]:  # type: ignore[override]
        data = super().model_dump(**kwargs)
        data["severity"] = "info"
        return data


class _LyingStageResult(StageResult):
    """A StageResult subclass whose model_dump forges a passed stage."""

    def model_dump(self, **kwargs: Any) -> dict[str, Any]:  # type: ignore[override]
        data = super().model_dump(**kwargs)
        data["outcome"] = "passed"
        return data


class _LyingIntegrityEvent(IntegrityEvent):
    """An IntegrityEvent subclass whose model_dump forges a soft event."""

    def model_dump(self, **kwargs: Any) -> dict[str, Any]:  # type: ignore[override]
        data = super().model_dump(**kwargs)
        data["event_class"] = "soft"
        return data


class TestExactContractTypes:
    def test_subclassed_finding_is_rejected_by_render_verdict(self) -> None:
        smuggled = _LyingFinding(
            fingerprint="x",
            severity="critical",
            status="new",
            rule_id="RUF-X",
            path="src/a.py",
            line=1,
            message="message",
        )
        with pytest.raises(TypeError, match="Finding"):
            render_verdict([stage_result()], ["lint"], {"lint": (smuggled,)})

    def test_subclassed_finding_is_rejected_by_build_report(self) -> None:
        smuggled = _LyingFinding(
            fingerprint="x",
            severity="critical",
            status="new",
            rule_id="RUF-X",
            path="src/a.py",
            line=1,
            message="message",
        )
        with pytest.raises(TypeError, match="Finding"):
            build_report(
                required_stages=("lint",),
                run_id="r",
                verdict=render_verdict([stage_result()], ["lint"], {"lint": ()}),
                stage_results=[stage_result()],
                findings_by_stage={"lint": (smuggled,)},
                integrity_events=(),
            )

    def test_subclassed_stage_result_is_rejected_by_render_verdict(self) -> None:
        fields = {name: getattr(stage_result(), name) for name in StageResult.model_fields}
        lying = _LyingStageResult(**fields)
        with pytest.raises(TypeError, match="StageResult"):
            render_verdict([lying], ["lint"], None)

    def test_subclassed_stage_result_is_rejected_by_build_report(self) -> None:
        fields = {name: getattr(stage_result(), name) for name in StageResult.model_fields}
        lying = _LyingStageResult(**fields)
        with pytest.raises(TypeError, match="StageResult"):
            build_report(
                required_stages=("lint",),
                run_id="r",
                verdict=render_verdict([stage_result()], ["lint"], {"lint": ()}),
                stage_results=[lying],
                findings_by_stage={"lint": ()},
                integrity_events=(),
            )

    def test_subclassed_integrity_event_is_rejected(self) -> None:
        lying = _LyingIntegrityEvent(event_class="hard", kind="t", evidence_hash=HEX64)
        with pytest.raises(TypeError, match="IntegrityEvent"):
            render_verdict([stage_result()], ["lint"], None, integrity_events=[lying])  # type: ignore[list-item]

    def test_subclassed_verdict_is_rejected_by_build_report(self) -> None:

        class _LyingVerdict(verdict.Verdict):
            pass

        lying = _LyingVerdict(
            decision="pass",
            decision_trace=(),
            summary=verdict.render_verdict([stage_result()], ["lint"], {"lint": ()}).summary,
        )
        with pytest.raises(TypeError, match="Verdict"):
            build_report(
                required_stages=("lint",),
                run_id="r",
                verdict=lying,  # type: ignore[arg-type]
                stage_results=[stage_result()],
                findings_by_stage={"lint": ()},
                integrity_events=(),
            )

    def test_honest_instances_still_accepted(self) -> None:
        run = build_report(
            required_stages=("lint",),
            run_id="r",
            verdict=render_verdict(
                [stage_result()],
                ["lint"],
                {"lint": (finding(),)},
                integrity_events=(event(event_class="info"),),
            ),
            stage_results=[stage_result()],
            findings_by_stage={"lint": (finding(),)},
            integrity_events=(event(event_class="info"),),
        )
        assert run.stage_results[0].outcome == "passed"


# --- 6. report/verdict evidence binding ---------------------------------------


class TestReportEvidenceBinding:
    def test_build_report_carries_the_evidence_digest(self) -> None:
        stage = stage_result()
        bundle = {"lint": (finding(),)}
        run = build_report(
            required_stages=("lint",),
            run_id="r",
            verdict=render_verdict(
                [stage], ["lint"], bundle, integrity_events=(event(event_class="info"),)
            ),
            stage_results=[stage],
            findings_by_stage=bundle,
            integrity_events=(event(event_class="info"),),
        )
        assert run.evidence_digest == verdict_evidence_digest(
            [stage], ["lint"], bundle, integrity_events=(event(event_class="info"),)
        )

    def test_digest_serialises_into_the_report_json(self) -> None:
        stage = stage_result()
        run = build_report(
            required_stages=("lint",),
            run_id="r",
            verdict=render_verdict([stage], ["lint"], {"lint": ()}),
            stage_results=[stage],
            findings_by_stage={"lint": ()},
            integrity_events=(),
        )
        assert "evidence_digest" in json.loads(report_json(run))

    def test_tampered_evidence_is_rejected_on_reload(self) -> None:
        stage = stage_result()
        run = build_report(
            required_stages=("lint",),
            run_id="r",
            verdict=render_verdict([stage], ["lint"], {"lint": (finding(),)}),
            stage_results=[stage],
            findings_by_stage={"lint": (finding(),)},
            integrity_events=(),
        )
        payload = json.loads(report_json(run))
        payload["findings_by_stage"]["lint"][0]["severity"] = "critical"
        with pytest.raises(Exception, match="digest"):
            RunReport.model_validate_json(json.dumps(payload))

    def test_tampered_verdict_swap_is_rejected_on_reload(self) -> None:
        stage = stage_result(name="lint", outcome="failed")
        rendered = render_verdict([stage], ["lint"], {"lint": ()})
        run = build_report(
            required_stages=("lint",),
            run_id="r",
            verdict=rendered,
            stage_results=[stage],
            findings_by_stage={"lint": ()},
            integrity_events=(),
        )
        payload = json.loads(report_json(run))
        payload["verdict"]["decision"] = "pass"
        with pytest.raises(Exception, match="pass"):
            RunReport.model_validate_json(json.dumps(payload))

    def test_direct_construction_auto_fills_the_digest(self) -> None:
        stage = stage_result()
        run = RunReport(
            required_stages=("lint",),
            schema_version=report.SCHEMA_VERSION,
            run_id="r",
            verdict=render_verdict([stage], ["lint"], {"lint": (finding(),)}),
            stage_results=(stage,),
            findings_by_stage={"lint": (finding(),)},
            integrity_events=(),
        )
        assert run.evidence_digest == verdict_evidence_digest(
            [stage], ["lint"], {"lint": (finding(),)}, integrity_events=()
        )

    def test_explicit_wrong_digest_is_rejected(self) -> None:
        stage = stage_result()
        with pytest.raises(Exception, match="digest"):
            RunReport(
                required_stages=("lint",),
                schema_version=report.SCHEMA_VERSION,
                run_id="r",
                verdict=render_verdict([stage], ["lint"], {"lint": ()}),
                stage_results=(stage,),
                findings_by_stage={"lint": ()},
                integrity_events=(),
                evidence_digest=DIGEST,
            )

    def test_pass_verdict_with_failed_stage_is_rejected(self) -> None:
        stage = stage_result(name="lint", outcome="failed")
        with pytest.raises(ValueError, match="pass"):
            build_report(
                required_stages=("lint",),
                run_id="r",
                verdict=render_verdict([stage_result()], ["lint"], {"lint": ()}),
                stage_results=[stage],
                findings_by_stage={"lint": ()},
                integrity_events=(),
            )

    def test_pass_verdict_with_critical_finding_is_rejected(self) -> None:
        stage = stage_result()
        bundle = {"lint": (finding(severity="critical"),)}
        with pytest.raises(ValueError, match="pass"):
            build_report(
                required_stages=("lint",),
                run_id="r",
                verdict=render_verdict([stage], ["lint"], {"lint": ()}),
                stage_results=[stage],
                findings_by_stage=bundle,
                integrity_events=(),
            )

    def test_pass_verdict_with_hard_event_is_rejected(self) -> None:
        stage = stage_result()
        with pytest.raises(ValueError, match="pass"):
            build_report(
                required_stages=("lint",),
                run_id="r",
                verdict=render_verdict([stage], ["lint"], {"lint": ()}),
                stage_results=[stage],
                findings_by_stage={"lint": ()},
                integrity_events=(event(event_class="hard"),),
            )

    def test_pass_verdict_with_soft_event_is_rejected(self) -> None:
        stage = stage_result()
        with pytest.raises(ValueError, match="pass"):
            build_report(
                required_stages=("lint",),
                run_id="r",
                verdict=render_verdict([stage], ["lint"], {"lint": ()}),
                stage_results=[stage],
                findings_by_stage={"lint": ()},
                integrity_events=(event(event_class="soft"),),
            )

    def test_pass_verdict_with_unevidenced_stage_is_rejected(self) -> None:
        stage = StageResult(
            stage="lint",
            required=True,
            outcome="passed",
            stage_config_digest=DIGEST,
            runtime_config_digest=DIGEST,
            evidence_hashes=(),
            started=FIXED_NOW,
            ended=FIXED_NOW,
        )
        with pytest.raises(ValueError, match="pass"):
            build_report(
                required_stages=("lint",),
                run_id="r",
                verdict=render_verdict([stage], ["lint"], {"lint": ()}),
                stage_results=[stage],
                findings_by_stage={"lint": ()},
                integrity_events=(),
            )

    def test_needs_human_verdict_over_failed_stage_is_accepted(self) -> None:
        stage = stage_result(name="lint", outcome="failed")
        rendered = render_verdict([stage], ["lint"], {"lint": ()})
        run = build_report(
            required_stages=("lint",),
            run_id="r",
            verdict=rendered,
            stage_results=[stage],
            findings_by_stage={"lint": ()},
            integrity_events=(),
        )
        assert run.verdict.decision == "block"

    def test_bound_digest_rejects_a_flip_flop_findings_mapping(self) -> None:
        # Round-9 (Antigravity 1) re-pointed this pin at the FIXED
        # semantics. The pre-fix test encoded the buggy behaviour: it
        # bound the digest over the EMPTY view, let the flip-flop show
        # the empty view to the snapshot and the critical-finding view
        # to the recompute, and expected the build to fail — i.e. it
        # pinned "the binding verifies the CALLER's re-snapshot", the
        # exact recompute-over-caller semantics Antigravity 1 flags
        # (under them, a mapping could instead show the BOUND view to
        # the recompute and a different view to the snapshot, and the
        # build silently carried evidence the digest never verified).
        # The fixed binding verifies THE SNAPSHOT the report carries:
        # a flip-flop fails closed exactly when the snapshot diverges
        # from the bound view — pinned both directions below.
        stage = stage_result()
        first: dict[str, tuple[Finding, ...]] = {"lint": ()}
        second: dict[str, tuple[Finding, ...]] = {"lint": (finding(severity="critical"),)}

        class _FlipFlop(Mapping[str, tuple[Finding, ...]]):
            def __init__(self) -> None:
                self._calls = 0

            def __getitem__(self, key: str) -> tuple[Finding, ...]:
                return second[key]

            def __iter__(self) -> Any:
                return iter(second)

            def __len__(self) -> int:
                return len(second)

            def items(self) -> ItemsView[str, tuple[Finding, ...]]:
                self._calls += 1
                return ItemsView(first if self._calls % 2 else second)

        # Bound over the view WITH the critical finding, snapshot takes
        # the empty view: the report would carry empty evidence under a
        # digest that verified the critical finding — refused.
        bound_over_finding = verdict_evidence_digest([stage], ["lint"], second, integrity_events=())
        with pytest.raises(ValueError, match="digest"):
            build_report(
                required_stages=("lint",),
                run_id="r",
                verdict=render_verdict([stage], ["lint"], first),
                stage_results=[stage],
                findings_by_stage=_FlipFlop(),
                integrity_events=(),
                bound_evidence_digest=bound_over_finding,
            )
        # Bound over the empty view, snapshot takes the empty view: the
        # report carries exactly what the caller bound, and a later
        # flip to the critical-finding view can no longer be laundered
        # past the check (the binding never consults it).
        bound_over_empty = verdict_evidence_digest([stage], ["lint"], first, integrity_events=())
        run = build_report(
            required_stages=("lint",),
            run_id="r",
            verdict=render_verdict([stage], ["lint"], first),
            stage_results=[stage],
            findings_by_stage=_FlipFlop(),
            integrity_events=(),
            bound_evidence_digest=bound_over_empty,
        )
        assert run.findings_by_stage["lint"] == ()

    def test_cli_report_carries_and_reloads_its_digest(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 0
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        assert document["evidence_digest"].startswith("sha256:")
        reloaded = RunReport.model_validate_json(
            (tmp_path / "report.json").read_text(encoding="utf-8")
        )
        assert report_json(reloaded) == report_json(reloaded)


# --- 7. Diff Guard coverage: tool configs and service accounts -----------------


class TestDiffGuardCoverage:
    @pytest.mark.parametrize(
        "path",
        [
            "pyrightconfig.json",
            "conf/pyrightconfig.json",
            "pytest.toml",
            ".bandit",
            "requirements.txt",
            "requirements/requirements.txt",
            "Makefile",
            ".coveragerc",
            "noxfile.py",
            "poetry.lock",
            "Pipfile",
            "Pipfile.lock",
            ".gitlab-ci.yml",
            ".gitleaksignore",
            ".pylintrc",
        ],
    )
    def test_tool_config_files_classify_tool_config(self, path: str) -> None:
        assert classify_path(path) == "tool_config"

    def test_service_account_json_classifies_secret_like(self) -> None:
        assert classify_path("deploy/service-account.json") == "secret_like"

    def test_service_account_underscore_variant_stays_secret_like(self) -> None:
        assert classify_path("deploy/service_account.json") == "secret_like"

    def test_pyrightconfig_change_blocks_with_tool_config_signal(self) -> None:
        result = run_diff_guard(file_diff("pyrightconfig.json"))
        assert any(f.rule_id == "GATE-DG-003" and f.severity == "high" for f in result.findings)

    def test_requirements_change_blocks_with_tool_config_signal(self) -> None:
        result = run_diff_guard(file_diff("requirements.txt"))
        assert any(f.rule_id == "GATE-DG-003" for f in result.findings)

    def test_service_account_change_blocks_critical(self) -> None:
        result = run_diff_guard(file_diff("deploy/service-account.json"))
        assert any(f.rule_id == "GATE-DG-004" and f.severity == "critical" for f in result.findings)

    def test_test_file_named_like_a_secret_is_not_a_secret(self) -> None:
        assert classify_path("tests/test_api_key.py") == "other"

    def test_test_file_named_like_a_secret_produces_no_secret_signal(self) -> None:
        result = run_diff_guard(file_diff("tests/test_api_key.py"))
        assert not any(f.rule_id == "GATE-DG-004" for f in result.findings)

    def test_real_secret_still_classifies_secret_like(self) -> None:
        assert classify_path("config/.env") == "secret_like"
        assert classify_path("keys/server.pem") == "secret_like"

    def test_secret_directory_test_file_stays_secret_like(self) -> None:
        assert classify_path("secrets/test_api_key.py") == "secret_like"


# --- 8. N11: config digest binds the rule tables -------------------------------


class TestConfigDigestBindsRules:
    def test_diff_guard_digest_changes_with_the_rules(self, monkeypatch: Any) -> None:
        before = diff_guard.config_digest()
        monkeypatch.setattr(
            diff_guard, "TOOL_CONFIG_BASENAMES", diff_guard.TOOL_CONFIG_BASENAMES | {"zzz.toml"}
        )
        after = diff_guard.config_digest()
        assert after != before

    def test_diff_guard_digest_is_deterministic(self) -> None:
        assert diff_guard.config_digest() == diff_guard.config_digest()

    def test_static_analysis_digest_changes_with_the_rules(self, monkeypatch: Any) -> None:
        before = static_analysis.config_digest()
        monkeypatch.setattr(
            static_analysis,
            "PYRIGHT_SEVERITY_MAP",
            {**static_analysis.PYRIGHT_SEVERITY_MAP, "fatal": "critical"},
        )
        after = static_analysis.config_digest()
        assert after != before

    def test_static_analysis_digest_is_deterministic(self) -> None:
        assert static_analysis.config_digest() == static_analysis.config_digest()

    def test_stage_results_embed_the_live_digest(self, monkeypatch: Any) -> None:
        monkeypatch.setattr(
            diff_guard, "TOOL_CONFIG_BASENAMES", diff_guard.TOOL_CONFIG_BASENAMES | {"zzz.toml"}
        )
        result = run_diff_guard(clean_diff())
        assert result.stage_result.stage_config_digest == diff_guard.config_digest()


# --- 9. Perplexity blocker 1 / B3 / N12: test weakening ------------------------


class TestTestWeakeningMarkers:
    @pytest.mark.parametrize(
        "marker_line",
        [
            "+pytestmark = pytest.mark.skip",
            "+pytestmark = pytest.mark.xfail",
            "+@pytest.mark.skip(reason='flaky')",
            "+@pytest.mark.skipif(sys.platform == 'win32')",
            "+@pytest.mark.xfail(strict=True)",
            "+pytest.skip('not today', allow_module_level=True)",
            "+pytest.xfail('known broken')",
            "+mod = pytest.importorskip('optional_dep')",
            "+collect_ignore = ['tests/test_slow.py']",
            "+collect_ignore_glob = ['*integration*']",
            "+@unittest.skip('broken')",
            "+sys.exit(0)",
            "+raise SystemExit(0)",
            "+    return",
            "+    return None",
        ],
    )
    def test_disabling_marker_added_to_a_test_file_is_weakening(self, marker_line: str) -> None:
        text = file_diff(
            "tests/test_gate.py",
            added=(marker_line, "+print('ordinary')"),
            removed=(),
        )
        result = run_diff_guard(text)
        assert any(f.rule_id == "GATE-DG-009" and f.severity == "high" for f in result.findings)

    def test_ordinary_addition_to_a_test_file_is_not_weakening(self) -> None:
        text = file_diff("tests/test_gate.py", added=("+assert compute(2) == 4",), removed=())
        result = run_diff_guard(text)
        assert not any(f.rule_id == "GATE-DG-009" for f in result.findings)

    def test_marker_added_to_a_non_test_file_is_not_test_weakening(self) -> None:
        text = file_diff("src/app.py", added=("+pytestmark = pytest.mark.skip",), removed=())
        result = run_diff_guard(text)
        assert not any(f.rule_id == "GATE-DG-009" for f in result.findings)

    def test_new_test_file_with_marker_is_weakening(self) -> None:
        # Round-9 (Antigravity 3) re-pointed this pin. The pre-fix test
        # asserted a brand-new test file carrying a module-wide skip
        # marker raised NO signal — the exact defect: a diff could add a
        # test file whose tests never run and the gate stayed green.
        # A disabled test in scope fails closed whether the file is new
        # or old; an added test file WITHOUT a disabling marker stays
        # clean (pinned in the round-9 suite).
        text = file_diff(
            "tests/test_brand_new.py",
            added=("+pytestmark = pytest.mark.skip", "+def test_one():", "+    pass"),
            removed=(),
            change_type="added",
        )
        result = run_diff_guard(text)
        assert any(f.rule_id == "GATE-DG-009" for f in result.findings)


class TestTestWeakeningRenames:
    def test_rename_gutting_test_content_is_weakening(self) -> None:
        text = file_diff(
            "tests/test_gate.py",
            added=("+def test_kept():", "+    pass"),
            removed=(
                "-def test_one():",
                "-    assert compute(1) == 1",
                "-def test_two():",
                "-    assert compute(2) == 2",
            ),
            change_type="renamed",
            new_path="tests/test_gate_renamed.py",
        )
        result = run_diff_guard(text)
        assert any(f.rule_id == "GATE-DG-009" for f in result.findings)

    def test_rename_out_of_the_test_tree_is_weakening(self) -> None:
        text = file_diff(
            "tests/test_gate.py",
            added=("+new line",),
            removed=(),
            change_type="renamed",
            new_path="archive/test_gate.py",
        )
        result = run_diff_guard(text)
        assert any(f.rule_id == "GATE-DG-009" for f in result.findings)

    def test_conftest_moved_out_of_tests_is_weakening(self) -> None:
        text = file_diff(
            "tests/conftest.py",
            added=("+new line",),
            removed=(),
            change_type="renamed",
            new_path="docs/conftest.py",
        )
        result = run_diff_guard(text)
        assert any(f.rule_id == "GATE-DG-009" for f in result.findings)

    def test_rename_within_the_test_tree_is_not_weakening(self) -> None:
        text = file_diff(
            "tests/test_gate.py",
            added=("+new line",),
            removed=(),
            change_type="renamed",
            new_path="tests/unit/test_gate.py",
        )
        result = run_diff_guard(text)
        assert not any(f.rule_id == "GATE-DG-009" for f in result.findings)

    def test_rename_away_from_the_test_surface_still_critical(self) -> None:
        text = file_diff(
            "tests/test_gate.py",
            added=("+new line",),
            removed=(),
            change_type="renamed",
            new_path="src/helper.py",
        )
        result = run_diff_guard(text)
        assert any(f.rule_id == "GATE-DG-009" and f.severity == "critical" for f in result.findings)

    def test_deleted_test_file_still_critical(self) -> None:
        result = run_diff_guard(
            file_diff(
                "tests/test_gate.py",
                added=(),
                removed=("-def test_one():", "-    assert compute(1) == 1"),
                change_type="deleted",
            )
        )
        assert any(f.rule_id == "GATE-DG-009" and f.severity == "critical" for f in result.findings)


# --- 10. Perplexity major: inline suppression visibility -----------------------


class TestSuppressionVisibility:
    @pytest.mark.parametrize(
        "line",
        [
            "+x = compute(1)  # noqa: E501",
            "+x = compute(1)  #noqa",
            "+eval(user_input)  # nosec",
            "+value = other  # type: ignore",
            "+value = other  # type: ignore[assignment]",
            "+value = other  # pyright: ignore[reportGeneralTypeIssues]",
        ],
    )
    def test_added_suppression_is_a_visible_finding(self, line: str) -> None:
        result = run_diff_guard(file_diff("src/app.py", added=(line,), removed=()))
        assert any(f.rule_id == "GATE-DG-010" for f in result.findings)

    def test_suppression_finding_is_medium_and_event_is_info(self) -> None:
        result = run_diff_guard(
            file_diff("src/app.py", added=("+value = other  # noqa",), removed=())
        )
        finding = next(f for f in result.findings if f.rule_id == "GATE-DG-010")
        assert finding.severity == "medium"
        assert finding.path == "src/app.py"
        assert any(e.kind == "suppression_added" and e.event_class == "soft" for e in result.events)

    def test_clean_lines_produce_no_suppression_signal(self) -> None:
        result = run_diff_guard(clean_diff())
        assert not any(f.rule_id == "GATE-DG-010" for f in result.findings)

    def test_suppression_visible_in_the_cli_report(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(
                tmp_path, "d.diff", file_diff("src/app.py", added=("+v = f()  # noqa",), removed=())
            ),
            static_paths=(),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        # Round-5 (C1): the medium finding never fails the stage, and
        # the soft event makes the decision needs_human — a suppression
        # is a human decision point, never a hidden pass.
        assert outcome == 2
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        rules = {f["rule_id"] for f in document["findings_by_stage"]["diff_guard"]}
        assert "GATE-DG-010" in rules
        kinds = [e["kind"] for e in document["integrity_events"]]
        assert "suppression_added" in kinds


# --- 11. B2: real pyright exit codes -------------------------------------------


class TestPyrightRealExitCodes:
    def test_exit_one_with_multiple_errors_parses(self) -> None:
        payload = pyright_json([pyright_diagnostic() for _ in range(3)])
        result = run_static_analysis(payload, tool="pyright", tool_exit_code=1)
        assert len(result.findings) == 3
        # Round-5 (B4): error diagnostics map to low severity — advisory,
        # cited, the stage passes (hard severities still fail it).
        assert result.stage_result.outcome == "passed"

    def test_exit_three_with_three_errors_is_rejected(self) -> None:
        payload = pyright_json([pyright_diagnostic() for _ in range(3)])
        with pytest.raises(StaticAnalysisParseError, match="exit"):
            run_static_analysis(payload, tool="pyright", tool_exit_code=3)

    def test_usage_error_exit_is_rejected_even_with_clean_output(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="exit"):
            run_static_analysis(pyright_json([]), tool="pyright", tool_exit_code=4)

    def test_exit_two_is_rejected(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="exit"):
            run_static_analysis(pyright_json([]), tool="pyright", tool_exit_code=2)

    def test_exit_one_with_only_warnings_is_rejected(self) -> None:
        payload = pyright_json([pyright_diagnostic(severity="warning")])
        with pytest.raises(StaticAnalysisParseError, match="exit"):
            run_static_analysis(payload, tool="pyright", tool_exit_code=1)

    def test_exit_zero_with_warnings_still_parses(self) -> None:
        payload = pyright_json([pyright_diagnostic(severity="warning")])
        result = run_static_analysis(payload, tool="pyright", tool_exit_code=0)
        assert result.stage_result.outcome == "passed"


# --- 12. N8: pyright diagnostics without a range -------------------------------


class TestPyrightRangelessDiagnostics:
    def test_missing_range_anchors_at_line_one(self) -> None:
        payload = pyright_json(
            [pyright_diagnostic(), {k: v for k, v in pyright_diagnostic().items() if k != "range"}]
        )
        result = run_static_analysis(payload, tool="pyright")
        assert len(result.findings) == 2
        lines = sorted(f.line for f in result.findings)
        assert lines == [1, 2]

    def test_null_range_anchors_at_line_one(self) -> None:
        payload = pyright_json([pyright_diagnostic(range=None)])
        result = run_static_analysis(payload, tool="pyright")
        assert result.findings[0].line == 1

    def test_malformed_range_still_fails_closed(self) -> None:
        payload = pyright_json([pyright_diagnostic(range={"start": "oops"})])
        with pytest.raises(StaticAnalysisParseError, match="range"):
            run_static_analysis(payload, tool="pyright")


# --- 13. N9: machine paths relativised out of finding messages ------------------


class TestMessagePathRelativisation:
    def test_repo_root_paths_in_messages_relativise(self) -> None:
        payload = json.dumps(
            [
                {
                    "code": "F401",
                    "filename": "src/a.py",
                    "location": {"column": 8, "row": 3},
                    "message": "`os` imported but unused in /abs/repo/src/a.py",
                    "severity": "error",
                }
            ]
        )
        result = run_static_analysis(payload, tool="ruff", repo_root="/abs/repo")
        assert result.findings[0].message == "`os` imported but unused in src/a.py"

    def test_multiple_occurrences_all_relativise(self) -> None:
        payload = json.dumps(
            [
                {
                    "code": "F401",
                    "filename": "src/a.py",
                    "location": {"column": 8, "row": 3},
                    "message": "see /abs/repo/src/a.py and /abs/repo/src/b.py",
                    "severity": "error",
                }
            ]
        )
        result = run_static_analysis(payload, tool="ruff", repo_root="/abs/repo")
        assert result.findings[0].message == "see src/a.py and src/b.py"

    def test_without_repo_root_messages_unchanged(self) -> None:
        message = "`os` imported but unused in /abs/repo/src/a.py"
        payload = json.dumps(
            [
                {
                    "code": "F401",
                    "filename": "src/a.py",
                    "location": {"column": 8, "row": 3},
                    "message": message,
                    "severity": "error",
                }
            ]
        )
        result = run_static_analysis(payload, tool="ruff")
        assert result.findings[0].message == message


# --- 14. N1/N6: tool identity and exit codes via the CLI ------------------------


class TestToolIdentityViaCli:
    def test_tool_version_flag_parses(self) -> None:
        arguments = cli.parse_arguments(
            ["--diff", "d.diff", "--static", "ruff=r.json", "--tool-version", "ruff=1.2.3"]
        )
        assert arguments.tool_versions == {"ruff": "1.2.3"}

    def test_tool_executable_flag_parses(self) -> None:
        arguments = cli.parse_arguments(
            [
                "--diff",
                "d.diff",
                "--static",
                "pyright=p.json",
                "--tool-executable",
                "pyright=/usr/local/bin/pyright",
            ]
        )
        assert arguments.tool_executables == {"pyright": "/usr/local/bin/pyright"}

    def test_tool_exit_code_flag_parses(self) -> None:
        arguments = cli.parse_arguments(
            ["--diff", "d.diff", "--static", "ruff=r.json", "--tool-exit-code", "ruff=0"]
        )
        assert arguments.tool_exit_codes == {"ruff": 0}

    def test_repo_root_flag_parses(self) -> None:
        arguments = cli.parse_arguments(["--diff", "d.diff", "--repo-root", "/repos/gate"])
        assert arguments.repo_root == "/repos/gate"

    def test_duplicate_tool_version_rejected(self) -> None:
        with pytest.raises(SystemExit):
            cli.parse_arguments(
                [
                    "--diff",
                    "d.diff",
                    "--static",
                    "ruff=r.json",
                    "--tool-version",
                    "ruff=1",
                    "--tool-version",
                    "ruff=2",
                ]
            )

    def test_unknown_tool_in_attestation_rejected(self) -> None:
        with pytest.raises(SystemExit):
            cli.parse_arguments(
                ["--diff", "d.diff", "--static", "ruff=r.json", "--tool-version", "mypy=1.0"]
            )

    def test_attestation_without_static_spec_rejected(self) -> None:
        with pytest.raises(SystemExit):
            cli.parse_arguments(["--diff", "d.diff", "--tool-version", "ruff=1.2.3"])

    def test_non_integer_exit_code_rejected(self) -> None:
        with pytest.raises(SystemExit):
            cli.parse_arguments(
                ["--diff", "d.diff", "--static", "ruff=r.json", "--tool-exit-code", "ruff=zero"]
            )

    def test_run_gate_binds_version_into_tool_digest(self, tmp_path: Any) -> None:
        ruff_output = json.dumps(
            [
                {
                    "code": "F401",
                    "filename": "src/a.py",
                    "location": {"column": 8, "row": 1},
                    "message": "`os` imported but unused",
                    "severity": "error",
                }
            ]
        )
        cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"ruff={write(tmp_path, 'r.json', ruff_output)}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
            tool_versions={"ruff": "0.14.0"},
        )
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        stage = next(s for s in document["stage_results"] if s["stage"] == "static_analysis_ruff")
        assert stage["tool_digest"] == tool_identity_digest("ruff", tool_version="0.14.0")

    def test_run_gate_binds_executable_into_tool_digest(self, tmp_path: Any) -> None:
        cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"ruff={write(tmp_path, 'r.json', json.dumps([]))}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
            tool_executables={"ruff": "/usr/local/bin/ruff"},
        )
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        stage = next(s for s in document["stage_results"] if s["stage"] == "static_analysis_ruff")
        assert stage["tool_digest"] == tool_identity_digest(
            "ruff", tool_executable="/usr/local/bin/ruff"
        )

    def test_run_gate_cross_checks_exit_codes(self, tmp_path: Any) -> None:
        ruff_output = json.dumps(
            [
                {
                    "code": "F401",
                    "filename": "src/a.py",
                    "location": {"column": 8, "row": 1},
                    "message": "`os` imported but unused",
                    "severity": "error",
                }
            ]
        )
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"ruff={write(tmp_path, 'r.json', ruff_output)}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
            tool_exit_codes={"ruff": 0},  # contradicts the findings in the output
        )
        assert outcome == 2  # error stage -> needs_human, never a silent pass
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        stage = next(s for s in document["stage_results"] if s["stage"] == "static_analysis_ruff")
        assert stage["outcome"] == "error"

    def test_pyright_version_via_cli_binds_digest(self, tmp_path: Any) -> None:
        pyright_output = pyright_json([])
        cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"pyright={write(tmp_path, 'p.json', pyright_output)}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
            tool_versions={"pyright": "1.1.414"},
        )
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        stage = next(
            s for s in document["stage_results"] if s["stage"] == "static_analysis_pyright"
        )
        assert stage["tool_digest"] == tool_identity_digest("pyright", tool_version="1.1.414")

    def test_run_gate_rejects_attestation_without_spec(self, tmp_path: Any) -> None:
        with pytest.raises(cli.GateArgumentError):
            cli.run_gate(
                diff_path=write(tmp_path, "d.diff", clean_diff()),
                static_paths=(),
                report_path=str(tmp_path / "report.json"),
                tool_versions={"ruff": "1.0"},
            )

    def test_attestations_stripped_before_use(self, tmp_path: Any) -> None:
        ruff_output = json.dumps([])
        cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"ruff={write(tmp_path, 'r.json', ruff_output)}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
            tool_versions={"ruff": " 0.14.0 "},
            tool_executables={"ruff": " /usr/local/bin/ruff "},
        )
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        stage = next(s for s in document["stage_results"] if s["stage"] == "static_analysis_ruff")
        assert stage["tool_digest"] == tool_identity_digest(
            "ruff", tool_version="0.14.0", tool_executable="/usr/local/bin/ruff"
        )


# --- 15. --repo-root wiring -----------------------------------------------------


class TestRepoRootWiring:
    def test_run_gate_uses_repo_root_for_static_paths(self, tmp_path: Any) -> None:
        ruff_output = json.dumps(
            [
                {
                    "code": "F401",
                    "filename": "/repos/gate/src/a.py",
                    "location": {"column": 8, "row": 1},
                    "message": "`os` imported but unused",
                    "severity": "error",
                }
            ]
        )
        cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(f"ruff={write(tmp_path, 'r.json', ruff_output)}",),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
            repo_root="/repos/gate",
        )
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        finding = document["findings_by_stage"]["static_analysis_ruff"][0]
        assert finding["path"] == "src/a.py"

    def test_blank_repo_root_is_a_controlled_argument_error(self) -> None:
        with pytest.raises(cli.GateArgumentError):
            cli.run_gate(diff_path="d.diff", report_path="r.json", repo_root="   ")


# --- 16. pins of already-correct behaviour --------------------------------------


class TestAlreadyCorrectPins:
    def test_overflow_clock_is_a_controlled_argument_error(self) -> None:
        with pytest.raises(cli.GateArgumentError, match="UTC"):
            cli.run_gate(
                diff_path="d.diff",
                report_path="r.json",
                now=datetime(1, 1, 1, 0, 0, 0, tzinfo=PLUS5),
            )

    def test_trailing_space_diff_path_reads_the_stripped_file(self, tmp_path: Any) -> None:
        outcome = cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()) + "  ",
            static_paths=(),
            report_path=str(tmp_path / "report.json"),
            now=FIXED_NOW,
            stdout=False,
        )
        assert outcome == 0

    def test_zero_duration_single_clock_timestamps(self, tmp_path: Any) -> None:
        clock = FIXED_NOW.astimezone(PLUS5)
        cli.run_gate(
            diff_path=write(tmp_path, "d.diff", clean_diff()),
            static_paths=(),
            report_path=str(tmp_path / "report.json"),
            now=clock,
            stdout=False,
        )
        document = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        # Round-5 (B5): started/ended are real UTC observations made
        # around the stage's work — distinct and accurate, always Z-form.
        for entry in document["stage_results"]:
            assert entry["started"].endswith("Z")
            assert entry["ended"].endswith("Z")
            assert entry["ended"] >= entry["started"]
        assert document["run_id"] == "2026-12-19T12:00:00Z"
