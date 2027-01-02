"""Session 5 round-8 consolidated review hardening (tests written first).

This file maps onto the round-8 consolidated review (review notes H1-H2, M1-M3,
L1-L7; review notes D1-D4) on the pushed PR head
``0db9537ea094e09e3369e73c1532f475c0aedbe0`` (tree
``ab8927e713d27300397e1f03c7ebcc503a37040e``; 1397 tests green, the
five gates clean at the baseline, reproduced locally before this suite
was written). Every genuinely new expectation below is verified RED
against that starting head BEFORE the fixes land; tests that pin
already-correct behaviour are labelled "(pin)". Existing tests that
pinned superseded behaviour are aligned in the same commits as the
fixes, each justified finding-by-finding in the round-8 disposition
table in NOW.md.

Finding clusters:

- H1 (blocking) — the alias/getattr disabled-test spellings still
  passed the real CLI at the starting head: ``from pytest import mark
  as m`` with ``pytestmark = m.skip`` / ``pytestmark = [m.xfail]``,
  ``d = m.skip`` with ``@d``, the inline ``@getattr(pytest, 'mark').skip``
  decorator, and ``g = getattr(pytest, 'mark')`` with ``pytestmark =
  g.skip``. Every one must block through the real CLI, while the
  legitimate alias use (``@m.parametrize``, ``@g.parametrize``) must
  still pass — both directions pinned (the round-7 false-positive fix
  is not reverted).
- H2 — ``pytest.param(..., marks=pytest.mark.skip)`` /
  ``marks=pytest.mark.xfail`` and the string-form hook injection
  ``request.node.add_marker('xfail')`` must block through the real CLI.
- M1 — ``__test__: bool = False`` (annotated), two weakening marks on
  one line inside a multiline pytestmark (BOTH must be detected, not
  one and not neither), and ``tc.skipTest(...)`` with a receiver that
  is not self/cls.
- M2 — ``RunReport.model_json_schema(mode='serialization')`` returned
  ``{}`` (a round-7 regression from the wrap model serializer): the
  full schema must be restored while tamper refusal stays.
- M3 / D2 — the PR-body evidence must cite a reachable exact head
  (``b3b71b1`` was never in the coordinator-relaunched history), and
  the current replacement text must live in the repo docs.
- L1 — the self-gate figures must be re-measured at the round-8 final
  state and documented with the literal output (the round-7 figure
  does not match the current tree).
- L2 — ``@app.skip_auth_for_health`` must not be flagged (exact
  disabling names, not ``skip*`` prefixes).
- L3 — re-enable comments are not suppressions: ``# isort:on``,
  ``# isort:split`` and ``#yapf:enable`` must raise nothing.
- L4 — the ``Typing :: Typed`` classifier must be backed by a shipped
  ``py.typed``; the built wheel contents are tested.
- L5 — the ``items[:] = []`` collection-clearing mutation rule gains
  a pin.
- L6 — NOW.md's stale "Python >= 3.12" claim and the coverage-
  pragma misspelling ("pra" + "grams") in a diff_guard comment.
- L7 — the README pyright badge must be well formed.
- D1 — the run binding is deliberately non-deterministic (it binds
  the wall-clock run id and stage timing); the DECISION evidence must
  be replay-identical for identical inputs, with the separation
  pinned by test and stated honestly in the docs.
- D3 — the report docstring's stale "pinned literal gate-report/2"
  claim.
- D4 — the execution-limits review's unverified themes re-verified: malformed
  build_report inputs, error-stage digest determinism, symlinked
  parent paths (already pinned round-2), ``--stdout`` (already
  pinned) and the TOCTOU posture documented honestly.

Fixture convention (self-gating, rounds 5-7 carried over): the literal
spellings of weakening markers and suppression comments are ASSEMBLED
from fragments (``_spell``) so this file's own added lines never match
Diff Guard's marker rules — the detector itself is never weakened; the
indirection is explicit, narrow (this file only) and auditable.

Run: ``uv run pytest``.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import zipfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import TypeAdapter
from pydantic_core import to_json

from gate_core import cli
from gate_core.contracts import StageResult
from gate_core.diff_guard import run_diff_guard
from gate_core.report import RunReport, build_report, report_json
from gate_core.verdict import render_verdict

FIXED_NOW: datetime = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)
HEX64: str = "c" * 64
DIGEST: str = f"sha256:{HEX64}"
UTC_RUN_ID: str = "2026-12-24T12:00:00Z"
REPO_ROOT: Path = Path(__file__).resolve().parents[1]


def _spell(*parts: str) -> str:
    """Assemble a marker/suppression literal from fragments (self-gating)."""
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


def make_run(run_id: str = UTC_RUN_ID, **overrides: Any) -> RunReport:
    """An honest report over one passed stage (verdict = real render)."""
    stages = [make_stage_result()]
    data: dict[str, Any] = {
        "run_id": run_id,
        "required_stages": ("diff_guard",),
        "stage_results": stages,
        "findings_by_stage": {"diff_guard": ()},
        "integrity_events": (),
    }
    data.update(overrides)
    if "verdict" not in overrides:
        data["verdict"] = render_verdict(stages, ("diff_guard",), {}, integrity_events=())
    return build_report(**data)


def make_modified_diff(path: str, added: Sequence[str]) -> str:
    """A valid in-place modification diff for ``path``."""
    context = ("keep1", "keep2")
    tail = "keep3"
    added_lines = list(added)
    old_body = [*context, tail]
    new_body = [*context, *added_lines, tail]
    lines = [
        f"diff --git a/{path} b/{path}",
        f"--- a/{path}",
        f"+++ b/{path}",
        f"@@ -1,{len(old_body)} +1,{len(new_body)} @@",
    ]
    lines += [" " + line for line in context]
    lines += ["+" + line for line in added_lines]
    lines += [" " + tail]
    return "\n".join(lines) + "\n"


def write_file(tmp_path: Path, name: str, text: str) -> str:
    target = tmp_path / name
    target.write_text(text, encoding="utf-8")
    return str(target)


def run_cli(tmp_path: Path, added: Sequence[str]) -> int:
    """The REAL CLI over a modified tests/test_a.py diff."""
    diff = make_modified_diff("tests/test_a.py", added)
    return cli.run_gate(
        diff_path=write_file(tmp_path, "d.diff", diff),
        report_path=str(tmp_path / "r.json"),
        now=FIXED_NOW,
    )


def signals(added: Sequence[str], rule: str = "GATE-DG-009") -> list[str]:
    """The matched-fragment messages for one diff (DG-009 by default)."""
    result = run_diff_guard(make_modified_diff("tests/test_a.py", added))
    return [f.message for f in result.findings if f.rule_id == rule]


# ---------------------------------------------------------------------------
# H1 (blocking). Alias and getattr disabled-test spellings
# ---------------------------------------------------------------------------

_H1_SCENARIOS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "aliased mark import with pytestmark assignment",
        (
            _spell("from", " pytest", " import", " mark", " as m"),
            _spell("pytestmark", " = m.skip"),
        ),
    ),
    (
        "aliased mark import with bracketed pytestmark",
        (
            _spell("from", " pytest", " import", " mark", " as m"),
            _spell("pytestmark", " = [", "m", ".xfail", "]"),
        ),
    ),
    (
        "alias bound from an alias then used as a decorator",
        (
            _spell("from", " pytest", " import", " mark", " as m"),
            _spell("d", " = m.skip"),
            "@" + _spell("d"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "inline getattr mark decorator",
        (
            "@" + _spell("get", "attr(pytest, ", "'mark')", ".skip"),
            "def test_a():",
            "    assert 1 == 2",
        ),
    ),
    (
        "getattr-bound alias with pytestmark assignment",
        (
            _spell("g", " = ", "get", "attr(pytest, ", "'mark')"),
            _spell("pytestmark", " = g.skip"),
        ),
    ),
)


class TestAliasAndGetattrSpellingsRound8:
    """Every alias/getattr disabling spelling blocks the run."""

    @pytest.mark.parametrize(
        ("label", "added"),
        _H1_SCENARIOS,
        ids=[s[0] for s in _H1_SCENARIOS],
    )
    def test_spelling_signals_weakening(self, label: str, added: tuple[str, ...]) -> None:
        result = run_diff_guard(make_modified_diff("tests/test_a.py", added))
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"], (
            f"alias/getattr spelling not detected: {label}"
        )

    @pytest.mark.parametrize(
        ("label", "added"),
        _H1_SCENARIOS,
        ids=[s[0] for s in _H1_SCENARIOS],
    )
    def test_spelling_blocks_the_real_cli(
        self, tmp_path: Path, label: str, added: tuple[str, ...]
    ) -> None:
        assert run_cli(tmp_path, added) == 1, f"a disabled test passed the real CLI: {label}"

    def test_getattr_decorator_blocks_through_cli_main(self, tmp_path: Path) -> None:
        added = (
            "@" + _spell("get", "attr(pytest, ", "'mark')", ".skip"),
            "def test_a():",
            "    assert 1 == 2",
        )
        diff = make_modified_diff("tests/test_a.py", added)
        code = cli.main(
            ["--diff", write_file(tmp_path, "d.diff", diff), "--report", str(tmp_path / "r.json")]
        )
        assert code == 1


class TestLegitimateAliasUseStillPassesRound8:
    """The false-positive fix must not be reverted (H1, both directions)."""

    @pytest.mark.parametrize(
        "added",
        [
            (
                _spell("from", " pytest", " import", " mark", " as m"),
                "@" + _spell("m", ".parametrize") + '("arg", [1])',
            ),
            (
                _spell("m", " = ", "pytest", ".mark"),
                "@" + _spell("m", ".parametrize") + '("a", [1])',
            ),
            (
                _spell("g", " = ", "get", "attr(pytest, ", "'mark')"),
                "@" + _spell("g", ".parametrize") + '("a", [1])',
            ),
            (
                _spell("from", " pytest", " import", " mark", " as m"),
                "@" + _spell("m", ".parametrize") + '("a", [1])',
                "def test_a(arg):",
                "    assert arg",
            ),
        ],
        ids=["imported-alias", "bound-alias", "getattr-alias", "imported-alias-full"],
    )
    def test_legitimate_alias_use_is_not_weakening(self, added: tuple[str, ...]) -> None:
        result = run_diff_guard(make_modified_diff("tests/test_a.py", added))
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_parametrize_alias_scenario_passes_the_real_cli(self, tmp_path: Path) -> None:
        added = (
            _spell("from", " pytest", " import", " mark", " as m"),
            "@" + _spell("m", ".parametrize") + '("arg", [1, 2])',
            "def test_a(arg):",
            "    assert arg",
        )
        assert run_cli(tmp_path, added) == 0

    def test_disabling_alias_still_blocks_through_the_real_cli(self, tmp_path: Path) -> None:
        added = (
            _spell("from", " pytest", " import", " mark", " as m"),
            "@" + _spell("m", ".skip"),
            "def test_a():",
            "    assert 1 == 2",
        )
        assert run_cli(tmp_path, added) == 1


# ---------------------------------------------------------------------------
# H2. pytest.param(marks=...) and string-form hook injections
# ---------------------------------------------------------------------------


class TestParamMarksAndStringMarkersRound8:
    """marks= disabling and string-form marker injections block."""

    @pytest.mark.parametrize(
        "added",
        [
            (
                "@" + _spell("pytest", ".mark", ".parametrize"),
                "    " + _spell("pytest", ".param", "(1, marks=", "pytest", ".mark", ".skip", ")"),
            ),
            (
                "@" + _spell("pytest", ".mark", ".parametrize"),
                "    " + _spell("pytest", ".param", "(1, marks=", "pytest", ".mark", ".xfail", ")"),
            ),
            (
                "@" + _spell("pytest", ".mark", ".parametrize"),
                "    " + _spell("pytest", ".param", "(1, marks=", "m", ".skip", ")"),
            ),
            (
                "def test_a(request):",
                "    " + _spell("request", ".node.", "add_", "marker(", "'xfail'", ")"),
            ),
            (
                "def test_a(request):",
                "    " + _spell("request", ".apply", "marker(", "'skip'", ")"),
            ),
        ],
        ids=[
            "marks-skip",
            "marks-xfail",
            "marks-aliased",
            "add-marker-string",
            "applymarker-string",
        ],
    )
    def test_marks_and_string_injections_signal(self, added: tuple[str, ...]) -> None:
        result = run_diff_guard(make_modified_diff("tests/test_a.py", added))
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    @pytest.mark.parametrize(
        "added",
        [
            (
                "@" + _spell("pytest", ".mark", ".parametrize"),
                "    " + _spell("pytest", ".param", "(1, marks=", "pytest", ".mark", ".skip", ")"),
            ),
            (
                "def test_a(request):",
                "    " + _spell("request", ".node.", "add_", "marker(", "'xfail'", ")"),
            ),
        ],
        ids=["marks-skip-cli", "add-marker-string-cli"],
    )
    def test_marks_and_string_injections_block_the_real_cli(
        self, tmp_path: Path, added: tuple[str, ...]
    ) -> None:
        assert run_cli(tmp_path, added) == 1

    def test_legitimate_marks_are_not_weakening(self) -> None:
        # A custom (non-disabling) mark inside marks= is legitimate use.
        added = (
            "@" + _spell("pytest", ".mark", ".parametrize"),
            "    " + _spell("pytest", ".param", "(1, marks=", "pytest", ".mark", ".slow", ")"),
        )
        result = run_diff_guard(make_modified_diff("tests/test_a.py", added))
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]


# ---------------------------------------------------------------------------
# M1. Annotated __test__, two marks on one line, any-receiver skipTest
# ---------------------------------------------------------------------------


class TestWeakeningFormsRound8:
    """The three M1 forms, plus the L5 collection-clearing pin."""

    def test_annotated_test_dunder_assignment_signals(self) -> None:
        added = (_spell("__test__", ": bool = False"),)
        result = run_diff_guard(make_modified_diff("tests/test_a.py", added))
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_annotated_test_dunder_blocks_the_real_cli(self, tmp_path: Path) -> None:
        assert run_cli(tmp_path, (_spell("__test__", ": bool = False"),)) == 1

    def test_two_weakening_marks_on_one_line_are_both_detected(self) -> None:
        # M1: a multiline pytestmark item line carrying BOTH a skip and
        # an xfail mark must detect BOTH — two distinct findings, each
        # naming its matched fragment, never one and never neither.
        added = (
            _spell("pytestmark", " = ["),
            "    " + _spell("pytest", ".mark", ".skip", ", ", "pytest", ".mark", ".xfail", ","),
            "]",
            "def test_a():",
            "    assert 1 == 2",
        )
        result = run_diff_guard(make_modified_diff("tests/test_a.py", added))
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert len(weakened) == 2, [f.message for f in weakened]
        fragments = " ".join(f.message for f in weakened)
        assert _spell("pytest", ".mark", ".skip") in fragments
        assert _spell("pytest", ".mark", ".xfail") in fragments

    def test_two_marks_on_one_line_block_the_real_cli(self, tmp_path: Path) -> None:
        added = (
            _spell("pytestmark", " = ["),
            "    " + _spell("pytest", ".mark", ".skip", ", ", "pytest", ".mark", ".xfail", ","),
            "]",
            "def test_a():",
            "    assert 1 == 2",
        )
        assert run_cli(tmp_path, added) == 1

    @pytest.mark.parametrize(
        "receiver",
        ["tc", "case", "testcase", "self", "cls"],
    )
    def test_skip_test_with_any_receiver_signals(self, receiver: str) -> None:
        added = (_spell(receiver, ".skip", "Test('skip me')"),)
        result = run_diff_guard(make_modified_diff("tests/test_a.py", added))
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"], receiver

    def test_non_self_skip_test_blocks_the_real_cli(self, tmp_path: Path) -> None:
        assert run_cli(tmp_path, (_spell("tc", ".skip", "Test('skip me')"),)) == 1

    def test_collection_clearing_by_slice_assignment_signals(self) -> None:
        # L5: the ``items[:] = []`` mutation rule is pinned.
        added = ("    " + _spell("items", "[:", "] = []"),)
        result = run_diff_guard(make_modified_diff("tests/test_a.py", added))
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_single_marker_still_yields_one_finding_pin(self) -> None:
        added = ("@" + _spell("mark", ".skip"),)
        weakened = signals(added)
        assert len(weakened) == 1
        assert _spell("mark", ".skip") in weakened[0]


# ---------------------------------------------------------------------------
# L2. Exact disabling names, not skip* prefixes
# ---------------------------------------------------------------------------


class TestExactDisablingNamesRound8:
    """skip-prefixed legitimate names are not weakening spellings."""

    def test_skip_prefixed_method_decorator_is_not_flagged(self) -> None:
        added = ("@" + _spell("app", ".skip", "_auth_for_health"),)
        result = run_diff_guard(make_modified_diff("tests/test_a.py", added))
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    @pytest.mark.parametrize(
        "added",
        [
            ("@" + _spell("app", ".skip", "_auth_for_health"),),
            ("@" + _spell("r", ".skip", "If_env_set"),),
            ("    y = " + _spell("repo", ".skip", "_empty_rows"),),
            ("    z = " + _spell("cache", ".skip", "_warmup"),),
        ],
        ids=["decorator", "decorator-suffix", "assignment-suffix", "assignment-suffix-2"],
    )
    def test_skip_suffixed_names_are_not_flagged(self, added: tuple[str, ...]) -> None:
        result = run_diff_guard(make_modified_diff("tests/test_a.py", added))
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    @pytest.mark.parametrize(
        "added",
        [
            ("@" + _spell("ut", ".skip", "If(True)"),),
            ("@" + _spell("unittest", ".skip", "Unless(False)"),),
            ("@" + _spell("mark", ".skip", "if(True)"),),
            ("@" + _spell("m", ".xfail"),),
            ("@" + _spell("unittest", ".expected", "Failure"),),
        ],
        ids=["ut-skipIf", "ut-skipUnless", "mark-skipif", "m-xfail", "ut-expectedFailure"],
    )
    def test_exact_disabling_decorators_still_signal(self, added: tuple[str, ...]) -> None:
        result = run_diff_guard(make_modified_diff("tests/test_a.py", added))
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"]


# ---------------------------------------------------------------------------
# L3. Re-enable comments are not suppressions
# ---------------------------------------------------------------------------


class TestReEnableCommentsRound8:
    """isort:on / isort:split / yapf:enable raise nothing."""

    @pytest.mark.parametrize(
        "comment",
        [
            _spell("#", " isort", ":on"),
            _spell("#", " isort", ": split"),
            _spell("#", "yapf", ":enable"),
        ],
        ids=["isort-on", "isort-split", "yapf-enable"],
    )
    def test_re_enable_comments_raise_no_suppression(self, comment: str) -> None:
        result = run_diff_guard(make_modified_diff("src/a.py", (comment,)))
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-010"]
        assert not [e for e in result.events if e.kind == "suppression_added"]

    @pytest.mark.parametrize(
        "comment",
        [
            _spell("#", " isort", ": skip"),
            _spell("#", " isort", ": skip_file"),
            _spell("#", " isort", ": off"),
            _spell("#", " yapf", ": disable"),
            _spell("#", " yapf", ": disable=determine"),
        ],
        ids=["isort-skip", "isort-skip-file", "isort-off", "yapf-disable", "yapf-disable-arg"],
    )
    def test_disabling_directives_still_suppress(self, comment: str) -> None:
        result = run_diff_guard(make_modified_diff("src/a.py", (comment,)))
        assert [f for f in result.findings if f.rule_id == "GATE-DG-010"]


# ---------------------------------------------------------------------------
# M2. The serialization JSON schema is restored
# ---------------------------------------------------------------------------


class TestSerializationSchemaRestoredRound8:
    """model_json_schema(mode='serialization') returns the full schema."""

    def test_serialization_schema_has_the_full_model_shape(self) -> None:
        schema = RunReport.model_json_schema(mode="serialization")
        assert schema, "the serialization schema must not be empty"
        assert schema.get("type") == "object"
        properties = schema.get("properties", {})
        validation = RunReport.model_json_schema(mode="validation")
        assert set(properties) == set(validation.get("properties", {}))
        for field in RunReport.model_fields:
            assert field in properties, field
        assert schema.get("title") == validation.get("title")

    def test_serialization_schema_covers_the_binding_fields(self) -> None:
        schema = RunReport.model_json_schema(mode="serialization")
        properties = schema.get("properties", {})
        assert "evidence_digest" in properties
        assert "run_binding_digest" in properties
        assert "schema_version" in properties
        assert properties["schema_version"].get("const") == "gate-report/3"

    def test_tamper_refusal_survives_the_schema_restore_pin(self) -> None:
        run = make_run()
        object.__setattr__(run, "run_id", "9999-01-01T00:00:00Z")
        adapter = TypeAdapter(RunReport)
        with pytest.raises(ValueError, match="run binding"):
            adapter.dump_json(run)
        with pytest.raises(ValueError, match="run binding"):
            to_json(run)
        with pytest.raises(ValueError, match="run binding"):
            dict(run)  # type: ignore[arg-type]

    def test_honest_documents_serialise_through_the_adapters_pin(self) -> None:
        adapter = TypeAdapter(RunReport)
        document = json.loads(adapter.dump_json(make_run()))
        assert document["schema_version"] == "gate-report/3"


# ---------------------------------------------------------------------------
# D1. Deterministic decision evidence, separate run binding
# ---------------------------------------------------------------------------


class TestDeterministicDecisionEvidenceRound8:
    """Replay-identical decision evidence; the wall-clock binding separate."""

    def test_identical_inputs_yield_identical_decision_evidence(self) -> None:
        first = make_run(run_id="2026-01-01T00:00:00Z")
        second = make_run(run_id="2026-02-02T00:00:00Z")
        assert first.evidence_digest == second.evidence_digest
        assert first.verdict == second.verdict
        assert first.run_binding_digest != second.run_binding_digest

    def test_replayed_reports_are_byte_identical_modulo_the_binding(self) -> None:
        first = json.loads(report_json(make_run(run_id="2026-01-01T00:00:00Z")))
        second = json.loads(report_json(make_run(run_id="2026-02-02T00:00:00Z")))
        wall_clock = {"run_id", "run_binding_digest", "started", "ended"}
        for document in (first, second):
            for stage in document["stage_results"]:
                stage.pop("started", None)
                stage.pop("ended", None)
        stripped_first = {k: v for k, v in first.items() if k not in wall_clock}
        stripped_second = {k: v for k, v in second.items() if k not in wall_clock}
        assert stripped_first == stripped_second

    def test_cli_replay_is_byte_identical_modulo_the_wall_clock(self, tmp_path: Path) -> None:
        diff = make_modified_diff("src/a.py", ("x = 1",))
        wall_clock = {"run_id", "run_binding_digest"}
        documents: list[dict[str, Any]] = []
        for name, when in (
            ("first.json", FIXED_NOW),
            ("second.json", datetime(2026, 12, 25, 12, 0, 0, tzinfo=UTC)),
        ):
            code = cli.run_gate(
                diff_path=write_file(tmp_path, "d.diff", diff),
                report_path=str(tmp_path / name),
                now=when,
            )
            assert code == 0
            document = json.loads((tmp_path / name).read_text(encoding="utf-8"))
            for stage in document["stage_results"]:
                stage.pop("started", None)
                stage.pop("ended", None)
            documents.append({k: v for k, v in document.items() if k not in wall_clock})
        assert documents[0] == documents[1]

    def test_now_md_states_the_separation_honestly(self) -> None:
        text = (REPO_ROOT / "NOW.md").read_text(encoding="utf-8")
        assert "replay-identical" in text
        assert "wall-clock" in text


# ---------------------------------------------------------------------------
# L4. py.typed ships in the wheel
# ---------------------------------------------------------------------------


class TestWheelShipsPyTypedRound8:
    """The Typing :: Typed classifier is backed by a real py.typed."""

    def test_py_typed_exists_in_the_package(self) -> None:
        assert (REPO_ROOT / "src" / "gate_core" / "py.typed").is_file()

    def test_classifier_backed_by_the_wheel_contents(self, tmp_path: Path) -> None:
        uv = shutil.which("uv")
        assert uv is not None, "uv must be on PATH (the gate env is `uv run pytest`)"
        completed = subprocess.run(  # noqa: S603
            [uv, "build", "--wheel", "--out-dir", str(tmp_path), "-q"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        wheels = sorted(tmp_path.glob("*.whl"))
        assert wheels, completed.stderr
        with zipfile.ZipFile(wheels[-1]) as wheel:
            names = wheel.namelist()
        assert "gate_core/py.typed" in names
        assert any(name.endswith("gate_core/__init__.py") for name in names)

    def test_typed_classifier_stays_declared(self) -> None:
        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        assert "Typing :: Typed" in pyproject


# ---------------------------------------------------------------------------
# D4. the execution-limits review's unverified themes, re-verified
# ---------------------------------------------------------------------------


class TestExecutionLimitsThemesReverifiedRound8:
    """Malformed build_report, error-stage digest determinism, TOCTOU docs."""

    def test_malformed_required_stage_name_is_a_type_error_pin(self) -> None:
        with pytest.raises(TypeError):
            make_run(required_stages=(42,))  # type: ignore[arg-type]

    def test_malformed_stage_container_is_a_type_error_pin(self) -> None:
        with pytest.raises(TypeError):
            make_run(stage_results="tests")  # type: ignore[arg-type]

    def test_error_stage_digests_are_deterministic_across_runs(self, tmp_path: Path) -> None:
        # Same failing input -> identical error-stage digests and evidence
        # hash (the error path is as deterministic as the success path).
        documents: list[dict[str, Any]] = []
        for name in ("a.json", "b.json"):
            code = cli.run_gate(
                diff_path=str(tmp_path / "missing.diff"),
                report_path=str(tmp_path / name),
                now=FIXED_NOW,
            )
            assert code == 2
            documents.append(json.loads((tmp_path / name).read_text(encoding="utf-8")))
        stage_a, stage_b = documents[0]["stage_results"][0], documents[1]["stage_results"][0]
        assert stage_a["stage_config_digest"] == stage_b["stage_config_digest"]
        assert stage_a["runtime_config_digest"] == stage_b["runtime_config_digest"]
        assert stage_a["evidence_hashes"] == stage_b["evidence_hashes"]
        assert stage_a["outcome"] == "error"

    def test_now_md_documents_the_toctou_posture(self) -> None:
        text = (REPO_ROOT / "NOW.md").read_text(encoding="utf-8")
        assert "TOCTOU" in text
        assert "open-once" in text

    def test_symlinked_parent_and_stdout_pins_exist(self) -> None:
        # D4 verification: the round-2/round-5 pins for symlinked
        # parents and the stdout contract are still present by name.
        cli_tests = (REPO_ROOT / "tests" / "test_cli.py").read_text(encoding="utf-8")
        assert "test_symlinked_evidence_parent_maps_to_error_stage" in cli_tests
        assert "test_stdout_flag_prints_decision_and_trace" in cli_tests


# ---------------------------------------------------------------------------
# M3 / D2 / D3 / L6 / L7. Docs honesty
# ---------------------------------------------------------------------------


class TestDocsHonestyRound8:
    """The repo docs carry the current, reachable, honest state."""

    @staticmethod
    def _read(relative: str) -> str:
        return (REPO_ROOT / relative).read_text(encoding="utf-8")

    #: Round-12 (review note N1): the session-5 branch head — the marker that
    #: tells the branch state (the session history is this checkout's
    #: own history — enforce every reachability claim) from the
    #: squash-merged state (a squash merge to main leaves NONE of the
    #: branch commits in a plain clone of main, so the citations are
    #: historical prose about the PR and the proof cannot run there).
    _SESSION_BRANCH_HEAD = "9bd1e38469141d5d8feaf2b3b945d5998d16b824"

    def test_pr_body_cites_a_reachable_head(self) -> None:
        text = self._read("NOW.md")
        # The PR-BODY section (between its header and the disposition
        # tables) must not cite the unreachable round-7-era head; the
        # disposition table may NAME it as the finding it describes.
        body_start = text.index("## PR-body evidence")
        body_end = text.index("disposition table (every owner review note")
        pr_body = text[body_start:body_end]
        assert "b3b71b1" not in pr_body, "the PR-body must not cite the unreachable head"
        assert "<ROUND" not in text, "no unfilled head placeholder"
        heads = re.findall(r"\b[0-9a-f]{40}\b", text)
        assert heads, "the PR-body evidence must cite an exact 40-hex head"
        if not (REPO_ROOT / ".git").exists():
            # Round-15 (review note R4): the stand-down is an explicit SKIP
            # — a checkout without history (an exported tree, a wheel
            # build) cannot run the reachability proof; the cited
            # heads stay exact 40-hex literals, and the check reports
            # SKIPPED, never a PASSED that verified nothing.
            pytest.skip(
                "this checkout carries no .git directory (an exported tree, a "
                "wheel build) — the reachability proof stands down"
            )
        git = shutil.which("git")
        assert git is not None
        # Round-12 (review note N1) decoupled this check from the squash
        # merge: when the session-5 branch head is NOT part of this
        # checkout's history (a clone of main after the squash merge),
        # the citations are branch-history prose — the objects never
        # exist there and the reachability proof cannot run (repro-
        # duced literally: cat-file and merge-base both exit 128). The
        # enforcement runs exactly where the history does: on the
        # branch (and any clone of it), every cited head must exist
        # AND be an ancestor of HEAD, unchanged from round-8.
        marker = subprocess.run(  # noqa: S603
            [git, "cat-file", "-e", self._SESSION_BRANCH_HEAD],
            cwd=REPO_ROOT,
            capture_output=True,
        )
        on_branch = subprocess.run(  # noqa: S603
            [git, "merge-base", "--is-ancestor", self._SESSION_BRANCH_HEAD, "HEAD"],
            cwd=REPO_ROOT,
        )
        # Round-15 (review note R4): the stand-down is an explicit SKIP —
        # after the squash merge the cited heads are branch-history
        # prose, and the proof reports SKIPPED where it cannot run,
        # never a PASSED that verified nothing.
        if marker.returncode != 0 or on_branch.returncode != 0:
            pytest.skip(
                "the session-5 branch head is not part of this checkout's "
                "history (a clone of main after the squash merge) — the "
                "citations are branch-history prose and the reachability "
                "proof stands down"
            )
        for head in heads:
            exists = subprocess.run(  # noqa: S603
                [git, "cat-file", "-t", head], cwd=REPO_ROOT, capture_output=True
            )
            assert exists.returncode == 0, f"cited head does not exist: {head}"
            ancestor = subprocess.run(  # noqa: S603
                [git, "merge-base", "--is-ancestor", head, "HEAD"], cwd=REPO_ROOT
            )
            assert ancestor.returncode == 0, f"cited head is not reachable from HEAD: {head}"

    def test_now_md_claims_the_real_python_floor(self) -> None:
        text = self._read("NOW.md")
        assert ">= 3.12" not in text
        assert ">=3.12" not in text
        assert ">= 3.11" in text

    def test_the_pragmas_typo_is_gone_everywhere(self) -> None:
        # The typo literal is assembled from fragments so this
        # file's own text never carries it either.
        typo = "pra" + "grams"
        for path in sorted(REPO_ROOT.rglob("*")):
            relative = path.relative_to(REPO_ROOT).as_posix()
            if not path.is_file() or relative.startswith(
                (".venv", ".git", ".ruff_cache", ".hypothesis", ".pytest_cache")
            ):
                continue
            if path.suffix in {".py", ".md", ".toml", ".yml", ".cfg", ".txt"}:
                assert typo not in path.read_text(encoding="utf-8"), relative

    def test_readme_badges_are_well_formed(self) -> None:
        text = self._read("README.md")
        badge_lines = [line for line in text.splitlines() if "img.shields.io/badge/" in line]
        assert len(badge_lines) >= 4
        for line in badge_lines:
            assert "%20" not in line, line

    def test_report_docstring_names_the_current_schema(self) -> None:
        text = self._read("src/gate_core/report.py")
        assert "pinned literal ``gate-report/3``" in text
        assert "is the pinned literal ``gate-report/2``" not in text
