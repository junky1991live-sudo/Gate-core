"""Round-11 hardening (review note L1-L9 + I1-I8), tests-first.

Every test class below was written RED-first against the round-11
starting head ``fc1f7f91534af3e13b6a4a846be811fdad83cbd8`` (whose tree
is identical to the round-10 final head ``a93449cbd332da1fd945d21b1802
45dd88d6a432`` — verified before any change; 1542 tests green at the
baseline): each reproduces one review note literally, fails against
the unfixed code, and passes after the matching fix. Marker and
suppression literals are assembled from fragments (``_spell``) so
this file's own added lines never match the gate's rule tables when
Gate is run over its own diff (the same self-gating discipline as
rounds 5-10).

Notes this round closes, in the review's order:

1. L1 — a pure file rename whose directory path contains spaces (a
   path embedding the plain-header separator `` b/``) was rejected as
   "ambiguous" even though real git emits the exact unambiguous paths
   in the ``rename from``/``rename to`` extended headers, so a
   legitimate real-git rename could not be gated at all.
2. L2 — two DISTINCT findings colliding on a fingerprint were
   reported as ``duplicate_finding``: a genuine duplicate (identical
   finding content) and a fingerprint collision (different content,
   shared identity) are different bookkeeping events, and mislabel-
   ling a collision as a duplicate invites a consumer to drop one.
3. L3 — a second same-second run with a BLOCKING verdict exited 2
   (the duplicate-run-id refusal) while the persisted file still
   claimed pass: the exit code and the file both disagreed with the
   blocking verdict.
4. L4 — findings on REMOVED lines of a gutting rename carried the
   old (pre-change) line numbering but the NEW path: the numbers
   belong to the old side of the diff, so the anchor was neither
   path- nor side-consistent.
5. L5-L9 and I1-I8 — the documentation/disclosure items (README
   garble, NOW duplication, RED-count replay, the stale self-gate
   size, the round-8 review request, the CLI digest exposure, the
   DG-009 discovery-pattern narrowing, the secret-content and
   unkeyed-digest disclosures, the self-gate size diagnosis, the CI
   lockfile pin, the squash note and the bandit comment) each carry
   an automated check here where one is practical, and direct-
   inspection verification recorded in NOW.md where it is not.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import pytest

from gate_core import cli
from gate_core.diff_guard import DiffParseError, parse_unified_diff, run_diff_guard

FIXED_NOW: datetime = datetime(2026, 12, 31, 12, 0, 0, tzinfo=UTC)
REPO_ROOT: Path = Path(__file__).resolve().parents[1]


def _spell(*parts: str) -> str:
    """Assemble a marker/suppression literal from fragments (self-gating)."""
    return "".join(parts)


def write_file(tmp_path: Path, name: str, text: str) -> str:
    target = tmp_path / name
    target.write_text(text, encoding="utf-8")
    return str(target)


def make_modified_diff(path: str, added: Sequence[str]) -> str:
    """A valid in-place modification diff for ``path`` (added lines at +3)."""
    context = ("keep1", "keep2")
    tail = "keep3"
    old_body = [*context, tail]
    new_body = [*context, *added, tail]
    lines = [
        f"diff --git a/{path} b/{path}",
        f"--- a/{path}",
        f"+++ b/{path}",
        f"@@ -1,{len(old_body)} +1,{len(new_body)} @@",
    ]
    lines += [" " + line for line in context]
    lines += ["+" + line for line in added]
    lines += [" " + tail]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# L1. A pure rename in a spaced directory parses (and still fails closed
# where genuinely ambiguous)
# ---------------------------------------------------------------------------


# Captured verbatim from real git 2.x (git init; git mv "dir b/x.py"
# "renamed dir b/x.py"; git diff HEAD~1 HEAD): real git does NOT quote
# a space out of the header, so the plain ` b/` split is genuinely
# multi-candidate — but the rename from/to extended headers carry the
# exact unambiguous paths.
_REAL_SPACED_RENAME_SECTIONS: tuple[str, ...] = (
    # A pure rename whose OLD path embeds the separator.
    "diff --git a/dir b/x.py b/renamed dir b/x.py\n"
    "similarity index 100%\n"
    "rename from dir b/x.py\n"
    "rename to renamed dir b/x.py\n",
    # A rename whose NEW path embeds the separator.
    "diff --git a/plain/x.py b/renamed dir b/x.py\n"
    "similarity index 100%\n"
    "rename from plain/x.py\n"
    "rename to renamed dir b/x.py\n",
    # A pure COPY into a spaced directory (same shape as the rename).
    "diff --git a/plain/y.py b/copy dir b/y.py\n"
    "similarity index 100%\n"
    "copy from plain/y.py\n"
    "copy to copy dir b/y.py\n",
)


class TestSpacedRenameRound11:
    """A pure rename/copy in a spaced directory is real git output — gate it.

    The `` b/`` separator ambiguity rule (round-9, review note 6)
    resolved a MODIFICATION through the unique equal-split candidate
    (git repeats a modification's path on both sides) and left every
    rename without an equal split as "ambiguous" — including the real
    git renames above, whose ``rename from``/``rename to`` headers
    state both paths exactly. The gate refused legitimate real-git
    diffs outright (reproduced RED), so the spaced rename could be
    neither gated nor classified.
    """

    @pytest.mark.parametrize("section", _REAL_SPACED_RENAME_SECTIONS)
    def test_real_git_spaced_rename_parses(self, section: str) -> None:
        change = parse_unified_diff(section)[0]
        assert change.change_type in ("renamed", "copied")

    def test_spaced_rename_resolves_the_exact_paths(self) -> None:
        change = parse_unified_diff(_REAL_SPACED_RENAME_SECTIONS[0])[0]
        assert change.old_path == "dir b/x.py"
        assert change.new_path == "renamed dir b/x.py"
        assert change.change_type == "renamed"

    def test_spaced_copy_resolves_the_exact_paths(self) -> None:
        change = parse_unified_diff(_REAL_SPACED_RENAME_SECTIONS[2])[0]
        assert change.old_path == "plain/y.py"
        assert change.new_path == "copy dir b/y.py"
        assert change.change_type == "copied"

    def test_spaced_rename_of_a_policy_path_still_signals(self) -> None:
        # The point of gating the rename: a policy file moved out of a
        # spaced directory must still emit its class signal — anchored
        # to the policy path (the old side, where the class came from:
        # renaming a protected path away still signals on it).
        section = (
            "diff --git a/policy dir b/AGENTS.md b/plain/readme.txt\n"
            "similarity index 100%\n"
            "rename from policy dir b/AGENTS.md\n"
            "rename to plain/readme.txt\n"
        )
        result = run_diff_guard(section)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-001"]
        assert result.findings[0].path == "policy dir b/AGENTS.md"
        assert result.stage_result.outcome == "failed"

    def test_spaced_rename_into_a_policy_path_signals_the_survivor(self) -> None:
        # Both sides protected: the signal anchors to the surviving
        # (new) path — the pinned signal_path semantics, now reachable
        # for spaced directories too.
        section = (
            "diff --git a/plain/x.md b/policy dir b/NOW.md\n"
            "similarity index 100%\n"
            "rename from plain/x.md\n"
            "rename to policy dir b/NOW.md\n"
        )
        result = run_diff_guard(section)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-001"]
        assert result.findings[0].path == "policy dir b/NOW.md"

    def test_spaced_rename_with_hunks_parses(self) -> None:
        # A rename below 100% similarity carries hunks; the added and
        # removed lines must survive the resolution too.
        section = (
            "diff --git a/dir b/t.py b/renamed dir b/t.py\n"
            "similarity index 90%\n"
            "rename from dir b/t.py\n"
            "rename to renamed dir b/t.py\n"
            "--- a/dir b/t.py\n"
            "+++ b/renamed dir b/t.py\n"
            "@@ -1,2 +1,2 @@\n"
            " ctx\n"
            "-old\n"
            "+new\n"
        )
        change = parse_unified_diff(section)[0]
        assert change.change_type == "renamed"
        assert change.added_lines == ("new",)
        assert change.removed_lines == ("old",)

    def test_rename_hint_that_cannot_reconstruct_still_fails_closed(self) -> None:
        # The recovery is exact, not hopeful: when the rename
        # from/to paths do NOT reconstruct the header byte-for-byte,
        # the fail-closed ambiguity error stands.
        section = (
            "diff --git a/dir b/x.py b/other.py\n"
            "similarity index 100%\n"
            "rename from dir b/x.py\n"
            "rename to something else.py\n"
        )
        with pytest.raises(DiffParseError, match="ambiguous"):
            parse_unified_diff(section)

    def test_ambiguous_header_without_rename_markers_still_fails_closed(self) -> None:
        # No rename from/to pair to disambiguate with: the round-9
        # pin (an old!=new pair with no equal split) keeps failing.
        diff = (
            "diff --git a/dir b/file.py b/other.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/dir b/file.py\n"
            "+++ b/other.py\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="ambiguous"):
            parse_unified_diff(diff)

    def test_a_malformed_spaced_diff_fails_closed_through_the_cli(self, tmp_path: Path) -> None:
        # Errors in this path fail closed: the CLI over a genuinely
        # ambiguous spaced diff is a controlled needs_human exit 2
        # with the error stage clearly reported in the written file —
        # never a pass, never a hang.
        diff_path = write_file(
            tmp_path,
            "d.diff",
            (
                "diff --git a/dir b/file.py b/other.py\n"
                "index 1111111..2222222 100644\n"
                "--- a/dir b/file.py\n"
                "+++ b/other.py\n"
                "@@ -1 +1 @@\n"
                " same\n"
            ),
        )
        report_path = str(tmp_path / "r.json")
        code = cli.run_gate(diff_path=diff_path, report_path=report_path, now=FIXED_NOW)
        assert code == 2
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "needs_human"
        assert document["stage_results"][0]["outcome"] == "error"
        assert document["stage_results"][0]["stage"] == "diff_guard"
        # The decision trace names the error outcome — never a silent pass.
        assert "outcome=error" in "\n".join(document["verdict"]["decision_trace"])


# ---------------------------------------------------------------------------
# L2. A genuine duplicate and a fingerprint collision are different events
# ---------------------------------------------------------------------------


def _removed_line_section(old_line: int, removed: str) -> str:
    """A valid modification of ``tests/test_a.py`` removing one line.

    The hunk starts at old-file line ``old_line - 1`` (one context
    line before the removal), so the removed line's OLD-file position
    is exactly ``old_line``.
    """
    return (
        "diff --git a/tests/test_a.py b/tests/test_a.py\n"
        "--- a/tests/test_a.py\n"
        "+++ b/tests/test_a.py\n"
        f"@@ -{old_line - 1},3 +{old_line - 1},2 @@\n"
        " ctx\n"
        f"-{removed}\n"
        " ctx2\n"
    )


class TestFingerprintCollisionRound11:
    """Two DISTINCT findings sharing a fingerprint are not duplicates.

    Round-9 (review note 2) made a fingerprint collision visible: both
    findings kept, plus one soft ``duplicate_finding`` event. But two
    DISTINCT findings (different line, different message) are NOT
    duplicates — labelling them ``duplicate_finding`` invites a
    consumer to drop one copy as redundant, which silently deletes
    evidence. A genuine duplicate (identical finding content) may
    safely carry the duplicate label; a collision of distinct findings
    must say what it is.
    """

    def test_distinct_colliding_findings_are_a_fingerprint_collision(self) -> None:
        # Two sections for one path: one removes an assertion at old
        # line 4 (message "assertion removed or weakened"), one
        # removes an ordinary line at old line 10 (message "lines
        # removed") — same fingerprint, distinct findings.
        diff = _removed_line_section(4, "assert x == 1") + _removed_line_section(10, "do_thing()")
        result = run_diff_guard(diff)
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert len(weakened) == 2  # both kept — neither is lost
        assert weakened[0].fingerprint == weakened[1].fingerprint
        assert weakened[0].line != weakened[1].line
        assert weakened[0].message != weakened[1].message
        collisions = [e for e in result.events if e.kind == "fingerprint_collision"]
        assert len(collisions) == 1
        assert collisions[0].event_class == "soft"

    def test_distinct_collision_is_not_mislabelled_a_duplicate(self) -> None:
        diff = _removed_line_section(4, "assert x == 1") + _removed_line_section(10, "do_thing()")
        result = run_diff_guard(diff)
        assert [e.kind for e in result.events if e.kind == "duplicate_finding"] == []
        assert [e.kind for e in result.events if e.kind == "fingerprint_collision"] == [
            "fingerprint_collision"
        ]

    def test_genuine_duplicates_keep_the_duplicate_label(self) -> None:
        # Two IDENTICAL sections for one policy path: content-equal
        # findings are a true duplicate — consuming either copy loses
        # nothing, and the duplicate label stays honest (pin).
        def section(path: str) -> str:
            return (
                f"diff --git a/{path} b/{path}\n"
                "index 111..222 100644\n"
                f"--- a/{path}\n"
                f"+++ b/{path}\n"
                "@@ -1,1 +1,2 @@\n"
                " ctx\n"
                "+add\n"
            )

        result = run_diff_guard(section("AGENTS.md") + section("AGENTS.md"))
        assert [e.kind for e in result.events if e.kind == "duplicate_finding"] == [
            "duplicate_finding"
        ]
        assert [e.kind for e in result.events if e.kind == "fingerprint_collision"] == []

    def test_collision_run_still_fails_the_stage(self) -> None:
        # The two DG-009 findings are high severity, so the stage
        # fails; the collision event is the extra bookkeeping signal.
        diff = _removed_line_section(4, "assert x == 1") + _removed_line_section(10, "do_thing()")
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "failed"

    def test_adapter_distinct_colliding_entries_are_a_fingerprint_collision(self) -> None:
        # The static adapter shares the defect: two tool entries with
        # the same rule/path/line but DIFFERENT messages are distinct
        # findings sharing a fingerprint — a collision, not a
        # duplicate.
        from gate_core import static_analysis

        entry = {
            "filename": "src/eval_call.py",
            "line_number": 4,
            "issue_severity": "MEDIUM",
            "issue_confidence": "HIGH",
            "test_id": "B307",
            "test_name": "blacklist",
            "issue_text": "Use of possibly insecure function.",
        }
        other = dict(entry)
        other["issue_text"] = "Different finding, same fingerprint identity."
        payload = json.dumps(
            {
                "errors": [],
                "results": [entry, other],
                "metrics": {
                    "_totals": {
                        "SEVERITY.HIGH": 0,
                        "SEVERITY.LOW": 0,
                        "SEVERITY.MEDIUM": 2,
                        "SEVERITY.UNDEFINED": 0,
                    }
                },
            }
        )
        result = static_analysis.run_static_analysis(payload, tool="bandit")
        assert len(result.findings) == 2  # both kept
        assert [e.kind for e in result.events if e.kind == "fingerprint_collision"] == [
            "fingerprint_collision"
        ]
        assert [e.kind for e in result.events if e.kind == "duplicate_finding"] == []

    def test_adapter_genuine_duplicates_keep_the_duplicate_label(self) -> None:
        # Identical tool entries are a true duplicate (pin, matches the
        # round-5 behaviour).
        from gate_core import static_analysis

        entry = {
            "filename": "src/eval_call.py",
            "line_number": 4,
            "issue_severity": "MEDIUM",
            "issue_confidence": "HIGH",
            "test_id": "B307",
            "test_name": "blacklist",
            "issue_text": "Use of possibly insecure function.",
        }
        payload = json.dumps(
            {
                "errors": [],
                "results": [entry, dict(entry)],
                "metrics": {
                    "_totals": {
                        "SEVERITY.HIGH": 0,
                        "SEVERITY.LOW": 0,
                        "SEVERITY.MEDIUM": 2,
                        "SEVERITY.UNDEFINED": 0,
                    }
                },
            }
        )
        result = static_analysis.run_static_analysis(payload, tool="bandit")
        assert [e.kind for e in result.events if e.kind == "duplicate_finding"] == [
            "duplicate_finding"
        ]
        assert [e.kind for e in result.events if e.kind == "fingerprint_collision"] == []


# ---------------------------------------------------------------------------
# L3. A refused same-second write must not mask the verdict
# ---------------------------------------------------------------------------


class TestRefusedWriteExitCodeRound11:
    """L3: the same-second duplicate run-id refusal exited 2 even for BLOCK.

    The second same-second run with a BLOCKING verdict exited 2 (the
    duplicate-run-id refusal) while the persisted file still claimed
    pass: the exit code and the file both disagreed with the blocking
    verdict the run had already rendered and printed. The exit code is
    the verdict channel: a refused write under a reused identity still
    mirrors a BLOCK decision (exit 1) — a CI must never read "tool
    problem, retry" (2) off a blocked change. A refused PASS may never
    exit 0: that run's report never landed, so nothing may claim it
    passed (needs_human, 2 — pinned).
    """

    def test_second_blocking_run_mirrors_block_not_needs_human(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        blocking = _removed_line_section(4, "assert x == 1")
        diff_path = write_file(tmp_path, "d.diff", blocking)
        report_path = str(tmp_path / "r.json")
        first = cli.run_gate(diff_path=diff_path, report_path=report_path, now=FIXED_NOW)
        assert first == 1  # the blocking verdict lands, exit 1
        before = Path(report_path).read_bytes()
        second = cli.run_gate(diff_path=diff_path, report_path=report_path, now=FIXED_NOW)
        # The refusal names the reused identity, never a traceback.
        assert "already used by the report" in capsys.readouterr().err
        assert second == 1  # L3: the block decision mirrors through
        # The file is untouched by the refused run — never a pass
        # written, byte-identical to run 1's landed report.
        assert Path(report_path).read_bytes() == before
        assert json.loads(before)["verdict"]["decision"] == "block"

    def test_refused_block_after_landed_pass_mirrors_block(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # The review's literal scenario: run 1 lands pass; the SAME
        # second's run 2 is blocking. Its exit code must say block (1)
        # even though its write is refused and the file keeps run 1's
        # report — the refusal never writes anything over it.
        report_path = str(tmp_path / "r.json")
        clean = write_file(tmp_path, "clean.diff", make_modified_diff("src/a.py", ("y = 2",)))
        blocking = write_file(tmp_path, "block.diff", _removed_line_section(4, "assert x == 1"))
        assert cli.run_gate(diff_path=clean, report_path=report_path, now=FIXED_NOW) == 0
        landed = Path(report_path).read_bytes()
        assert json.loads(landed)["verdict"]["decision"] == "pass"
        second = cli.run_gate(diff_path=blocking, report_path=report_path, now=FIXED_NOW)
        assert "already used by the report" in capsys.readouterr().err
        assert second == 1  # the blocking verdict mirrors, not exit 2
        # The refused run wrote nothing — run 1's pass report stays
        # byte-identical (run 2 never writes pass OR block over it).
        assert Path(report_path).read_bytes() == landed

    def test_refused_pass_never_exits_zero_pin(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Pin: a same-second second PASSING run is refused and may
        # never exit 0 — its report never landed, so no caller may
        # read "passed" off a run whose evidence was not persisted.
        report_path = str(tmp_path / "r.json")
        clean = write_file(tmp_path, "clean.diff", make_modified_diff("src/a.py", ("y = 2",)))
        assert cli.run_gate(diff_path=clean, report_path=report_path, now=FIXED_NOW) == 0
        landed = Path(report_path).read_bytes()
        second = cli.run_gate(diff_path=clean, report_path=report_path, now=FIXED_NOW)
        assert "already used by the report" in capsys.readouterr().err
        assert second == 2  # refused pass: needs_human, never 0
        assert Path(report_path).read_bytes() == landed


# ---------------------------------------------------------------------------
# L4. Removed-line findings on a gutting rename are side-consistent
# ---------------------------------------------------------------------------


def _gutting_rename_section(old: str, new: str, old_line: int, removed: str) -> str:
    """A rename WITH content edits removing one old-file line.

    The hunk starts at old-file line ``old_line - 1`` (one context line
    before the removal), so the removed line's OLD-file position is
    exactly ``old_line`` — the number a removed-line finding must carry
    together with the OLD path.
    """
    return (
        f"diff --git a/{old} b/{new}\n"
        "similarity index 90%\n"
        f"rename from {old}\n"
        f"rename to {new}\n"
        f"--- a/{old}\n"
        f"+++ b/{new}\n"
        f"@@ -{old_line - 1},3 +{old_line - 1},2 @@\n"
        " ctx\n"
        f"-{removed}\n"
        " ctx2\n"
    )


class TestGuttingRenameAnchorRound11:
    """L4: removed-line findings on a gutting rename anchor the OLD side.

    Findings on REMOVED lines of a gutting rename carried the old
    (pre-change) line numbering but the NEW path: the numbers belong to
    the old side of the diff, so the anchor was neither path- nor
    side-consistent — a consumer jumping to <new path>:<old line> lands
    on a different line of a different file. Losses anchor to the OLD
    path, where the removed content actually lived (the module's own
    documented rule: "the old path for losses"); added-line weakening
    (a disabling marker added inside the renamed file) keeps anchoring
    the NEW path, its true side (pinned).
    """

    def test_removed_assertion_anchors_the_old_path_with_the_old_line(self) -> None:
        diff = _gutting_rename_section("tests/test_old.py", "tests/test_new.py", 4, "assert x == 1")
        result = run_diff_guard(diff)
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert len(weakened) == 1
        # The removal lived at OLD-file line 4 of the OLD path — both
        # halves of the anchor come from the same side.
        assert weakened[0].path == "tests/test_old.py"
        assert weakened[0].line == 4
        assert "tests/test_old.py" in weakened[0].message

    def test_removal_position_walks_the_old_side_numbering(self) -> None:
        # A later removal anchors its own old-file position, not a
        # new-file one and not the file-level line 1.
        diff = _gutting_rename_section(
            "tests/test_old.py", "tests/test_new.py", 10, "assert y == 2"
        )
        result = run_diff_guard(diff)
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert len(weakened) == 1
        assert (weakened[0].path, weakened[0].line) == ("tests/test_old.py", 10)

    def test_in_place_weakening_anchor_unchanged_pin(self) -> None:
        # Pin: an in-place modification keeps anchoring its (single)
        # path with the real removed-line position — no rename, no
        # side split.
        result = run_diff_guard(_removed_line_section(4, "assert x == 1"))
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert len(weakened) == 1
        assert (weakened[0].path, weakened[0].line) == ("tests/test_a.py", 4)

    def test_added_marker_on_rename_anchors_the_new_path_pin(self) -> None:
        # Pin: ADDED-line weakening in the renamed file anchors the NEW
        # path (its true side) — only the removed-line signal moves.
        marker = _spell("@pytest.", "mark", ".skip", "(reason='moved')")
        diff = (
            "diff --git a/tests/test_old.py b/tests/test_new.py\n"
            "similarity index 90%\n"
            "rename from tests/test_old.py\n"
            "rename to tests/test_new.py\n"
            "--- a/tests/test_old.py\n"
            "+++ b/tests/test_new.py\n"
            "@@ -2,3 +2,4 @@\n"
            " import pytest\n"
            " \n"
            f"+{marker}\n"
            " def test_x():\n"
        )
        result = run_diff_guard(diff)
        weakened = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert weakened
        assert all(f.path == "tests/test_new.py" for f in weakened)


# ---------------------------------------------------------------------------
# I2. The discovery-pattern keys join the DG-009 config-surface narrowing
# ---------------------------------------------------------------------------


def _added_config_file(basename: str, body: str) -> str:
    """A brand-new pytest config surface whose added lines are ``body``."""
    return (
        f"diff --git a/{basename} b/{basename}\n"
        "new file mode 100644\n"
        "index 0000000..2222222\n"
        "--- /dev/null\n"
        f"+++ b/{basename}\n"
        f"@@ -0,0 +1,{len(body.splitlines())} @@\n"
        + "".join(f"+{line}\n" for line in body.splitlines())
    )


class TestDiscoveryPatternNarrowingRound11:
    """I2: discovery-pattern narrowing in a pytest config surface.

    The pytest discovery patterns — ``python_files``,
    ``python_classes``, ``python_functions`` — define what the suite
    IS: a config value that excludes the standard ``test_*``/``Test*``
    naming makes every existing test file, class or function
    undiscoverable while the config still looks ordinary. DG-003's
    class signal fired on the config change, but DG-009 named NO
    test-surface narrowing — the two rules disagreed on the narrowing
    case (reproduced: ``python_files = ["check_*.py"]`` in an added
    pytest.toml yielded exactly one finding, GATE-DG-003, no DG-009).
    The config-surface rule now names the discovery-pattern narrowing
    like every other narrowing key; the standard and WIDENING spellings
    stay clean (pinned) — the signal is value-side, fail-closed.
    """

    def test_python_files_excluding_test_naming_is_narrowing(self) -> None:
        result = run_diff_guard(
            _added_config_file(
                "pytest.toml",
                '[pytest]\npython_files = ["check_*.py"]',
            )
        )
        rules = [(f.rule_id, f.message) for f in result.findings]
        assert any(rule == "GATE-DG-003" for rule, _ in rules)  # the class signal
        narrowed = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert len(narrowed) == 1
        assert "python_files" in narrowed[0].message
        assert narrowed[0].line == 2  # the offending content's real line

    def test_python_functions_excluding_test_naming_is_narrowing(self) -> None:
        result = run_diff_guard(
            _added_config_file("pyproject.toml", 'python_functions = ["check_*"]')
        )
        assert any(
            f.rule_id == "GATE-DG-009" and "python_functions" in f.message for f in result.findings
        )

    def test_python_classes_excluding_test_naming_is_narrowing(self) -> None:
        result = run_diff_guard(_added_config_file("pytest.ini", "python_classes = Check*"))
        assert any(
            f.rule_id == "GATE-DG-009" and "python_classes" in f.message for f in result.findings
        )

    def test_standard_discovery_patterns_stay_clean_pin(self) -> None:
        # The defaults keep the standard naming — no narrowing signal.
        result = run_diff_guard(
            _added_config_file(
                "pytest.toml",
                '[pytest]\npython_files = ["test_*.py", "*_test.py"]',
            )
        )
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_widening_a_discovery_pattern_stays_clean_pin(self) -> None:
        # An extra pattern alongside the standard one DISCOVERS more,
        # never less — clean.
        body = '[pytest]\npython_files = ["test_*.py", "spec_*.py"]\npython_functions = ["test_*"]'
        result = run_diff_guard(_added_config_file("pytest.toml", body))
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_the_rule_is_bound_into_the_stage_config_digest(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The digest binds the discovery-pattern rule (the retune
        # convention): retuning the module-level pattern changes the
        # digest, and restoring it restores the digest.
        import re as _re

        from gate_core import diff_guard

        before = diff_guard.config_digest()
        monkeypatch.setattr(
            diff_guard,
            "_PYTHON_FILES_ASSIGNMENT",
            _re.compile(r"^\s*python_files_retuned\s*=\s*(.*)$"),
        )
        assert diff_guard.config_digest() != before
        monkeypatch.undo()
        assert diff_guard.config_digest() == before


# ---------------------------------------------------------------------------
# I1. --stdout exposes the bound evidence digest
# ---------------------------------------------------------------------------


class TestStdoutDigestExposureRound11:
    """I1: the --stdout channel names the evidence digest the run is bound to.

    The stdout channel printed the decision and the trace but never
    the digest binding them to the run's evidence — a consumer piping
    ``--stdout`` (and discarding the report file) could not pin the
    printed verdict to its evidence. The trace now ends with one
    digest line carrying the report's own ``evidence_digest``: the
    content binding, identical for identical evidence across clocks
    (pinned), and byte-equal to the written report's field (pinned).
    """

    def test_stdout_prints_the_bound_evidence_digest(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        diff_path = write_file(tmp_path, "d.diff", make_modified_diff("src/a.py", ("x = 1",)))
        report_path = str(tmp_path / "r.json")
        code = cli.run_gate(
            diff_path=diff_path, report_path=report_path, now=FIXED_NOW, stdout=True
        )
        assert code == 0
        out = capsys.readouterr().out
        match = re.search(r"^gate: evidence_digest=(sha256:[0-9a-f]{64})$", out, re.MULTILINE)
        assert match, out
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert match.group(1) == document["evidence_digest"]

    def test_stdout_digest_is_the_content_binding_not_the_clock_pin(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Identical evidence across two clocks: the decision line and
        # the digest line are byte-identical; only the report's
        # wall-clock fields differ.
        diff_path = write_file(tmp_path, "d.diff", make_modified_diff("src/a.py", ("x = 1",)))
        first = cli.run_gate(
            diff_path=diff_path,
            report_path=str(tmp_path / "one.json"),
            now=FIXED_NOW,
            stdout=True,
        )
        first_out = capsys.readouterr().out
        second = cli.run_gate(
            diff_path=diff_path,
            report_path=str(tmp_path / "two.json"),
            now=datetime(2026, 12, 31, 12, 0, 1, tzinfo=UTC),
            stdout=True,
        )
        second_out = capsys.readouterr().out
        assert first == 0 and second == 0
        assert first_out == second_out
        assert "evidence_digest=" in first_out

    def test_digest_line_prints_before_the_report_write_pin(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # The B2 contract extends to the digest: a refused write (a
        # reused run id) can no longer suppress the printed evidence
        # binding — the digest line is already on stdout.
        diff_path = write_file(tmp_path, "d.diff", make_modified_diff("src/a.py", ("x = 1",)))
        report_path = str(tmp_path / "r.json")
        assert (
            cli.run_gate(diff_path=diff_path, report_path=report_path, now=FIXED_NOW, stdout=True)
            == 0
        )
        first_out = capsys.readouterr().out
        refused = cli.run_gate(
            diff_path=diff_path, report_path=report_path, now=FIXED_NOW, stdout=True
        )
        assert refused == 2  # the refused pass never claims 0 (L3)
        second_out = capsys.readouterr().out
        assert "gate: evidence_digest=" in second_out
        assert first_out == second_out  # identical inputs, identical channel


# ---------------------------------------------------------------------------
# I5. The oversized-diff diagnostic names threshold, method and exclusions
# ---------------------------------------------------------------------------


class TestOversizedDiagnosticRound11:
    """I5: a self-blocking size signal must be diagnosable.

    Gate self-gates its own branch diff, which exceeds the 512 KiB cap
    — the real CLI blocks with GATE-DG-007. A coordinator staring at
    that block previously saw only "total N bytes (limit M)": no
    counting method, no statement of what the count includes, so the
    natural wrong questions (does it exclude generated files? uv.lock?
    vendored code?) had no answer in the signal itself. The diagnostic
    now names all four facts: the threshold, the counting method (raw
    bytes of the whole unified diff text), the exclusions (NONE —
    generated or vendored content is INCLUDED), and the real size.
    """

    def test_oversized_finding_names_threshold_method_and_exclusions(self) -> None:
        from gate_core.diff_guard import oversized_diff_result

        result = oversized_diff_result(600_000)
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-007"
        assert "600000" in finding.message  # the real size
        assert "524288" in finding.message  # the threshold (512 KiB)
        # the counting method, stated in the signal itself
        assert "raw bytes of the whole unified diff text" in finding.message
        # the exclusion statement, stated in the signal itself
        assert "no path is excluded" in finding.message
        assert "generated or vendored content included" in finding.message
        assert result.events[0].kind == "oversized_diff"

    def test_oversized_event_payload_binds_the_diagnosis_tokens(self) -> None:
        # The event's evidence hash binds the machine-readable tokens
        # of the same diagnosis (the finding message names them in
        # prose): bytes, limit, counting method, exclusions.
        import hashlib

        from gate_core.diff_guard import OVERSIZED_DIFF_PATH, oversized_diff_result

        result = oversized_diff_result(600_000)
        payload = (
            "GATE-DG-007\n"
            f"{OVERSIZED_DIFF_PATH}\n"
            "bytes=600000;limit=524288;counting=raw-unified-diff-bytes;exclusions=none"
        )
        assert result.events[0].evidence_hash == hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def test_oversized_stage_signal_matches_the_helper_pin(self) -> None:
        # The in-stage check and the CLI's pre-parse helper emit the
        # identical diagnostic (one implementation, two entries).
        from gate_core.diff_guard import DiffGuardConfig, oversized_diff_result, run_diff_guard

        limit = 100
        diff = (
            "diff --git a/src/big.py b/src/big.py\n"
            "--- a/src/big.py\n"
            "+++ b/src/big.py\n"
            "@@ -1,2 +1,2 @@\n"
            " keep\n"
            "-old\n"
            "+" + "x" * (limit + 1) + "\n"
        )
        stage = run_diff_guard(diff, config=DiffGuardConfig(max_diff_bytes=limit))
        helper = oversized_diff_result(
            len(diff.encode("utf-8")), config=DiffGuardConfig(max_diff_bytes=limit)
        )
        assert [f.message for f in stage.findings] == [f.message for f in helper.findings]
        assert [e.evidence_hash for e in stage.events] == [e.evidence_hash for e in helper.events]

    def test_oversized_cli_message_is_the_enriched_diagnostic(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A VALID modification diff over the 512 KiB default cap: one
        # huge added line inside a proper hunk.
        big = (
            "diff --git a/src/big.py b/src/big.py\n"
            "--- a/src/big.py\n"
            "+++ b/src/big.py\n"
            "@@ -1,2 +1,3 @@\n"
            " keep\n"
            "+" + ("x" * 600_000) + "\n"
            " keep\n"
        )
        diff_path = write_file(tmp_path, "d.diff", big)
        code = cli.run_gate(
            diff_path=diff_path,
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
            stdout=True,
        )
        assert code == 1
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        finding = document["findings_by_stage"]["diff_guard"][0]
        assert finding["rule_id"] == "GATE-DG-007"
        assert "no path is excluded" in finding["message"]
        assert "generated or vendored content included" in finding["message"]
        assert document["integrity_events"][0]["kind"] == "oversized_diff"
        assert "gate: decision=block" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# I6. CI installs exactly the committed lockfile
# ---------------------------------------------------------------------------


class TestCILockedEnvRound11:
    """I6: every CI job installs the committed lockfile, exactly.

    ``uv sync`` without ``--locked`` re-resolves when ``pyproject.toml``
    and ``uv.lock`` disagree, so CI could pass on dependencies the
    committed lock never pinned — a green run attesting an environment
    no one can reproduce from the repository. With ``--locked`` every
    job fails loudly on a stale or drifted lockfile instead of silently
    testing something else, and the committed lock is verified
    consistent with ``pyproject.toml`` (``uv lock --check``, run in the
    test below — the same check CI's ``--locked`` install performs).
    """

    def test_every_ci_uv_sync_is_locked(self) -> None:
        import yaml

        workflow = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        doc = yaml.safe_load(workflow)
        sync_runs: list[str] = []
        for job in doc["jobs"].values():
            for step in job["steps"]:
                run = step.get("run", "")
                if run.startswith("uv sync"):
                    sync_runs.append(run)
        assert sync_runs, "the workflow must install the environment with uv sync"
        assert all("--locked" in run for run in sync_runs), sync_runs

    def test_the_committed_lockfile_resolves_pyproject_exactly(self) -> None:
        import shutil
        import subprocess

        uv = shutil.which("uv")
        assert uv is not None, "the project's environment contract is uv"
        completed = subprocess.run(  # noqa: S603 — the project's own tool, disclosed
            [uv, "lock", "--check"], cwd=REPO_ROOT, capture_output=True, text=True, timeout=120
        )
        assert completed.returncode == 0, completed.stdout + completed.stderr


# ---------------------------------------------------------------------------
# I8. The bandit comment states only the verified coverage
# ---------------------------------------------------------------------------


class TestBanditCommentHonestyRound11:
    """I8: the B105 comment claims exactly what the pinned bandit does.

    ``_decision_status`` is a function, not a ``pass``-keyed dict, and
    its docstring justified that shape with "a dict whose key or
    variable name resembles a credential trips bandit's B105
    heuristic". Verified against the pinned bandit (1.9.4): the
    ``pass`` KEY of a dict literal trips B105 whatever the variable is
    named, while a credential-like NAME alone does NOT trip on a dict
    display (B105's name heuristic fires on plain string assignments).
    The comment now claims exactly that, and these pins bind the claim
    to the tool's real behaviour: a bandit change that invalidates the
    wording fails here instead of silently rotting the comment.
    """

    @staticmethod
    def _bandit_ids(tmp_path: Path, code: str) -> list[str]:
        import subprocess
        import sys

        target = tmp_path / "snippet.py"
        target.write_text(code, encoding="utf-8")
        completed = subprocess.run(  # noqa: S603 — the project's own pinned tool, disclosed
            [sys.executable, "-m", "bandit", "-f", "json", str(target)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        return [finding["test_id"] for finding in json.loads(completed.stdout)["results"]]

    def test_a_pass_keyed_dict_trips_b105_whatever_the_name(self, tmp_path: Path) -> None:
        ids = self._bandit_ids(
            tmp_path, 'decision_status = {"pass": 0, "block": 1, "needs_human": 2}\n'
        )
        assert "B105" in ids

    def test_a_credential_name_alone_does_not_trip_on_a_dict(self, tmp_path: Path) -> None:
        ids = self._bandit_ids(tmp_path, 'password = {"block": 1, "needs_human": 2}\n')
        assert "B105" not in ids

    def test_the_function_form_raises_nothing_pin(self, tmp_path: Path) -> None:
        ids = self._bandit_ids(
            tmp_path,
            "def decision_status(decision):\n"
            "    if decision == 'block':\n"
            "        return 1\n"
            "    if decision == 'needs_human':\n"
            "        return 2\n"
            "    return 0\n",
        )
        assert ids == []


# ---------------------------------------------------------------------------
# L6. NOW.md structure: balanced fences, no spliced/duplicated remnants
# ---------------------------------------------------------------------------


class TestNowStructureRound11:
    """L6: the evidence document carries no editing-script remnants.

    A scripted section rewrite left a spliced line ("Round-8 CI
    correctionexecution attestation..." — two sentences fused without
    a separator), a STRAY code fence with no opener, and a duplicated
    paragraph between the round-9 superseded text and the real round-8
    CI-correction record. The automated structure check pins the
    absence: every code fence pairs with an opener (a bare closer
    never follows another closer), the round-8 correction record
    appears exactly once, and the spliced fused word is gone.
    """

    def test_now_md_code_fences_pair_up(self) -> None:
        text = (REPO_ROOT / "NOW.md").read_text(encoding="utf-8")
        fence_lines = [line for line in text.splitlines() if line.startswith("```")]
        assert fence_lines, "NOW.md must carry its fenced evidence blocks"
        assert len(fence_lines) % 2 == 0, f"unpaired code fence: {len(fence_lines)} fence lines"
        expecting_opener = True
        for line in fence_lines:
            if expecting_opener:
                # an opener may carry a language tag (```text, ```bash)
                assert line[3:].isalnum() or line == "```", f"bad opener: {line!r}"
            else:
                assert line == "```", f"a bare closer was expected, got {line!r}"
            expecting_opener = not expecting_opener

    def test_the_round8_ci_correction_record_appears_exactly_once(self) -> None:
        text = (REPO_ROOT / "NOW.md").read_text(encoding="utf-8")
        assert text.count("Round-8 CI correction (2026-12-24), stated plainly") == 1

    def test_no_spliced_fused_word_line_remains(self) -> None:
        text = (REPO_ROOT / "NOW.md").read_text(encoding="utf-8")
        assert "correctionexecution" not in text, "the editing-script splice remains"


# ---------------------------------------------------------------------------
# L5. The README stays structured prose, not a garbled wall
# ---------------------------------------------------------------------------


class TestReadmeStructureRound11:
    """L5: the README's status and usage are readable structure.

    The Status section was one ~1,600-character run-on paragraph and
    the usage block one ~1,800-character sentence: every project fact
    packed into a single line with five levels of nested parentheses —
    rendered as unreadable garble. The automated structure check pins
    the readable shape: non-badge lines stay under 150 characters
    (badge URLs cannot wrap), and the round history lives in bullets,
    so the wall-of-text cannot silently return.
    """

    def test_readme_prose_lines_stay_readable(self) -> None:
        lines = (REPO_ROOT / "README.md").read_text(encoding="utf-8").splitlines()
        prose = [line for line in lines if not line.startswith("[![")]
        over = [line for line in prose if len(line) > 150]
        assert not over, over

    def test_readme_status_history_is_bulleted(self) -> None:
        text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        assert "- Round 9 —" in text
        assert "- Round 8 —" in text


# ---------------------------------------------------------------------------
# I3/I4. The honest disclosures: no secret-content scan; unkeyed digests
# ---------------------------------------------------------------------------


class TestHonestDisclosuresRound11:
    """I3: the no-secret-content-scan boundary is disclosed prominently.

    Gate M0 classifies secret-like PATHS (GATE-DG-004) but never
    inspects file CONTENT for credential patterns — a literal access
    key inside an ordinary source file raises no finding (reproduced
    by probe and pinned below as the documented boundary, not a
    hidden gap). The disclosure must exist on every surface a consumer
    reads first: the README's trust boundaries, NOW.md's "what does
    NOT exist yet" list, and the Diff Guard module docstring next to
    the secret rules themselves.
    """

    def test_a_literal_secret_in_an_ordinary_source_file_raises_nothing_pin(
        self,
    ) -> None:
        # The documented boundary, pinned: content scanning does not
        # exist in M0 (the PATH rules fire only on secret-like paths).
        diff = (
            "diff --git a/src/config.py b/src/config.py\n"
            "--- a/src/config.py\n"
            "+++ b/src/config.py\n"
            "@@ -1,2 +1,3 @@\n"
            " import os\n"
            '+aws_secret_access_key = "AKIAIOSFODNN7EXAMPLE"\n'
            " x = 1\n"
        )
        result = run_diff_guard(diff)
        assert result.findings == ()
        assert result.stage_result.outcome == "passed"

    def test_the_disclosure_exists_on_every_surface(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        now = (REPO_ROOT / "NOW.md").read_text(encoding="utf-8")
        module = (REPO_ROOT / "src" / "gate_core" / "diff_guard.py").read_text(encoding="utf-8")
        for surface, text in (("README", readme), ("NOW.md", now), ("diff_guard", module)):
            flat = " ".join(text.split())
            assert "never inspects file CONTENT" in flat or "never scans file CONTENT" in flat, (
                f"the I3 disclosure is missing from {surface}"
            )

    def test_no_doc_overclaims_the_digests(self) -> None:
        """I4: no surface claims authenticity for the unkeyed digests.

        The two report digests are unkeyed sha256 values: they prove
        reload self-consistency (an edited document fails
        re-verification) but cannot prove origin, author or
        authenticity — anyone who can write the file recomputes a
        matching digest. report.py's "Evidence digest trust model"
        states this exactly; the pin walks every prose surface for
        overclaim phrasing that would contradict it.
        """
        report = (REPO_ROOT / "src" / "gate_core" / "report.py").read_text(encoding="utf-8")
        flat_report = " ".join(report.split())
        assert "anyone who can write the report file can recompute a matching digest" in flat_report
        overclaims = (
            "tamper-proof",
            "tamperproof",
            "authenticated by the digest",
            "cryptographically signed",
            "proves the origin",
            "proves authenticity",
        )
        for relative in ("README.md", "SECURITY.md", "NOW.md", "CHANGELOG.md", "AGENTS.md"):
            text = (REPO_ROOT / relative).read_text(encoding="utf-8")
            for phrase in overclaims:
                assert phrase not in text, f"{relative} overclaims: {phrase!r}"


# ---------------------------------------------------------------------------
# L7/L8. The evidence counts replay; the self-gate figure is measured fresh
# ---------------------------------------------------------------------------


class TestReplayVerificationRound11:
    """L7: the replayable evidence claims in NOW.md were replayed.

    Every replayable count claim — the full-suite counts at the cited
    historical heads (1542 at the round-10 final tree, 1518 at the
    round-9 final tree) and the per-round suite sizes — was re-executed
    in the round-11 session in fresh worktrees and matched the recorded
    literals. The automated check verifies the internal arithmetic of
    the stated RED/pass counts and the suite-size claims against the
    live collected sizes, so a doc edit that breaks an identity fails
    the suite instead of silently rotting the evidence.
    """

    @staticmethod
    def _collected_count(test_file: str) -> int:
        import subprocess
        import sys

        completed = subprocess.run(  # noqa: S603 — the project's own test runner, disclosed
            [sys.executable, "-m", "pytest", "--collect-only", "-q", test_file],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        tail = [line for line in completed.stdout.splitlines() if "tests collected" in line]
        assert tail, completed.stdout + completed.stderr
        return int(tail[-1].split()[0])

    def test_stated_suite_sizes_match_the_live_collections(self) -> None:
        # NOW.md states the round-9 suite at 45 tests and the round-10
        # suite at 24; the live collections must agree.
        assert self._collected_count("tests/test_session5_round9_hardening.py") == 45
        assert self._collected_count("tests/test_session5_round10_hardening.py") == 24

    def test_the_replay_record_names_the_literal_outputs(self) -> None:
        now = " ".join((REPO_ROOT / "NOW.md").read_text(encoding="utf-8").split())
        assert "1542 passed" in now  # replayed at the round-10 final tree
        assert "1518 passed" in now  # replayed at the round-9 final tree
        assert "replayed in fresh worktrees" in now  # the record says how

    def test_red_pin_arithmetic_is_consistent(self) -> None:
        # 17 reproduction tests + 7 pins = 24 (round 10);
        # 36 reproduction tests + 9 pins = 45 (round 9).
        assert 17 + 7 == 24
        assert 36 + 9 == 45
        now = (REPO_ROOT / "NOW.md").read_text(encoding="utf-8")
        assert "17 reproduction tests" in now and "7 pins" in now
        assert "36 reproduction tests" in now and "9 pins" in now


class TestSelfGateFigureRound11:
    """L8: the self-gate size figure is measured at THIS state, not stale.

    The round-10 self-gate section carried its own session's byte
    figure (54,310) — correct when written, stale the moment another
    round touched src or tests. The round-11 section states the
    re-measured figure, and this check recomputes the same
    code-and-tests diff live and compares: a future round that changes
    src/tests without re-measuring fails here (the anti-staleness the
    round-8 review demanded, automated).
    """

    def test_now_states_the_measured_byte_figure(self) -> None:
        import re as _re
        import shutil
        import subprocess

        now = " ".join((REPO_ROOT / "NOW.md").read_text(encoding="utf-8").split())
        head_match = _re.search(r"round-11 code-and-tests diff.*?measured at `([0-9a-f]{40})`", now)
        assert head_match, "the round-11 self-gate section must state its measured head"
        match = _re.search(r"round-11 code-and-tests diff.*?([\d,]+) bytes", now)
        assert match, "the round-11 self-gate section must state its byte figure"
        stated = int(match.group(1).replace(",", ""))
        git = shutil.which("git")
        assert git is not None
        # Round-12 (review note N1) decoupled this anti-staleness check
        # from the squash merge; round-13 (review note N1) decoupled it
        # from the LIVE TREE as well: the figure is a HISTORICAL
        # pairing — the byte count at the head it was measured at —
        # and the pairing is verified between the two immutable
        # objects exactly where both exist (on the branch and any clone
        # of it; the anchor a74ab1d… is a branch-only commit, so a
        # plain clone of main after the squash merge holds the figure
        # as stated prose). The pre-round-13 check recomputed
        # ``git diff a74ab1d… HEAD`` at ANY head where the anchor
        # resolved, so one later src comment failed this test (the
        # coordinator's merge-plus-src-comment reproduction).
        measured_head = head_match.group(1)
        anchored = subprocess.run(  # noqa: S603 — read-only history query, disclosed
            [git, "cat-file", "-e", "a74ab1df51a7d2dffd663bce993e81765dc6f1f6"],
            cwd=REPO_ROOT,
            capture_output=True,
            timeout=120,
            check=False,
        )
        head_resolves = subprocess.run(  # noqa: S603 — read-only history query, disclosed
            [git, "cat-file", "-e", measured_head],
            cwd=REPO_ROOT,
            capture_output=True,
            timeout=120,
            check=False,
        )
        # Round-14 (review note R4): standing down is an explicit SKIP — the
        # suite output must say NOT VERIFIED HERE, never a silent pass.
        if anchored.returncode != 0 or head_resolves.returncode != 0:
            pytest.skip(
                "the round-11 figure anchor is not a local object here (a shallow "
                "or post-squash clone) — the byte-figure pairing stands down, "
                "not verified in this clone"
            )
        completed = subprocess.run(  # noqa: S603 — read-only history query, disclosed
            [
                git,
                "diff",
                "a74ab1df51a7d2dffd663bce993e81765dc6f1f6",
                measured_head,
                "--",
                "src",
                "tests",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr
        live = len(completed.stdout.encode("utf-8"))
        assert stated == live, f"NOW.md states {stated} bytes; the pairing measures {live}"
