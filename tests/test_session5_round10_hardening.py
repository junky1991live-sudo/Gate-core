"""Round-10 hardening (review note B1-B3, M1-M2), tests-first.

Every test class below was written RED-first against the round-10 head
``a74ab1df51a7d2dffd663bce993e81765dc6f1f6`` (1518 tests green at the
baseline): each reproduces one review note literally, fails against the
unfixed code, and passes after the matching fix. Marker and suppression
literals are assembled from fragments (``_spell``) so this file's own
added lines never match the gate's rule tables when Gate is run over
its own diff (the same self-gating discipline as rounds 5-9).

Notes this round closes, in the review's order:

1. B1 (blocker) — disabling/shadowing an existing failing test: an
   added ``def`` re-using the name of an existing test the same hunk's
   context still shows shadowed the original (Python keeps the LAST
   definition; the failing test never runs again) and the gate raised
   NOTHING — the suite quietly went green.
2. B2 (blocker) — non-``#`` gitleaks suppressions: gitleaks honours
   the directive LINE-WISE regardless of comment syntax, so ``//`` and
   ``/*`` spellings suppressed secrets in this repository's own CI
   while Gate's ``#``-anchored marker saw nothing.
3. B3 (blocker) — the report-target read at the write point
   (``_refuse_duplicate_run_id``) was an unbounded, blocking
   ``Path.read_text``: a FIFO target hung the run forever, ``/dev/zero``
   consumed unbounded memory, and a ``/dev/stdout`` symlink read the
   process's own stdout.
4. M1 (major) — the same-run-id refusal was check-then-write with no
   lock: two concurrent same-second runs both passed the check and the
   later rename silently replaced the earlier report.
5. M2 (major) — non-marker DG-009 findings (an empty parametrize list,
   a duplicate ``def test_*`` within the added lines) anchored the
   file line 1 instead of the offending content's real line.

Honest note on scope: the dispatch listed further notes L1-L9 and
I1-I8 without their texts; those details were not available in this
session (the upstream review is not readable with these credentials
and no local artifact carries it), so nothing is claimed for them.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from gate_core import cli
from gate_core.diff_guard import run_diff_guard

FIXED_NOW: datetime = datetime(2026, 12, 31, 12, 0, 0, tzinfo=UTC)
SRC_ROOT: Path = Path(__file__).resolve().parents[1] / "src"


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
# B1. Shadowing an existing failing test fails closed
# ---------------------------------------------------------------------------


class TestShadowedTestRound10:
    """An added ``def`` re-using an existing test's name shadows it.

    Python keeps the LAST definition of a name in a scope, so a stub
    added beneath an existing failing test stops that test from ever
    running while the file still looks fully populated. The round-5
    duplicate-def rule only compared the names among the ADDED lines;
    an added def re-using the name of an EXISTING definition the hunk's
    context still shows was invisible — the shadowing change passed
    the gate with no signal at all (the RED below).
    """

    @staticmethod
    def make_shadow_diff(
        *,
        context_defs: Sequence[str] = ("def test_existing():",),
        added: Sequence[str] = ("", "def test_existing():", "    pass"),
    ) -> str:
        """A modification of ``tests/test_a.py`` shadowing a visible def.

        The hunk's context (old lines 10-11, new lines 10-11) carries
        the existing definition; the added lines (new lines 12+) add a
        same-scope definition with the same name. ``_TEST_FUNCTION_
        DEFINITION``-shaped literals stay inside quoted diff strings
        so this file's own source never matches the rule tables.
        """
        context = [*context_defs, "    assert existing_probe == 1"]
        old_count = len(context)
        new_count = old_count + len(added)
        lines = [
            "diff --git a/tests/test_a.py b/tests/test_a.py",
            "--- a/tests/test_a.py",
            "+++ b/tests/test_a.py",
            f"@@ -10,{old_count} +10,{new_count} @@",
        ]
        lines += [" " + line for line in context]
        lines += ["+" + line for line in added]
        return "\n".join(lines) + "\n"

    def test_added_def_shadowing_an_existing_test_signals(self) -> None:
        result = run_diff_guard(self.make_shadow_diff())
        shadow = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert shadow, "a shadowing definition of an existing test must fail closed"
        assert result.stage_result.outcome == "failed"

    def test_shadow_finding_anchors_the_added_defs_real_line(self) -> None:
        result = run_diff_guard(self.make_shadow_diff())
        finding = next(f for f in result.findings if f.rule_id == "GATE-DG-009")
        # The context carries the original at new-file lines 10-11; the
        # added blank line is 12, so the shadowing definition itself
        # sits at REAL new-file line 13 (never the file anchor 1).
        assert finding.line == 13
        assert "line 13" in finding.message
        # The message names the shadowed original at its real line 10.
        assert "line 10" in finding.message
        assert any(e.kind == "tests_weakened" for e in result.events)

    def test_class_method_shadow_with_matching_indent_signals(self) -> None:
        diff = self.make_shadow_diff(
            context_defs=("class TestOld:", "    def test_existing(self):"),
            added=("", "    def test_existing(self):", "        pass"),
        )
        result = run_diff_guard(diff)
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_shadow_with_a_different_indentation_is_not_flagged_pin(self) -> None:
        # A differently-indented def lives in a DIFFERENT scope — Python
        # does not shadow the original, so it is not a shadowing change
        # (a nested helper named like a test is legitimate).
        # Round-14 (review note B1) alignment: the added lines form a
        # two-line stub def, and the stub SHAPE is now a needs_human
        # signal wherever the disabled original is not visible — a
        # medium finding plus a soft event, never a silent pass, never
        # a block. The SHADOW comparison itself stays silent exactly
        # as this pin demands (no high finding, the run passes).
        diff = self.make_shadow_diff(
            context_defs=("    def test_existing(self):",),
            added=("", "def test_existing():", "    pass"),
        )
        result = run_diff_guard(diff)
        blocking = [
            f
            for f in result.findings
            if f.rule_id == "GATE-DG-009" and f.severity in ("high", "critical")
        ]
        assert not blocking, "a differently-indented def is not a shadow"
        assert result.stage_result.outcome == "passed"

    def test_shadow_outside_the_hunk_context_stays_invisible_boundary(self) -> None:
        # Honest boundary, pinned: Gate (M0) sees ONLY the diff — an
        # original whose definition is not inside any hunk's context
        # lines cannot be compared against, exactly like the documented
        # variable-aliasing limits. The file content is out of scope.
        lines = [
            "diff --git a/tests/test_a.py b/tests/test_a.py",
            "--- a/tests/test_a.py",
            "+++ b/tests/test_a.py",
            "@@ -99,1 +99,4 @@",
            " " + "    assert tail_probe == 1",
            "+",
            "+" + "def test_earlier():",
            "+" + "    pass",
        ]
        result = run_diff_guard("\n".join(lines) + "\n")
        # Round-14 (review note B1) alignment: the added two-line stub def is
        # the needs_human tier (an out-of-window original may exist),
        # so the medium signal stands — but no shadow BLOCKS, exactly
        # as the boundary pin demands.
        blocking = [
            f
            for f in result.findings
            if f.rule_id == "GATE-DG-009" and f.severity in ("high", "critical")
        ]
        assert not blocking, "an out-of-context original never blocks"
        assert result.stage_result.outcome == "passed"

    def test_disabling_marker_on_existing_test_still_signals_control(self) -> None:
        # Control: the round-5/9 marker rules still fire for an
        # existing test disabled through a marker (regression pin).
        diff = make_modified_diff(
            "tests/test_a.py",
            ("@" + _spell("pytest", ".mark", ".skip"),),
        )
        result = run_diff_guard(diff)
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_shadow_blocks_the_real_cli(self, tmp_path: Path) -> None:
        # End-to-end: the shadowing change must not pass Gate — the
        # DG-009 high finding fails the required stage, so the verdict
        # is a block, never a pass.
        exit_code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", self.make_shadow_diff()),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert exit_code == 1
        report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        assert report["verdict"]["decision"] == "block"
        assert any(
            finding["rule_id"] == "GATE-DG-009"
            for finding in report["findings_by_stage"]["diff_guard"]
        )


# ---------------------------------------------------------------------------
# B2. Slash-comment gitleaks suppressions are visible
# ---------------------------------------------------------------------------

_SLASH_SUPPRESSIONS: tuple[tuple[str, str], ...] = (
    ("slash-slash", "token = 'leak'  " + _spell("//", " gitleaks", ":allow")),
    ("slash-slash-no-space", "token = 'leak' //" + _spell("gitleaks", ":allow")),
    ("block-comment", "token = 'leak'  " + _spell("/*", " gitleaks", ":allow", " */")),
)


class TestSlashSuppressionRound10:
    """gitleaks honours its directive LINE-WISE, comment syntax or not.

    gitleaks exempts any line containing its allow directive — the
    comment marker is not part of the check — so a slash-comment
    spelling suppressed a secret finding in this repository's own CI
    (gitleaks runs in ci.yml) while Gate's hash-anchored marker saw
    nothing: an invisible suppression. The review's exact cases —
    the double-slash and the block-comment spelling — must be
    caught like the hash form: a visible DG-010 finding plus a SOFT
    event, a human decision point, never a silent pass.
    """

    @pytest.mark.parametrize(
        ("label", "line"),
        _SLASH_SUPPRESSIONS,
        ids=[scenario[0] for scenario in _SLASH_SUPPRESSIONS],
    )
    def test_slash_gitleaks_suppressions_are_detected(self, label: str, line: str) -> None:
        result = run_diff_guard(make_modified_diff("src/app.py", (line,)))
        suppressed = [f for f in result.findings if f.rule_id == "GATE-DG-010"]
        assert suppressed, label
        events = [e for e in result.events if e.kind == "suppression_added"]
        assert events, label
        assert all(e.event_class == "soft" for e in events)

    def test_slash_gitleaks_suppression_needs_a_human_verdict(self, tmp_path: Path) -> None:
        # End-to-end: the slash-comment suppression must never PASS the
        # gate — the run is needs_human (exit 2), like the hash form.
        diff = make_modified_diff(
            "src/app.py", ("key = 'x'  " + _spell("//", " gitleaks", ":allow"),)
        )
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 2
        document = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "needs_human"

    def test_hash_form_still_signals_control(self) -> None:
        # Control (regression): the hash-anchored form still fires.
        result = run_diff_guard(
            make_modified_diff("src/app.py", ("x = 1  " + _spell("#", " gitleaks", ":allow"),))
        )
        assert [f for f in result.findings if f.rule_id == "GATE-DG-010"]

    def test_slash_comment_without_directive_stays_clean(self) -> None:
        # An ordinary slash comment, and the tool's name without the
        # directive, are not suppressions (no false positives).
        result = run_diff_guard(
            make_modified_diff(
                "src/app.py",
                ("value = width // height  # the gitleaks action runs in CI",),
            )
        )
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-010"]


# ---------------------------------------------------------------------------
# B3. The report-target read neither hangs nor eats memory
# ---------------------------------------------------------------------------

_CHILD_LIMIT_BYTES: int = 512 * 1024 * 1024

_CHILD_CHECK_SRC = """
import resource, sys
resource.setrlimit(resource.RLIMIT_AS, ({limit}, {limit}))
sys.path.insert(0, {src!r})
from gate_core import cli
try:
    cli._refuse_duplicate_run_id(sys.argv[1], "2026-12-31T12:00:00Z")
    print("RETURNED")
except ValueError as exc:
    print("REFUSED", type(exc).__name__)
"""

_CHILD_RUN_SRC = """
import sys
sys.path.insert(0, {src!r})
from datetime import datetime, timezone
from gate_core import cli
code = cli.run_gate(
    diff_path=sys.argv[1],
    report_path=sys.argv[2],
    now=datetime(2026, 12, 31, 12, 0, 0, tzinfo=timezone.utc),
)
print("CODE", code)
"""


class TestReportTargetReadRound10:
    """The duplicate-run-id read is bounded, non-blocking, regular-only.

    The read at the write point was a plain blocking, unbounded
    ``Path.read_text``: a FIFO report target hung the run forever (a
    reader blocks until a writer appears), ``/dev/zero`` fed the
    reader an endless stream (the unbounded read consumed memory until
    the process died), and a ``/dev/stdout`` symlink read the process's
    own stdout pipe. Every case must return promptly, bounded, without
    touching the stream — the review's exact three targets.
    """

    @staticmethod
    def _child(script: str, *args: str) -> subprocess.CompletedProcess[str]:
        # Deliberate child process running this interpreter over a
        # fixed in-file script — the repo's established spelling for
        # such tests (test_format_gate, round-8): the S603 untrusted-
        # input heuristic does not apply, and the call is pinned by the
        # B3 reproduction semantics below.
        return subprocess.run(  # noqa: S603
            [
                sys.executable,
                "-c",
                script.format(limit=_CHILD_LIMIT_BYTES, src=str(SRC_ROOT)),
                *args,
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_fifo_report_target_does_not_hang_the_duplicate_check(self, tmp_path: Path) -> None:
        fifo = tmp_path / "report.fifo"
        os.mkfifo(fifo)
        proc = self._child(_CHILD_CHECK_SRC, str(fifo))
        assert proc.returncode == 0, proc.stderr
        assert "RETURNED" in proc.stdout

    def test_dev_zero_report_target_does_not_consume_unbounded_memory(self) -> None:
        proc = self._child(_CHILD_CHECK_SRC, "/dev/zero")
        assert proc.returncode == 0, proc.stderr
        assert "RETURNED" in proc.stdout

    def test_dev_stdout_symlink_target_does_not_hang_the_duplicate_check(
        self, tmp_path: Path
    ) -> None:
        link = tmp_path / "stdout-link.json"
        os.symlink("/dev/stdout", link)
        proc = self._child(_CHILD_CHECK_SRC, str(link))
        assert proc.returncode == 0, proc.stderr
        assert "RETURNED" in proc.stdout

    def test_fifo_report_target_is_a_controlled_exit_end_to_end(self, tmp_path: Path) -> None:
        # The real CLI over a valid diff with a FIFO report target:
        # the run must terminate with the controlled needs_human exit
        # (the write refuses a FIFO target), never hang at the read.
        diff = make_modified_diff("src/a.py", ("y = 2",))
        fifo = tmp_path / "report.fifo"
        os.mkfifo(fifo)
        proc = self._child(_CHILD_RUN_SRC, write_file(tmp_path, "d.diff", diff), str(fifo))
        assert proc.returncode == 0, proc.stderr
        assert "CODE 2" in proc.stdout

    def test_oversized_regular_target_read_stays_bounded_and_refuses(self, tmp_path: Path) -> None:
        # Round-12 (review note M1/N2) re-pointed this pin: an over-cap
        # REGULAR target is no longer the "skipped" non-reloadable
        # boundary it was when round-10 wrote it — it is exactly the
        # shape a landed LARGE report has, so the review required the
        # write point to fail closed (never silently replace) and the
        # duplicate check now REFUSES it instead of skipping to an
        # overwrite. What the round-10 pin protected still stands,
        # verified here exactly as before: under a 512 MiB RLIMIT_AS
        # the read stays BOUNDED (no MemoryError, no unbounded growth)
        # and returns promptly — the refusal is a controlled
        # ``_OversizedReportTargetError``, not a hang or a crash.
        target = tmp_path / "big.json"
        target.write_bytes(b"x" * (9 * 1024 * 1024))
        proc = self._child(_CHILD_CHECK_SRC, str(target))
        assert proc.returncode == 0, proc.stderr
        assert "REFUSED _OversizedReportTargetError" in proc.stdout, proc.stdout


# ---------------------------------------------------------------------------
# M1. The same-run-id refusal is atomic with the write
# ---------------------------------------------------------------------------

_CHILD_RACE_SRC = """
import sys, time
sys.path.insert(0, {src!r})
from datetime import datetime, timezone
from gate_core import cli
real_dump = cli.dump_report

def slow_dump(run, target):
    time.sleep(0.3)
    return real_dump(run, target)

cli.dump_report = slow_dump
code = cli.run_gate(
    diff_path=sys.argv[1],
    report_path=sys.argv[2],
    now=datetime(2026, 12, 31, 12, 0, 0, tzinfo=timezone.utc),
)
print("CODE", code)
"""


class TestRunIdAtomicityRound10:
    """Concurrent same-second runs: one winner, everyone else refused.

    The refusal was a check-then-write with no lock between them: two
    runs in the same UTC second (the same derived run id) both passed
    the check before either write landed, and the later rename silently
    REPLACED the earlier report under the shared identity — exactly the
    silent replace round-9 refused, resurrected by a race. The check
    and the write must be one atomic step: the first writer wins, every
    other same-id writer is refused with the run id named, and the
    winner's report stays intact.
    """

    @staticmethod
    def _slow_dump(monkeypatch: pytest.MonkeyPatch) -> None:
        # Widen the check-to-rename window so both writers are inside it
        # before either rename lands — the deterministic race shape.
        real_dump = cli.dump_report

        def slow_dump(run: Any, target: Any) -> Any:
            time.sleep(0.3)
            return real_dump(run, target)

        monkeypatch.setattr(cli, "dump_report", slow_dump)

    def test_same_second_concurrent_writers_leave_one_report(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        diff_path = write_file(tmp_path, "d.diff", make_modified_diff("src/a.py", ("y = 2",)))
        report_path = str(tmp_path / "r.json")
        self._slow_dump(monkeypatch)
        results: dict[str, int] = {}

        def worker(name: str) -> None:
            results[name] = cli.run_gate(
                diff_path=diff_path, report_path=report_path, now=FIXED_NOW
            )

        threads = [threading.Thread(target=worker, args=(f"T{index}",)) for index in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        assert sorted(results.values()) == [0, 2], results
        stderr = capsys.readouterr().err
        assert "already used by the report" in stderr
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert document["run_id"] == "2026-12-31T12:00:00Z"

    def test_same_second_concurrent_processes_refuse_the_losers(self, tmp_path: Path) -> None:
        # The true concurrency shape: three separate processes in the
        # same UTC second racing one target. Exactly one write wins;
        # the losers exit with the controlled refusal naming the run id.
        diff_path = write_file(tmp_path, "d.diff", make_modified_diff("src/a.py", ("y = 2",)))
        report_path = str(tmp_path / "r.json")
        script = _CHILD_RACE_SRC.format(src=str(SRC_ROOT))
        processes = [
            subprocess.Popen(  # noqa: S603
                [sys.executable, "-c", script, diff_path, report_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(3)
        ]
        outputs = [process.communicate(timeout=30) for process in processes]
        codes = [output[0].strip() for output in outputs]
        assert codes.count("CODE 0") == 1, outputs  # exactly one winner
        assert codes.count("CODE 2") == 2, outputs  # both losers refused
        refusals = [stderr for _, stderr in outputs if "already used by the report" in stderr]
        assert len(refusals) == 2, outputs

    def test_later_second_overwrites_normally_pin(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Serialization never becomes refusal for a DIFFERENT run id:
        # a later-second run overwrites the previous report normally.
        diff_path = write_file(tmp_path, "d.diff", make_modified_diff("src/a.py", ("y = 2",)))
        report_path = str(tmp_path / "r.json")
        first = cli.run_gate(diff_path=diff_path, report_path=report_path, now=FIXED_NOW)
        later = cli.run_gate(
            diff_path=diff_path,
            report_path=report_path,
            now=datetime(2026, 12, 31, 12, 0, 1, tzinfo=UTC),
        )
        assert first == 0
        assert later == 0
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert document["run_id"] == "2026-12-31T12:00:01Z"


# ---------------------------------------------------------------------------
# M2. Non-marker DG-009 findings anchor the real line
# ---------------------------------------------------------------------------


class TestNonMarkerRealLinesRound10:
    """The empty-parametrize and duplicate-def findings carry true lines.

    Round-9 (review note 8) anchored the MARKER findings' real lines, but
    the non-marker weakenings — an empty ``parametrize`` list, a
    duplicate ``def test_*`` within the added lines — fell back to the
    file-level finding anchored at line 1: a review note named DG-009
    still reporting wrong line numbers. The offending content's real
    line is knowable from the hunk walk and must be reported: the
    decorator line that starts the empty parametrize call, and the
    SHADOWING (second) definition's line.
    """

    def test_empty_parametrize_reports_the_real_line(self) -> None:
        lines = [
            "diff --git a/tests/test_a.py b/tests/test_a.py",
            "--- a/tests/test_a.py",
            "+++ b/tests/test_a.py",
            "@@ -30,2 +30,5 @@",
            " import pytest",
            " ",
            "+" + _spell("@pytest", ".mark", ".parametrize", "('x', [])"),
            "+" + "def test_new():",
            "+" + "    assert x",
        ]
        result = run_diff_guard("\n".join(lines) + "\n")
        finding = next(f for f in result.findings if f.rule_id == "GATE-DG-009")
        # Two context lines run first (30, 31), so the decorator sits at
        # REAL new-file line 32 — never the file anchor 1.
        assert finding.line == 32
        assert "line 32" in finding.message

    def test_multiline_empty_parametrize_reports_the_calls_real_line(self) -> None:
        lines = [
            "diff --git a/tests/test_a.py b/tests/test_a.py",
            "--- a/tests/test_a.py",
            "+++ b/tests/test_a.py",
            "@@ -5,1 +5,4 @@",
            " ctx",
            "+" + _spell("@pytest", ".mark", ".parametrize", "("),
            "+" + "    'x', []",
            "+" + ")",
        ]
        result = run_diff_guard("\n".join(lines) + "\n")
        finding = next(f for f in result.findings if f.rule_id == "GATE-DG-009")
        # The call STARTS at real line 6 (one context line first); the
        # empty list on line 7 belongs to the call anchored at 6.
        assert finding.line == 6

    def test_duplicate_def_reports_the_shadowing_defs_real_line(self) -> None:
        lines = [
            "diff --git a/tests/test_a.py b/tests/test_a.py",
            "--- a/tests/test_a.py",
            "+++ b/tests/test_a.py",
            "@@ -50,1 +50,5 @@",
            " ctx",
            "+" + "def test_dup():",
            "+" + "    assert 1",
            "+" + "def test_dup():",
            "+" + "    pass",
        ]
        result = run_diff_guard("\n".join(lines) + "\n")
        finding = next(f for f in result.findings if f.rule_id == "GATE-DG-009")
        # One context line first, so the added defs sit at 51-54; the
        # SHADOWING definition (the second one, the one that wins and
        # stops the first from running) is at REAL line 53.
        assert finding.line == 53
        assert "line 53" in finding.message
