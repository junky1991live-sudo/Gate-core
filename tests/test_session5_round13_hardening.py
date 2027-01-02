"""Session 5 round-13 hardening — the round-13 review fixes.

Round-13 items (the reviewer's notes at the review head
``5c231319fff2e8e42cda4ad2cc21813ca37600c1``, PR #8, official CI run
53047550232 green 5/5, coordinator 1647 passed): N1 (the suite and the
docs must hold after the squash merge onto OFFICIAL main — the
round-12 anchor was the FORK's own merge commit ``a16106c…``, which is
not on official main's history at all; the merge base there is
``1680004…`` — and the byte figures were pinned against the live tree),
R1+B1 (the test-removal rebind/del evasions and the ordinary-code
false blocks — one tiered detector: block when the disabled test is
VISIBLE in the diff, needs_human otherwise), B2 (any added line carrying
the gitleaks allow directive needs a human, whatever the marker),
N3 (an undeterminable class scope needs a human, not a block; scope
resolution sees every class header, not only ``Test*`` names), L3 (a
refused over-cap write mirrors the verdict), R2+I2 (pytest's real
prefix-or-glob discovery semantics: ``python_files`` is glob-matched,
``python_classes``/``python_functions`` are prefix-or-glob), R3 (the
over-cap refusal is explicit and permanent until the file is moved),
R4 (checks skipped locally — gitleaks — are reported as skipped, never
as passed), and the round-13 docs sweep.

Marker, suppression and rebind literals are assembled from fragments
so this file's own source never trips the rule tables (the standing
self-gate discipline since round 5); the file names no remote-tracking
ref (the round-12 hermeticity scan covers it).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import pytest

from gate_core import cli
from gate_core.contracts import Finding
from gate_core.diff_guard import run_diff_guard

FIXED_NOW: datetime = datetime(2026, 12, 31, 12, 0, 0, tzinfo=UTC)
REPO_ROOT: Path = Path(__file__).resolve().parents[1]

#: The round-13 review head. It is the marker this file's own
#: session-history check uses (present and ancestral wherever the
#: session history exists — the branch and any clone of it; absent
#: from a plain clone of main after the squash merge, where the
#: git-dependent halves stand down and the citations are historical
#: prose, exactly like the round-12 N1 decoupling).
SESSION_BRANCH_HEAD: str = "5c231319fff2e8e42cda4ad2cc21813ca37600c1"

#: N1 (round-13): the TRUE merge base with official main — the head of
#: ``junky1991live-sudo/Gate-core``'s own ``main`` history. It is an
#: ancestor of this branch (so every clone of the delivered history
#: carries it) AND it survives the squash merge onto official main
#: (main's history is the squash commit's parent). The round-12 anchor
#: ``a16106c…`` is the FORK's own merge commit — a fork-only object
#: that official main never had: the round-12 record wrongly claimed
#: it sat "on main's own history".
OFFICIAL_MERGE_BASE: str = "1680004b7355d5fac283ec935fbdc30e2205da87"

#: The fork-only merge commit the round-12 record anchored at — kept
#: here as the NEGATIVE control (it must not resolve in any clone of
#: official main).
FORK_MERGE_COMMIT: str = "a16106c92f403f467d427321809b1a8a07cbde61"


def _spell(*parts: str) -> str:
    """Assemble a marker/suppression literal from fragments (self-gating)."""
    return "".join(parts)


def write_file(tmp_path: Path, name: str, text: str) -> str:
    target = tmp_path / name
    target.write_text(text, encoding="utf-8")
    return str(target)


def build_modification(path: str, body: Sequence[tuple[str, str]]) -> str:
    """One modified-file section; ``body`` is (kind, text) hunk lines."""
    context = sum(1 for kind, _ in body if kind == " ")
    removed = sum(1 for kind, _ in body if kind == "-")
    added = sum(1 for kind, _ in body if kind == "+")
    lines = [
        f"diff --git a/{path} b/{path}",
        f"--- a/{path}",
        f"+++ b/{path}",
        f"@@ -10,{context + removed} +10,{context + added} @@",
    ]
    lines += [f"{kind}{text}" for kind, text in body]
    return "\n".join(lines) + "\n"


def added_file(path: str, body: str) -> str:
    """A unified-diff section creating a new text file from ``body``."""
    count = len(body.splitlines())
    return (
        f"diff --git a/{path} b/{path}\n"
        "new file mode 100644\n"
        "index 0000000..2222222\n"
        "--- /dev/null\n"
        f"+++ b/{path}\n"
        f"@@ -0,0 +1,{count} @@\n" + "".join(f"+{line}\n" for line in body.splitlines())
    )


def run_git(*arguments: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    """One read-only git query (the repo's established test spelling)."""
    git = shutil.which("git")
    assert git is not None
    return subprocess.run(  # noqa: S603 — read-only history query, disclosed
        [git, *arguments],
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def session_history_is_this_checkout() -> bool:
    """True when the session-5 branch history is this checkout's own.

    Same shape as the round-12 marker with the round-13 review head:
    present and ancestral on the branch (and any clone of it), absent
    from a plain clone of main after the squash merge.
    """
    marker = run_git("cat-file", "-e", SESSION_BRANCH_HEAD)
    ancestor = run_git("merge-base", "--is-ancestor", SESSION_BRANCH_HEAD, "HEAD")
    return (REPO_ROOT / ".git").exists() and marker.returncode == 0 and ancestor.returncode == 0


def _scratch_repo(tmp_path: Path, name: str) -> Path:
    repo = tmp_path / name
    repo.mkdir()
    git = shutil.which("git")
    assert git is not None
    subprocess.run(  # noqa: S603 — scratch repo construction, disclosed
        [git, "init", "-q"],
        cwd=str(repo),
        capture_output=True,
        check=False,
    )
    return repo


def _post_squash_official_main(tmp_path: Path) -> Path:
    """A clone shaped like OFFICIAL main after the PR-8 squash merge.

    Built from objects only — the fetch names the official merge base
    by its full hash, never a ref — so it is constructible in ANY clone
    of the delivered history (the branch, the delivery bundle) AND in
    any clone of official main. It carries official main's own history
    (anchored at ``1680004…``, the true merge base) plus exactly ONE
    single-parent commit carrying this checkout's committed tree: the
    state official CI runs on after the squash merge. The fork's own
    merge commit does not exist there.
    """
    import io
    import tarfile

    sim = _scratch_repo(tmp_path, "post-squash-official-main")
    git = shutil.which("git")
    assert git is not None
    for arguments in (
        ("fetch", "-q", str(REPO_ROOT), OFFICIAL_MERGE_BASE),
        ("checkout", "-q", OFFICIAL_MERGE_BASE),
    ):
        subprocess.run(  # noqa: S603 — scratch repo construction, disclosed
            [git, *arguments],
            cwd=str(sim),
            capture_output=True,
            check=False,
        )
    # Clear the worktree (keep .git) so the branch tree replaces
    # main's instead of layering over it.
    for entry in sim.iterdir():
        if entry.name == ".git":
            continue
        if entry.is_dir():
            shutil.rmtree(entry)
        else:
            entry.unlink()
    archive = subprocess.run(  # noqa: S603 — read-only tree export, disclosed
        [git, "archive", "--format=tar", "HEAD"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert archive.returncode == 0, archive.stderr
    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r") as tar:
        tar.extractall(sim, filter="data")
    for arguments in (
        ("add", "-A"),
        ("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "squash merge (#8)"),
    ):
        subprocess.run(  # noqa: S603 — scratch repo construction, disclosed
            [git, *arguments],
            cwd=str(sim),
            capture_output=True,
            check=False,
        )
    return sim


def _src_comment_worktree(tmp_path: Path) -> Path:
    """This checkout's committed state plus ONE later src comment commit.

    The "after a src change" surface: every commit of the delivered
    history is present (the fetch names this checkout's HEAD by its
    full hash, never a ref), and one extra commit touches only a
    source comment. The round-12/round-11 byte figures were measured
    BEFORE such a change — a live-tree comparison breaks here (the
    round-13 defect), the measured-at-head decoupling must hold.
    """
    import io
    import tarfile

    head = run_git("rev-parse", "HEAD")
    assert head.returncode == 0, head.stderr
    sim = _scratch_repo(tmp_path, "src-comment-worktree")
    git = shutil.which("git")
    assert git is not None
    for arguments in (
        ("fetch", "-q", str(REPO_ROOT), head.stdout.strip()),
        ("checkout", "-q", head.stdout.strip()),
    ):
        subprocess.run(  # noqa: S603 — scratch repo construction, disclosed
            [git, *arguments],
            cwd=str(sim),
            capture_output=True,
            check=False,
        )
    archive = subprocess.run(  # noqa: S603 — read-only tree export, disclosed
        [git, "archive", "--format=tar", "HEAD"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert archive.returncode == 0, archive.stderr
    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r") as tar:
        tar.extractall(sim, filter="data")
    init = sim / "src" / "gate_core" / "__init__.py"
    init.write_text(
        init.read_text(encoding="utf-8") + "# a later src change, after the measurement\n",
        encoding="utf-8",
    )
    for arguments in (
        ("add", "-A"),
        ("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "later src comment"),
    ):
        subprocess.run(  # noqa: S603 — scratch repo construction, disclosed
            [git, *arguments],
            cwd=str(sim),
            capture_output=True,
            check=False,
        )
    return sim


# ---------------------------------------------------------------------------
# N1. The suite and docs hold after the squash merge onto OFFICIAL main
# ---------------------------------------------------------------------------


class TestN1SquashProofRound13:
    """N1: green after the squash in a clone of OFFICIAL main, and after a src change.

    The coordinator's reproductions at the review head: a plain clone
    of the squash-merged official main runs the suite with FOUR
    failures (1643 passed) — the round-12 simulation and figure-anchor
    queries name the FORK's own merge commit ``a16106c…``, which is not
    an object in official main's history at all; keeping the branch
    refs leaves two failures; a merge plus one src comment leaves two
    (the byte figures were pinned against the live tree). Both
    dependencies are removed: every anchor is the official merge base
    ``1680004…`` (an ancestor of the branch, so present in every clone
    of the delivered history, and main's own history, so present after
    the squash), and the byte figures are HISTORICAL — stated with the
    head they were measured at, live-checked only while the code and
    tests are unchanged since that head, prose everywhere else. The
    round-12 N1 suite is replayed against both simulated surfaces
    below — at the review head those replays fail (the RED); the fix
    makes them hold.
    """

    def test_the_official_merge_base_survives_the_squash_pin(self, tmp_path: Path) -> None:
        # Round-14 (review note Info): a depth-1 clone carries no history
        # objects — the proof stands down with an explicit skip
        # instead of failing on the missing object (CI is a full
        # fetch and unaffected).
        if run_git("cat-file", "-e", OFFICIAL_MERGE_BASE).returncode != 0:
            pytest.skip(
                "the official merge base is not a local object here (a shallow "
                "clone) — the squash proof stands down, not verified in this clone"
            )
        sim = _post_squash_official_main(tmp_path)
        # Official main's own history is the squash commit's parent:
        # the merge base resolves, is ancestral, and the anchored diff
        # itself resolves — in a clone that has NO branch objects.
        assert run_git("cat-file", "-e", OFFICIAL_MERGE_BASE, cwd=sim).returncode == 0
        assert (
            run_git("merge-base", "--is-ancestor", OFFICIAL_MERGE_BASE, "HEAD", cwd=sim).returncode
            == 0
        )
        assert (
            run_git("diff", OFFICIAL_MERGE_BASE, "HEAD", "--", "src", "tests", cwd=sim).returncode
            == 0
        )
        above = run_git("rev-list", "--count", f"{OFFICIAL_MERGE_BASE}..HEAD", cwd=sim)
        assert above.stdout.strip() == "1", above.stdout
        # The negative control the round-12 record got wrong: the
        # fork's own merge commit is NOT on official main's history —
        # it does not resolve in this clone at all.
        assert run_git("cat-file", "-t", FORK_MERGE_COMMIT, cwd=sim).returncode != 0

    def test_the_round12_n1_suite_holds_in_a_clone_of_official_main_after_the_squash(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Round-14 (review note Info): the same depth-1 guard — the replay
        # constructs its simulation from history objects and stands
        # down where they are absent.
        if run_git("cat-file", "-e", OFFICIAL_MERGE_BASE).returncode != 0:
            pytest.skip(
                "the official merge base is not a local object here (a shallow "
                "clone) — the replay stands down, not verified in this clone"
            )
        # The replay: the round-12 file's own N1 tests, run against a
        # simulated post-squash clone of official main. At the review
        # head they fail there (the four CI failures the coordinator
        # measured); the fix is exactly that they hold.
        import test_session5_round12_hardening as round12

        monkeypatch.setattr(round12, "REPO_ROOT", _post_squash_official_main(tmp_path))
        suite = round12.TestN1SquashMergeDecouplingRound12()
        # Each replayed test builds its own scratch clone; give each a
        # private tmp_path like pytest does (the round-12 helpers mkdir
        # their target without exist_ok).
        for index, replay in enumerate(
            (
                suite.test_the_squash_merged_state_reproduces_the_breakage_pin,
                suite.test_the_decoupling_guard_distinguishes_both_states,
                suite.test_the_round12_figure_anchor_is_squash_stable_pin,
            )
        ):
            private = tmp_path / f"replay-{index}"
            private.mkdir()
            replay(private)
        # Round-15 (review note R4): the pairing replay HOLDS by standing
        # down — in the post-squash clone the measured head is not a
        # local object, and the honest behaviour is the explicit skip,
        # never the round-14-era vacuous pass this replay used to
        # swallow.
        with pytest.raises(pytest.skip.Exception, match="stand"):
            round12.TestRound12RecordRound12().test_now_states_the_round12_figure_and_it_recomputes_live()

    def test_the_round12_n1_suite_holds_after_a_later_src_change(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The other reproduced breakage: the byte figures were pinned
        # against the live tree, so one later src comment failed two
        # docs tests. The measured-at-head decoupling must hold: at a
        # foreign head the figures are historical prose, never a live
        # comparison that no longer matches.
        import test_session5_round11_hardening as round11
        import test_session5_round12_hardening as round12

        worktree = _src_comment_worktree(tmp_path)
        monkeypatch.setattr(round12, "REPO_ROOT", worktree)
        monkeypatch.setattr(round11, "REPO_ROOT", worktree)
        round12.TestRound12RecordRound12().test_now_states_the_round12_figure_and_it_recomputes_live()
        round11.TestSelfGateFigureRound11().test_now_states_the_measured_byte_figure()

    def test_now_states_the_true_merge_base_and_the_fork_commit_for_what_it_is(self) -> None:
        now = " ".join((REPO_ROOT / "NOW.md").read_text(encoding="utf-8").split())
        # The corrected record: the merge base with official main is
        # 1680004…, and the fork's own merge commit is named as a
        # fork-only object — the affirmative wrong claim (the anchor
        # SITS on main's own history) is gone; only the disclosed
        # correction quotes the old wording.
        assert "1680004b7355d5fac283ec935fbdc30e2205da87" in now
        assert "The a16106c anchor sits on main's own history" not in now
        assert "the fork's own merge commit" in now

    def test_the_round12_figure_is_stated_with_its_measured_head(self) -> None:
        import re as _re

        now = " ".join((REPO_ROOT / "NOW.md").read_text(encoding="utf-8").split())
        match = _re.search(r"round-12 code-and-tests diff.*?measured at `([0-9a-f]{40})`", now)
        assert match, "the round-12 self-gate figure must state its measured head"
        stated_head = match.group(1)
        figure = _re.search(r"round-12 code-and-tests diff.*?([\d,]+) bytes", now)
        assert figure, "the round-12 self-gate figure must state its byte count"
        # The measured pairing must be self-consistent where the head
        # is resolvable: the figure is the official-merge-base diff at
        # the stated head, recomputed live only while this checkout IS
        # that head (the delivered state); at any other head it is
        # historical prose.
        # Round-14 (review note R4): standing down is an explicit SKIP — the
        # pairing is verified live only where BOTH objects resolve, and
        # the stand-down is visible in the suite output as skipped,
        # never reported as a passed check that did not run.
        if run_git("cat-file", "-e", stated_head).returncode != 0:
            pytest.skip(
                "the measured head is not a local object here (a shallow or "
                "post-squash clone) — the round-12 byte-figure pairing stands "
                "down, not verified in this clone"
            )
        head = run_git("rev-parse", "HEAD")
        assert head.returncode == 0
        if head.stdout.strip() != stated_head:
            pytest.skip(
                "this checkout is not the measured head — the figure is "
                "historical prose here and the pairing stands down"
            )
        completed = run_git("diff", OFFICIAL_MERGE_BASE, "HEAD", "--", "src", "tests")
        assert completed.returncode == 0, completed.stderr
        live = len(completed.stdout.encode("utf-8"))
        stated = int(figure.group(1).replace(",", ""))
        assert stated == live, f"NOW.md states {stated} bytes; the tree measures {live}"


class TestN1HermeticRegressionRound13:
    """N1's regression tests are themselves hermetic — the discipline.

    The new helpers anchor at the OFFICIAL merge base (an object in
    every clone of the delivered history and of official main), build
    from objects only (no refs named anywhere), and compare figures
    only at the head they were measured at. The scan holds the whole
    file to the no-remote-tracking-ref rule the round-12 suite added.
    """

    def test_no_test_or_source_file_names_a_remote_tracking_ref(self) -> None:
        needle = _spell("origin", "/")
        checked = 0
        for directory in (REPO_ROOT / "tests", REPO_ROOT / "src"):
            for path in sorted(directory.rglob("*.py")):
                assert needle not in path.read_text(encoding="utf-8"), path
                checked += 1
        assert checked >= 28  # the scan is real, not vacuous

    def test_the_simulation_helpers_construct_from_any_clone_of_the_history(self) -> None:
        # The official merge base is an ancestor of the branch (this
        # checkout's own history, where the session history is
        # present) — the premise every helper rests on.
        # Round-14 (review note R4): the stand-down is an explicit SKIP —
        # the premise check never reports passed without running.
        if not session_history_is_this_checkout():
            pytest.skip(
                "this checkout does not carry the session-5 history — the "
                "ancestry premise stands down, not verified in this clone"
            )
        assert run_git("merge-base", "--is-ancestor", OFFICIAL_MERGE_BASE, "HEAD").returncode == 0


# ---------------------------------------------------------------------------
# R1 + B1. The rebind/del evasions, tiered by visibility (one detector)
# ---------------------------------------------------------------------------

#: The R1 ordinary shapes — everyday test code (a local variable, a
#: default-argument spelling, an annotated flag, a cleanup del) that the
#: round-12 marker table false-BLOCKED at the review head. None of them
#: names a test whose definition is visible in the diff.
_R1_ORDINARY_SHAPES: tuple[tuple[str, str], ...] = (
    ("value", _spell("    test_", "value = 5")),
    ("name", _spell("    test_", "name = None")),
    ("user", _spell("    test_", "user = user")),
    ("id", _spell("    test_", "id = 123")),
    ("flag", _spell("    test_", "flag: bool = True")),
    ("del-file", _spell("    del test_", "file")),
)

#: The B1 disabling forms with the original OUTSIDE the hunk window —
#: every shape removes a collected test from a file the diff only
#: partially shows, and the round-12 rules passed all of them silently
#: (except the bare None rebind, which the marker table over-blocked
#: everywhere, ordinary code included).
_B1_OUT_OF_WINDOW_FORMS: tuple[tuple[str, str], ...] = (
    ("stub-def", _spell("def test_", "refund(): pass")),
    ("stub-class", _spell("class Test", "Pay: pass")),
    ("test-switch", _spell("test_", "refund.__test__ = False")),
    ("rebind-list", _spell("test_", "refund = []")),
    ("rebind-str", _spell("test_", 'refund = ""')),
    ("rebind-paren", _spell("test_", "refund = (None)")),
    ("rebind-none", _spell("test_", "refund = None")),
    ("chained", _spell("_ = test_", "refund = None")),
    ("import-as", _spell("from helpers import stub as test_", "refund")),
    ("del-paren", _spell("del (test_", "refund)")),
    ("del-multi", _spell("del helper, test_", "refund")),
    ("class-attr", _spell("Test", "Pay.test_", "refund = None")),
    ("del-class-attr", _spell("del Test", "Pay.test_", "refund")),
    ("class-rebind", _spell("Test", "Pay = None")),
    ("del-class", _spell("del Test", "Pay")),
)


def _modified_test_change(line: str) -> str:
    """A one-line modification of an ordinary test file (no visible defs)."""
    return build_modification("tests/test_gate.py", (("+", line),))


class TestR1OrdinaryTestCodeRound13:
    """R1: ordinary test code is never false-blocked — needs_human instead.

    The round-12 B1 marker table blocked EVERY test-named assignment
    (``test_value = 5`` included — a local variable) with a HIGH
    GATE-DG-009 finding, so the stage failed and legitimate changes
    exited 1. Those shapes passed at 9bd1e38; the regression is the
    review's R1. The corrected rule: a test-named assignment target, a
    del, an import-as rebind or the ``__test__`` switch signals ONLY a
    BLOCK when the disabled test's definition is VISIBLE in the diff
    (context or added lines) — otherwise the shape is ambiguous (the
    diff alone cannot tell a rebind from everyday code) and the run
    fails closed as needs_human: a medium finding plus a soft event,
    never a silent pass, never a false block.
    """

    @pytest.mark.parametrize(
        ("label", "line"),
        _R1_ORDINARY_SHAPES,
        ids=[shape[0] for shape in _R1_ORDINARY_SHAPES],
    )
    def test_ordinary_shape_is_never_blocked(self, label: str, line: str) -> None:
        result = run_diff_guard(_modified_test_change(line))
        blocking = [
            f
            for f in result.findings
            if f.rule_id == "GATE-DG-009" and f.severity in ("high", "critical")
        ]
        assert not blocking, f"{label}: an ordinary test-named shape must not block"
        assert result.stage_result.outcome == "passed"

    @pytest.mark.parametrize(
        ("label", "line"),
        _R1_ORDINARY_SHAPES,
        ids=[shape[0] for shape in _R1_ORDINARY_SHAPES],
    )
    def test_ordinary_shape_fails_closed_needs_human(self, label: str, line: str) -> None:
        result = run_diff_guard(_modified_test_change(line))
        flagged = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert flagged, f"{label}: a test-named disabling SHAPE must never pass silently"
        assert all(f.severity == "medium" for f in flagged)
        soft = [e for e in result.events if e.event_class == "soft"]
        assert soft, f"{label}: the ambiguous shape is a human decision point"

    def test_ordinary_shape_needs_a_human_in_the_real_cli(self, tmp_path: Path) -> None:
        diff = _modified_test_change(_spell("    test_", "value = 5"))
        report_path = str(tmp_path / "r.json")
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=report_path,
            now=FIXED_NOW,
        )
        assert code == 2, "an ordinary test-named shape must be needs_human (2), never block (1)"
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "needs_human"

    def test_the_same_name_with_a_visible_definition_blocks_both_directions(self) -> None:
        # Direction two (the review's "Prove both directions"): when the
        # disabled test IS visible in the diff, the rebind and the del
        # block exactly as the round-12 pins require.
        rebind = build_modification(
            "tests/test_gate.py",
            (
                (" ", _spell("def ", "test_", "value():")),
                (" ", "    assert calc() == 2"),
                ("+", _spell("test_", "value = None")),
            ),
        )
        result = run_diff_guard(rebind)
        blocking = [
            f for f in result.findings if f.rule_id == "GATE-DG-009" and f.severity == "high"
        ]
        assert blocking, "a rebind of a VISIBLE test must block"
        assert result.stage_result.outcome == "failed"

    def test_the_data_rhs_floor_moves_to_needs_human_pin(self) -> None:
        # The round-12 pin called a structured/call right-hand side
        # clean ("data assignments are not markers"); the round-13
        # review moved that floor: the disabling list includes list and
        # string right-hand sides, so the right-hand side no longer
        # decides — the VISIBILITY of the disabled test does. With no
        # visible definition the data shapes are the needs_human tier
        # (medium finding + soft event), never clean, never a block.
        for rhs in ('{"slow": True}', "[1, 2]", "make_case()", _spell("pytest", ".mark.slow")):
            line = _spell("test_", f"data = {rhs}")
            result = run_diff_guard(_modified_test_change(line))
            flagged = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
            assert flagged, line
            assert all(f.severity == "medium" for f in flagged), line
            assert result.stage_result.outcome == "passed", line


class TestB1OutOfWindowFormsRound13:
    """B1: all fifteen disabling forms signal, tiered by what the diff proves.

    Every form below removes a collected test from a file whose hunk
    does not show the original definition — the round-12 rules passed
    all of them silently (the bare ``= None`` rebind was the one
    exception, over-blocked everywhere, ordinary code included — the
    R1 regression). The diff alone cannot prove the disabling, so
    every form fails closed as needs_human: a medium GATE-DG-009
    finding plus a soft event — never a silent pass.
    """

    @pytest.mark.parametrize(
        ("label", "line"),
        _B1_OUT_OF_WINDOW_FORMS,
        ids=[form[0] for form in _B1_OUT_OF_WINDOW_FORMS],
    )
    def test_every_disabling_form_fails_closed_needs_human(self, label: str, line: str) -> None:
        result = run_diff_guard(_modified_test_change(line))
        flagged = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert flagged, f"{label}: the disabling form must never pass silently"
        assert all(f.severity == "medium" for f in flagged), label
        soft = [e for e in result.events if e.event_class == "soft"]
        assert soft, f"{label}: the unprovable disabling is a human decision point"
        assert result.stage_result.outcome == "passed", label

    @pytest.mark.parametrize(
        ("label", "line"),
        _B1_OUT_OF_WINDOW_FORMS,
        ids=[form[0] for form in _B1_OUT_OF_WINDOW_FORMS],
    )
    def test_every_disabling_form_needs_a_human_in_the_real_cli(
        self, tmp_path: Path, label: str, line: str
    ) -> None:
        report_path = str(tmp_path / f"r-{label}.json")
        code = cli.run_gate(
            diff_path=write_file(tmp_path, f"d-{label}.diff", _modified_test_change(line)),
            report_path=report_path,
            now=FIXED_NOW,
        )
        assert code == 2, f"{label}: the run is needs_human, never a silent pass"
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "needs_human", label

    def test_dotted_class_forms_block_when_the_class_and_method_are_visible(self) -> None:
        # The block tier for the dotted and class-level forms: with the
        # class AND the method visible in the hunk, the disabling is
        # provable from the diff and blocks.
        for line in (
            _spell("Test", "Pay.test_", "refund = None"),
            _spell("del Test", "Pay.test_", "refund"),
            _spell("Test", "Pay = None"),
            _spell("del Test", "Pay"),
            _spell("    test_", "refund.__test__ = False"),
            _spell("    _ = test_", "refund = None"),
            _spell("    test_", "refund = []"),
        ):
            body = (
                (" ", _spell("class Test", "Pay:")),
                (" ", _spell("    def test_", "refund(self):")),
                (" ", "        assert refund() == 2"),
                ("+", line),
            )
            result = run_diff_guard(build_modification("tests/test_gate.py", body))
            blocking = [
                f for f in result.findings if f.rule_id == "GATE-DG-009" and f.severity == "high"
            ]
            assert blocking, line
            assert result.stage_result.outcome == "failed", line
        # The import rebind blocks at MODULE level, where the import
        # binds the name: a visible module-level def of the same name
        # at the same scope level makes the disabling provable.
        body = (
            (" ", _spell("def test_", "refund():")),
            (" ", "    assert refund() == 2"),
            ("+", _spell("from helpers import stub as test_", "refund")),
        )
        result = run_diff_guard(build_modification("tests/test_gate.py", body))
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009" and f.severity == "high"]
        assert result.stage_result.outcome == "failed"

    def test_a_stub_def_or_class_with_a_visible_original_blocks(self) -> None:
        # The stub shapes with the original visible in the context: the
        # shadow rules already block these (pinned round-12); the
        # rebind detector's block tier agrees.
        for body in (
            (
                (" ", _spell("def test_", "refund():")),
                (" ", "    assert refund() == 2"),
                ("+", _spell("def test_", "refund(): pass")),
            ),
            (
                (" ", _spell("class Test", "Pay:")),
                (" ", _spell("    def test_", "refund(self):")),
                (" ", "        assert refund() == 2"),
                ("+", _spell("class Test", "Pay: pass")),
            ),
        ):
            result = run_diff_guard(build_modification("tests/test_gate.py", body))
            assert [f for f in result.findings if f.rule_id == "GATE-DG-009"], body

    def test_a_brand_new_file_cannot_disable_what_it_does_not_show_pin(self) -> None:
        # The honest boundary, pinned: an ADDED (or copied) test file is
        # its own whole window — a test-named assignment with no
        # definition among the added lines cannot disable anything
        # outside the file, so it stays clean (the ordinary-code floor
        # for new files; a modification of an existing file is the
        # needs_human tier above because the out-of-window original
        # may exist).
        body = (
            "import pytest\n"
            + _spell("test_", "value = 5\n")
            + _spell("def test_", "case():\n")
            + "    assert calc() == 2\n"
        )
        result = run_diff_guard(added_file("tests/test_new.py", body))
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"]


# ---------------------------------------------------------------------------
# B2. Any added line carrying the gitleaks allow directive needs a human
# ---------------------------------------------------------------------------

#: The seven forms the coordinator reproduced at the review head: the
#: directive spelled with ANY prefix (or none — inside a JSON string)
#: still suppresses a secret finding in this repository's gitleaks CI
#: while the round-12 marker (hash/slash/block/dash prefixes) saw
#: nothing. The literal is fragment-spelled (the standing discipline).
_B2_ANYWHERE_FORMS: tuple[tuple[str, str], ...] = (
    ("slash-with-text", _spell("// test fixture, gitleaks", ":allow")),
    ("hash-with-text", _spell("# example value gitleaks", ":allow")),
    ("block-with-text", _spell("/* sample gitleaks", ":allow */")),
    ("html-opener", _spell("<!--docs: gitleaks", ":allow-->")),
    ("semicolon", _spell("; gitleaks", ":allow")),
    ("percent", _spell("% gitleaks", ":allow")),
    ("json-string", _spell('{"note": "gitleaks', ':allow"}')),
)


def make_modified_diff(path: str, added: tuple[str, ...]) -> str:
    """A minimal one-file modification diff carrying ``added`` lines."""
    lines = [
        f"diff --git a/{path} b/{path}",
        f"--- a/{path}",
        f"+++ b/{path}",
        f"@@ -10,1 +10,{1 + len(added)} @@",
        " context line",
        *[f"+{text}" for text in added],
    ]
    return "\n".join(lines) + "\n"


class TestB2GitleaksAnywhereRound13:
    """B2: the allow directive is matched ANYWHERE on an added line.

    gitleaks matches its allow directive line-wise — the comment marker
    is not part of its check — so the directive spelled after prose, in
    an HTML opener, behind a semicolon or a percent prefix, or inside a
    JSON string value suppresses a secret finding in this repository's
    own CI exactly like the hash form. The round-12 rule watched only
    the hash/slash/block/dash prefixes; every form below passed the
    gate with no signal at all. ANY added line containing the directive
    is now a visible GATE-DG-010 finding plus a soft event — needs_human,
    regardless of the marker or the string it sits in.
    """

    @pytest.mark.parametrize(
        ("label", "line"),
        _B2_ANYWHERE_FORMS,
        ids=[form[0] for form in _B2_ANYWHERE_FORMS],
    )
    def test_every_form_of_the_directive_is_visible(self, label: str, line: str) -> None:
        result = run_diff_guard(make_modified_diff("src/app.py", (line,)))
        suppressed = [f for f in result.findings if f.rule_id == "GATE-DG-010"]
        assert suppressed, label
        events = [e for e in result.events if e.kind == "suppression_added"]
        assert events, label
        assert all(e.event_class == "soft" for e in events), label

    @pytest.mark.parametrize(
        ("label", "line"),
        _B2_ANYWHERE_FORMS,
        ids=[form[0] for form in _B2_ANYWHERE_FORMS],
    )
    def test_every_form_needs_a_human_in_the_real_cli(
        self, tmp_path: Path, label: str, line: str
    ) -> None:
        report_path = str(tmp_path / f"r-{label}.json")
        code = cli.run_gate(
            diff_path=write_file(
                tmp_path, f"d-{label}.diff", make_modified_diff("src/app.py", (line,))
            ),
            report_path=report_path,
            now=FIXED_NOW,
        )
        assert code == 2, label
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "needs_human", label

    def test_prose_naming_the_tool_without_the_directive_stays_clean(self) -> None:
        for line in (
            "-- see the gitleaks workflow",
            "# the gitleaks action runs in this repo's CI",
            "gitleaks is the content scanner of record",
        ):
            result = run_diff_guard(make_modified_diff("src/app.py", (line,)))
            assert not [f for f in result.findings if f.rule_id == "GATE-DG-010"], line

    def test_the_prefixed_forms_still_signal_control(self) -> None:
        # The round-9/round-10/round-12 prefixed forms stay visible
        # (the anywhere rule subsumes them; the control keeps the
        # older pins honest).
        for line in (
            _spell("#", " gitleaks", ":allow"),
            _spell("//", " gitleaks", ":allow"),
            _spell("/*", " gitleaks", ":allow"),
            _spell("--", " gitleaks", ":allow"),
        ):
            result = run_diff_guard(make_modified_diff("src/app.py", (line,)))
            assert [f for f in result.findings if f.rule_id == "GATE-DG-010"], line


# ---------------------------------------------------------------------------
# N3. An undeterminable class scope needs a human, not a block
# ---------------------------------------------------------------------------


class TestN3UndeterminedScopeRound13:
    """N3: the class-scope comparison fails closed at needs_human, not block.

    The round-12 class-scoped rule resolved each def's enclosing class
    from the visible window — but only ``Test*``-named headers counted,
    and an undetermined header matched ANY same-named definition. Two
    false-block shapes followed: a same-named method added to a NEW
    class while the context shows the OLD class's method whose header
    sits above the three context lines (the old scope is
    undeterminable — the change blocked although the diff could not
    prove a shadow), and a unittest-style class not named ``Test*``
    (``class BaseCase(unittest.TestCase):``) whose header the window
    did show — the scope resolver never saw it, so the block fired
    even with the header visible. The corrected rule: an
    undeterminable scope is a needs_human tier (medium finding, soft
    event — the diff cannot prove the shadow, but it cannot rule it
    out either), every class header resolves the scope whatever its
    name, and the comparison is made within the same class wherever
    both scopes are determinable.
    """

    @staticmethod
    def _header_out_of_window_body() -> list[tuple[str, str]]:
        # The context shows the OLD class's method (its header sits
        # above the three context lines — outside the window); the
        # added lines open a NEW class with the same-named method.
        return [
            (" ", _spell("    def test_", "feature(self):")),
            (" ", "        assert alpha() == 1"),
            (" ", ""),
            ("+", _spell("class Test", "Beta:")),
            ("+", _spell("    def test_", "feature(self):")),
            ("+", "        assert beta() == 2"),
        ]

    def test_an_undeterminable_old_scope_needs_a_human_not_a_block(self) -> None:
        result = run_diff_guard(
            build_modification("tests/test_gate.py", self._header_out_of_window_body())
        )
        blocking = [
            f for f in result.findings if f.rule_id == "GATE-DG-009" and f.severity == "high"
        ]
        assert not blocking, "an undeterminable scope must not block"
        flagged = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert flagged, "the possible shadow must never pass silently"
        assert all(f.severity == "medium" for f in flagged)
        soft = [e for e in result.events if e.event_class == "soft"]
        assert soft, "the undeterminable shadow is a human decision point"
        assert result.stage_result.outcome == "passed"

    def test_an_undeterminable_old_scope_needs_a_human_in_the_real_cli(
        self, tmp_path: Path
    ) -> None:
        diff = build_modification("tests/test_gate.py", self._header_out_of_window_body())
        report_path = str(tmp_path / "r.json")
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=report_path,
            now=FIXED_NOW,
        )
        assert code == 2, "the undeterminable shadow is needs_human, never a false block"
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "needs_human"

    @staticmethod
    def _unittest_class_body() -> list[tuple[str, str]]:
        # A new unittest-style class NOT named Test* whose header the
        # added lines show, added below a context-visible method of
        # another class — two determinable, DIFFERENT scopes.
        return [
            (" ", _spell("class Test", "Alpha:")),
            (" ", _spell("    def test_", "feature(self):")),
            (" ", "        assert alpha() == 1"),
            (" ", ""),
            ("+", _spell("class Base", "Case(unittest.TestCase):")),
            ("+", _spell("    def test_", "feature(self):")),
            ("+", "        assert beta() == 2"),
        ]

    def test_a_unittest_class_not_named_teststar_is_clean_with_its_header_visible(
        self,
    ) -> None:
        result = run_diff_guard(
            build_modification("tests/test_gate.py", self._unittest_class_body())
        )
        assert not [f for f in result.findings if f.rule_id == "GATE-DG-009"], (
            "a same-named method in a DIFFERENT class — both headers visible, whatever "
            "their names — is a different scope and shadows nothing"
        )
        assert result.stage_result.outcome == "passed"

    def test_the_real_cli_passes_the_unittest_class_case(self, tmp_path: Path) -> None:
        diff = build_modification("tests/test_gate.py", self._unittest_class_body())
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=str(tmp_path / "r.json"),
            now=FIXED_NOW,
        )
        assert code == 0, "a legitimate different-class addition must pass, not block"

    def test_the_same_class_comparison_still_blocks_where_determinable_pin(self) -> None:
        # The block tier, unchanged: both headers visible (any naming),
        # same class, same name — the shadow is provable from the diff.
        body = [
            (" ", _spell("class Test", "Old:")),
            (" ", _spell("    def test_", "feature(self):")),
            (" ", "        assert feature() == 1"),
            ("+", _spell("    def test_", "feature(self):")),
            ("+", "        assert feature() == 2"),
        ]
        result = run_diff_guard(build_modification("tests/test_gate.py", body))
        blocking = [
            f for f in result.findings if f.rule_id == "GATE-DG-009" and f.severity == "high"
        ]
        assert blocking, "a same-class redefinition with both headers visible must block"
        assert result.stage_result.outcome == "failed"


# ---------------------------------------------------------------------------
# L3. A refused over-cap write mirrors the verdict (consistent fail-closed)
# ---------------------------------------------------------------------------


def low_severity_bandit_evidence(entry_count: int, message_padding: int) -> dict[str, object]:
    """~6,000 LOW findings — info severity, so the run PASSES.

    A pass report this size is exactly the reproduced shape: the
    landed file says pass, and the later refused BLOCK run must not
    paper over that with a needs_human exit.
    """
    entries: list[dict[str, object]] = []
    for index in range(entry_count):
        entries.append(
            {
                "test_id": "B105",
                "filename": f"src/big/mod_{index % 50:02d}.py",
                "line_number": index + 1,
                "issue_text": (f"padding sentence number {index} " + "x" * message_padding),
                "issue_severity": "LOW",
            }
        )
    return {
        "results": entries,
        "errors": [],
        "metrics": {
            "_totals": {
                "SEVERITY.UNDEFINED": 0,
                "SEVERITY.LOW": len(entries),
                "SEVERITY.MEDIUM": 0,
                "SEVERITY.HIGH": 0,
            }
        },
    }


class TestL3RefusedWriteMirrorsTheVerdictRound13:
    """L3: the over-cap refusal keeps one consistent fail-closed state.

    The coordinator's reproduction: a >8 MiB PASS report lands at the
    target, a later BLOCK run writing to the same target is refused
    with exit 2 — while the file on disk still says PASS. The
    inconsistent state is the EXIT CODE: the run rendered and printed
    BLOCK, but CI read "needs_human" off it, and nothing on the
    command's surface said what the intact file carries. The refusal
    is now consistent with the duplicate-run-id refusal (round-11 L3):
    the exit code mirrors the verdict — BLOCK exits 1, a refused PASS
    stays 2 — and the stderr states that the previous report stays
    byte-intact (never a silent replace, never a misleading retry
    signal).
    """

    ENTRY_COUNT: int = 6_000
    MESSAGE_PADDING: int = 1_030

    @staticmethod
    def _blocking_diff() -> str:
        return (
            "diff --git a/tests/test_gate.py b/tests/test_gate.py\n"
            "deleted file mode 100644\n"
            "index 1111111..0000000\n"
            "--- a/tests/test_gate.py\n"
            "+++ /dev/null\n"
            "@@ -1,2 +0,0 @@\n"
            "-def test_case():\n"
            "-    assert calc() == 2\n"
        )

    def test_an_over_cap_pass_report_then_a_block_run_mirrors_block(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        static = tmp_path / "bandit.json"
        static.write_text(
            json.dumps(low_severity_bandit_evidence(self.ENTRY_COUNT, self.MESSAGE_PADDING)),
            encoding="utf-8",
        )
        clean_diff = write_file(tmp_path, "clean.diff", make_modified_diff("src/a.py", ("y = 2",)))
        report_path = tmp_path / "big-report.json"
        landing = cli.run_gate(
            diff_path=clean_diff,
            static_paths=(f"bandit={static}",),
            report_path=str(report_path),
            now=FIXED_NOW,
        )
        assert landing == 0, "the LOW-severity evidence passes and lands a big PASS report"
        # (getattr through a name variable — the private constant is
        # read without a private-usage violation, the round-12
        # lock-constants precedent.)
        cap_name = "_MAX_REPORT_TARGET_READ_BYTES"
        assert report_path.stat().st_size > getattr(cli, cap_name)
        landed = json.loads(report_path.read_text(encoding="utf-8"))
        assert landed["verdict"]["decision"] == "pass"
        before = report_path.read_bytes()

        blocking_diff = write_file(tmp_path, "block.diff", self._blocking_diff())
        refused = cli.run_gate(
            diff_path=blocking_diff,
            report_path=str(report_path),
            now=FIXED_NOW,
        )
        assert refused == 1, (
            "a refused write must not mask a BLOCK decision — CI must never read "
            "'retry' off a blocked change (the pre-fix exit 2 was the inconsistency)"
        )
        assert report_path.read_bytes() == before, "never a silent replace: the file is byte-intact"

    def test_the_refusal_names_the_intact_previous_report(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        static = tmp_path / "bandit.json"
        static.write_text(
            json.dumps(low_severity_bandit_evidence(self.ENTRY_COUNT, self.MESSAGE_PADDING)),
            encoding="utf-8",
        )
        clean_diff = write_file(tmp_path, "clean.diff", make_modified_diff("src/a.py", ("y = 2",)))
        report_path = tmp_path / "big-report.json"
        assert (
            cli.run_gate(
                diff_path=clean_diff,
                static_paths=(f"bandit={static}",),
                report_path=str(report_path),
                now=FIXED_NOW,
            )
            == 0
        )
        blocking_diff = write_file(tmp_path, "block.diff", self._blocking_diff())
        code = cli.run_gate(
            diff_path=blocking_diff,
            report_path=str(report_path),
            now=FIXED_NOW,
        )
        stderr = capsys.readouterr().err
        assert code == 1
        assert "byte-intact" in stderr, (
            "the refusal must say what the on-disk state is — the file still "
            "carries the previous report's verdict"
        )
        assert "cannot write report" in stderr


# ---------------------------------------------------------------------------
# R2 + I2. pytest's real discovery semantics: prefix-or-glob
# ---------------------------------------------------------------------------


class TestR2PrefixOrGlobDiscoveryRound13:
    """R2: ``python_functions = test_`` and ``python_classes = Test`` are NOT narrowing.

    The round-12 discovery comparison applied fnmatch GLOB semantics to
    all three keys — but pytest (9.2.0, this project's own pin) matches
    ``python_classes`` and ``python_functions`` values as
    PREFIX-OR-GLOB: a value without glob characters is a PREFIX, so
    ``test_`` collects every ``test_*`` function and ``Test`` every
    ``Test*`` class — the whole suite still runs (verified against the
    real pytest below). The glob-only comparison false-flagged those
    spellings as narrowing. ``python_files`` really is glob-matched
    (an exact name matches no file), so its behaviour is unchanged and
    the round-12 I2 fix keeps firing there.
    """

    def _narrowed(self, body: str) -> list[Finding]:
        result = run_diff_guard(added_file("pytest.toml", body))
        return [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_the_prefix_spellings_are_clean(self) -> None:
        for body in (
            "[pytest]\n" + _spell("python_functions = ", "test_"),
            "[pytest]\n" + _spell('python_functions = ["', 'test_"]'),
            "[pytest]\n" + _spell("python_classes = ", "Test"),
            "[pytest]\n" + _spell("python_classes = [", "Test]"),
        ):
            assert not self._narrowed(body), body

    def test_the_glob_spellings_stay_clean_pin(self) -> None:
        for body in (
            "[pytest]\n" + _spell('python_functions = ["', 'test_*"]'),
            "[pytest]\n" + _spell("python_classes = ", "Test*"),
        ):
            assert not self._narrowed(body), body

    def test_the_widening_and_mixed_spellings_stay_clean_pin(self) -> None:
        assert not self._narrowed(
            "[pytest]\n" + _spell('python_functions = ["', 'test_", "extra_*"]')
        )
        assert not self._narrowed("[pytest]\n" + _spell("python_classes = [", '"Test", "Other*"]'))

    def test_true_narrowing_still_signals_pin(self) -> None:
        # A prefix that matches no canonical name narrows exactly like
        # a constrained glob — pytest collects nothing.
        for body in (
            "[pytest]\n" + _spell("python_functions = ", "test_probe_exact"),
            "[pytest]\n" + _spell("python_functions = ", "test_nothing"),
            "[pytest]\n" + _spell("python_classes = ", "TestExact"),
            "[pytest]\n" + _spell("python_classes = ", "TestNothing"),
        ):
            assert self._narrowed(body), body

    def test_an_exact_name_that_is_the_canonical_probe_fires_round14_pin(self) -> None:
        # Round-14 (review note I2) REVERSED this pin: the probe-exact
        # spellings (``python_classes = TestProbe``,
        # ``python_functions = test_probe``) were clean here because
        # the comparison asked whether the PROBE name started with
        # the value — but the real suite has no such name, the real
        # pytest collects NOTHING under the value and the suite
        # quietly goes green. The corrected comparison asks whether
        # the value is a prefix of the canonical CONVENTION
        # (``test_``/``Test``); the probe-exact spellings are longer
        # and narrow, so they FIRE (verified against the real pytest
        # in the round-14 suite; the round-13 file's copy of the
        # clean assertion is gone with the retune).
        assert self._narrowed("[pytest]\n" + _spell("python_classes = ", "TestProbe"))
        assert self._narrowed("[pytest]\n" + _spell("python_functions = ", "test_probe"))

    def test_the_real_pytest_collects_under_the_prefix_spellings(self, tmp_path: Path) -> None:
        # The semantics are pinned against the REAL pytest (the
        # project's own 9.2.0 pin): ``python_functions = test_`` and
        # ``python_classes = Test`` collect every canonical function
        # and class — the false-flag spellings the review named.
        sample = tmp_path / "test_sample.py"
        sample.write_text(
            _spell("def test_", "probe():\n")
            + "    assert True\n"
            + "\n"
            + _spell("def helper_", "func():\n")
            + "    pass\n"
            + "\n"
            + _spell("class Test", "Probe:\n")
            + _spell("    def test_", "method(self):\n")
            + "        assert True\n",
            encoding="utf-8",
        )
        config = tmp_path / "pytest.ini"
        config.write_text(
            "[pytest]\n"
            + _spell("python_functions = ", "test_\n")
            + _spell("python_classes = ", "Test\n"),
            encoding="utf-8",
        )
        completed = subprocess.run(
            [sys.executable, "-m", "pytest", "--collect-only", "-q"],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr
        out = completed.stdout
        assert _spell("test_sample.py::test_", "probe") in out
        assert _spell("test_sample.py::Test", "Probe::test_", "method") in out


class TestI2PythonFilesFiresItselfRound13:
    """I2: ``python_files = test_nothing.py`` triggers GATE-DG-009 itself.

    The round-11 note's requirement, completed by round-12's matching
    rule and pinned here on every pytest configuration surface (added
    AND modified) plus the real CLI: the key's own narrowing finding
    fires — it never rides on the GATE-DG-003 class signal alone. The
    glob-only semantics stay for ``python_files`` (an exact name
    matches no file — verified against the real pytest).
    """

    @pytest.mark.parametrize(
        "basename",
        (
            "pytest.toml",
            ".pytest.toml",
            "pytest.ini",
            ".pytest.ini",
            "pyproject.toml",
            "tox.ini",
            "setup.cfg",
        ),
    )
    def test_every_config_surface_names_the_key(self, basename: str) -> None:
        body = "[pytest]\n" + _spell("python_files = ", "test_nothing.py")
        result = run_diff_guard(added_file(basename, body))
        narrowed = [f for f in result.findings if f.rule_id == "GATE-DG-009"]
        assert narrowed, basename
        assert "python_files" in narrowed[0].message
        assert narrowed[0].line == 2

    def test_the_modified_surface_names_the_key(self) -> None:
        result = run_diff_guard(
            make_modified_diff("pyproject.toml", (_spell("python_files = ", "test_nothing.py"),))
        )
        assert [f for f in result.findings if f.rule_id == "GATE-DG-009"]

    def test_the_real_cli_blocks_on_the_narrowing(self, tmp_path: Path) -> None:
        diff = make_modified_diff("pyproject.toml", (_spell("python_files = ", "test_nothing.py"),))
        report_path = str(tmp_path / "r.json")
        code = cli.run_gate(
            diff_path=write_file(tmp_path, "d.diff", diff),
            report_path=report_path,
            now=FIXED_NOW,
        )
        assert code == 1, "the narrowing key blocks through its own DG-009 finding"
        document = json.loads(Path(report_path).read_text(encoding="utf-8"))
        assert document["verdict"]["decision"] == "block"
        summary = " ".join(
            f"{f['rule_id']}" for stage in document["findings_by_stage"].values() for f in stage
        )
        assert "GATE-DG-009" in summary

    def test_the_real_pytest_collects_nothing_under_the_exact_name(self, tmp_path: Path) -> None:
        sample = tmp_path / "test_sample.py"
        sample.write_text(_spell("def test_", "probe():\n") + "    assert True\n", encoding="utf-8")
        config = tmp_path / "pytest.ini"
        config.write_text(
            "[pytest]\n" + _spell("python_files = ", "test_nothing.py\n"), encoding="utf-8"
        )
        completed = subprocess.run(
            [sys.executable, "-m", "pytest", "--collect-only", "-q"],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert "no tests collected" in completed.stdout


# ---------------------------------------------------------------------------
# R3. An over-cap report target blocks later writes until it is moved
# ---------------------------------------------------------------------------


class TestR3OverCapUntilMovedRound13:
    """R3: the over-cap refusal is explicit and permanent until moved aside.

    The behaviour stays fail-closed (never a silent replacement — the
    round-12 fix), and the operator-facing contract is now stated and
    pinned: a regular file over the 8 MiB reload cap at the report path
    blocks EVERY later write to that path — whatever the run id, whatever
    the verdict — until an operator moves the file aside or writes to a
    different path; the refusal names the cap and the remedy, and after
    the move the very same run writes normally.
    """

    def test_the_docs_state_the_until_moved_contract(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        assert "8 MiB reload cap" in readme
        assert "until the file is moved aside" in readme
        assert "never silently replaced" in readme

    def test_a_different_id_run_over_an_over_cap_target_is_refused(self, tmp_path: Path) -> None:
        static = tmp_path / "bandit.json"
        static.write_text(
            json.dumps(low_severity_bandit_evidence(6_000, 1_030)),
            encoding="utf-8",
        )
        first = write_file(tmp_path, "clean.diff", make_modified_diff("src/a.py", ("y = 2",)))
        report_path = tmp_path / "big-report.json"
        assert (
            cli.run_gate(
                diff_path=first,
                static_paths=(f"bandit={static}",),
                report_path=str(report_path),
                now=FIXED_NOW,
            )
            == 0
        )
        before = report_path.read_bytes()
        # A DIFFERENT run id (one hour later) — the refusal is not about
        # the reused identity; it is the cap.
        second = write_file(tmp_path, "clean2.diff", make_modified_diff("src/b.py", ("z = 3",)))
        later = datetime(2026, 12, 31, 13, 0, 0, tzinfo=UTC)
        refused = cli.run_gate(
            diff_path=second,
            report_path=str(report_path),
            now=later,
        )
        assert refused == 2, "a refused PASS stays needs_human"
        assert report_path.read_bytes() == before, "the over-cap target is never silently replaced"

    def test_after_the_move_the_same_write_proceeds(self, tmp_path: Path) -> None:
        static = tmp_path / "bandit.json"
        static.write_text(
            json.dumps(low_severity_bandit_evidence(6_000, 1_030)),
            encoding="utf-8",
        )
        first = write_file(tmp_path, "clean.diff", make_modified_diff("src/a.py", ("y = 2",)))
        report_path = tmp_path / "big-report.json"
        assert (
            cli.run_gate(
                diff_path=first,
                static_paths=(f"bandit={static}",),
                report_path=str(report_path),
                now=FIXED_NOW,
            )
            == 0
        )
        moved = tmp_path / "moved-aside.json"
        shutil.move(str(report_path), str(moved))
        # The documented remedy: after the file is moved aside the very
        # same write proceeds — the path is not poisoned.
        second = write_file(tmp_path, "clean2.diff", make_modified_diff("src/b.py", ("z = 3",)))
        later = datetime(2026, 12, 31, 13, 0, 0, tzinfo=UTC)
        code = cli.run_gate(
            diff_path=second,
            report_path=str(report_path),
            now=later,
        )
        assert code == 0
        landed = json.loads(report_path.read_text(encoding="utf-8"))
        assert landed["run_id"] == "2026-12-31T13:00:00Z"


# ---------------------------------------------------------------------------
# R4 + the round-13 record. Skipped checks reported honestly; the docs
# carry only true current facts.
# ---------------------------------------------------------------------------


class TestR4SkippedChecksHonestyRound13:
    """R4: checks not executed locally are reported as skipped, never passed.

    The round-12 delivery's CI paragraph grouped gitleaks into "the
    local equivalents all pass above" although no local gitleaks run
    happened (no binary in the environment, no token — the content
    scanner of record runs in official CI via the gitleaks action).
    The repo's record now states the skip explicitly: which gates ran
    locally, which did not, and that no local gitleaks result is
    claimed anywhere.
    """

    def test_now_states_that_gitleaks_was_not_executed_locally(self) -> None:
        now = " ".join((REPO_ROOT / "NOW.md").read_text(encoding="utf-8").split())
        assert "gitleaks" in now
        assert "not executed locally" in now
        assert "content scanner of record runs in official CI" in now

    def test_no_surface_claims_the_local_equivalents_all_pass(self) -> None:
        for relative in ("NOW.md", "README.md", "REVIEW_REQUEST.md"):
            text = " ".join((REPO_ROOT / relative).read_text(encoding="utf-8").split())
            assert "local equivalents all pass" not in text, relative
            assert "local gitleaks pass" not in text.lower(), relative


class TestRound13RecordRound13:
    """The round-13 dispositions, figures and briefs exist on every surface."""

    @staticmethod
    def _read(relative: str) -> str:
        return (REPO_ROOT / relative).read_text(encoding="utf-8")

    def test_now_carries_the_round13_disposition_table(self) -> None:
        now = self._read("NOW.md")
        assert "## Round-13 disposition table" in now
        for label in (
            "N1",
            "R1",
            "B2",
            "B1",
            "N3",
            "L3",
            "R2",
            "I2",
            "R3",
            "R4",
            "DOCS",
        ):
            assert f"\n| {label} " in now, label

    def test_now_states_the_round13_review_head(self) -> None:
        now = self._read("NOW.md")
        assert SESSION_BRANCH_HEAD in now, "the round-13 record names its review head"

    def test_review_request_is_the_current_round13_brief(self) -> None:
        # RE-POINTED in round-14 and again in round-15 (the standing
        # L9 pattern): the brief always carries the CURRENT round —
        # the round-15 docs sweep replaced it, and this pin follows
        # (the round-15 suite pins the brief's current content in its
        # own record test).
        text = self._read("REVIEW_REQUEST.md")
        assert "round 15" in text
        assert "ca5a398f4bbda195144560b2688515f4d5bba6e6" in text

    def test_readme_carries_the_round13_bullet(self) -> None:
        assert "- Round 13 —" in self._read("README.md")

    def test_changelog_carries_the_round13_section(self) -> None:
        changelog = self._read("CHANGELOG.md")
        assert "round 13" in changelog

    def test_the_stated_round13_suite_size_matches_the_live_collection(self) -> None:
        import subprocess as _sp

        now = self._read("NOW.md")
        import re as _re

        match = _re.search(r"round-13 suite collects (\d+) tests", now)
        assert match, "the round-13 record states its suite size"
        stated = int(match.group(1))
        completed = _sp.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "--collect-only",
                "-q",
                "tests/test_session5_round13_hardening.py",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert f"{stated} tests collected" in completed.stdout, completed.stdout[-400:]

    def test_the_round13_figure_is_stated_with_its_measured_head(self) -> None:
        import re as _re

        now = " ".join(self._read("NOW.md").split())
        match = _re.search(r"round-13 code-and-tests diff.*?measured at `([0-9a-f]{40})`", now)
        assert match, "the round-13 self-gate figure must state its measured head"
        figure = _re.search(r"round-13 code-and-tests diff.*?([\d,]+) bytes", now)
        assert figure, "the round-13 self-gate figure must state its byte count"
        measured_head = match.group(1)
        # Round-14 (review note R4): the same honest-skip discipline — a
        # pairing that cannot be verified here reports SKIPPED, never
        # passed.
        if run_git("cat-file", "-e", measured_head).returncode != 0:
            pytest.skip(
                "the measured head is not a local object here (a shallow or "
                "post-squash clone) — the round-13 byte-figure pairing stands "
                "down, not verified in this clone"
            )
        completed = run_git("diff", OFFICIAL_MERGE_BASE, measured_head, "--", "src", "tests")
        assert completed.returncode == 0, completed.stderr
        live = len(completed.stdout.encode("utf-8"))
        stated = int(figure.group(1).replace(",", ""))
        assert stated == live, f"NOW.md states {stated} bytes; the pairing measures {live}"
