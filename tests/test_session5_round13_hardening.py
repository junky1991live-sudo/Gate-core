"""Session 5 round-13 hardening — the Claude round-13 review fixes.

Round-13 items (Claude's notes at the review head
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

import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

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
        if run_git("cat-file", "-e", stated_head).returncode == 0:
            head = run_git("rev-parse", "HEAD")
            assert head.returncode == 0
            if head.stdout.strip() == stated_head:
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
        if session_history_is_this_checkout():
            assert (
                run_git("merge-base", "--is-ancestor", OFFICIAL_MERGE_BASE, "HEAD").returncode == 0
            )
