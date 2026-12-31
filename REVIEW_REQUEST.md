# REVIEW_REQUEST.md — independent review before merge

Gate's rule: nothing enters the upstream repository without
(a) executed tests shown verbatim, (b) green CI, and (c) a review by a
model DIFFERENT from the one that wrote the code. This file is the
review brief for M0 Session 5 round 12 (the Claude round-12 fix round
on `feat/session-5-cli-report`, based on the pushed round-11 delivery
`35919a978b4325743c5186a6bd351175003aba7f` plus its ci follow-up —
the round-12 review head
`9bd1e38469141d5d8feaf2b3b945d5998d16b824`; see NOW.md's round-12 L7
record for the literal replay: the delivered round-11 head is 1
failed, 1595 passed, and the 1596-green head is the ci follow-up).

## Scope under review

The full M0 codebase on this branch — Sessions 1-5 plus the round-2
through round-12 consolidated review hardening. The round-12 changes
(the full finding → fix mapping with every RED/GREEN literal is the
"Round-12 disposition table" in NOW.md) cover the coordinator's
pasted note list — B1, B2, M1, I2, L7, I7, I8, N1, N2, N3 and N4 —
with no deferral:

- `src/gate_core/diff_guard.py` — the rebind/del test-removal
  evasions and the `class Test…: pass` redefinition join the
  GATE-DG-009 rules (a structured or call right-hand side stays
  clean); the dash/HTML-comment gitleaks suppression spellings are
  visible GATE-DG-010 findings (needs_human, never a silent pass);
  the discovery-pattern comparison matches the canonical naming
  (fnmatchcase probes) instead of comparing prefixes; the def-shadow
  comparison is class-scoped (a same-named method in a different
  class is clean; a header-invisible one stays fail-closed).
- `src/gate_core/cli.py` — an over-cap (>8 MiB) REGULAR report
  target is refused at the write point (`_OversizedReportTargetError`,
  needs_human, exit 2, the cap named, the previous file byte-intact),
  never a silent replace — proven under concurrency; the
  report-directory lock is acquired under a bounded deadline
  (polling LOCK_NB, 10s default) and a held lock refuses instead of
  hanging.
- `tests/` — the round-12 suite (written RED-first, item by item in
  the review's order), the re-pointed round-10 bounded-read pin (the
  M1/N2-mandated change named in its body) and the two N1
  squash-merge decouplings (the round-8 reachability proof and the
  round-11 byte-figure live check now gate their git-dependent half
  on the session history being the checkout's own — on the branch
  the enforcement is unchanged and full).
- Docs — the round-11 success claim corrected by literal replay (the
  L7 record in NOW.md), the delivered commit structure stated
  exactly with hashes (I7), the bandit claims verified literally at
  every cited head and pinned (I8), README's round-12 bullet, and
  this brief.

## How to reproduce the evidence

```bash
git clone https://github.com/mememamaly-oss/Gate-core
cd Gate-core
git checkout feat/session-5-cli-report
uv sync --locked
uv run pytest
uv run pytest --cov=src/gate_core --cov-fail-under=90
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run bandit -r src
uv run --python 3.11 pytest   # the matrix floor is executed, not assumed
```

Expected (as executed locally before this review request, on the exact
dev pins in `pyproject.toml`): the full suite passes on CPython 3.12
(the count is stated in NOW.md's round-12 record and the PR-body
evidence text — verify it matches your literal run), coverage above
the enforced threshold (90) at the measured level recorded in NOW.md,
ruff check clean, ruff format clean, pyright strict **0 errors**,
bandit **No issues identified**. If you get anything else, the
verdict is FAIL. Reviewers who cannot execute the suite should say so
explicitly (an execution-limits-only review is acceptable — claiming
counts you did not execute is not).

Verification standard (the round-8 CI correction, standing): the
counts above are claimed for a FRESH clone only. Every head cited in
the repo docs must be reachable from the pushed branch refs in that
fresh clone; a commit that exists only in a local or bundle history is
never evidence. On a checkout of main AFTER the squash merge, the
git-dependent docs checks intentionally stand down (the N1
decoupling) — that is documented behaviour, not a gap.

## Checklist

1. B1: a test removed by a REBIND (`test_feature = None`, `=
   stub`, `= lambda: None`), by `del test_feature`, or by a later
   `class TestFeature:` redefinition must emit GATE-DG-009; a data
   assignment with a structured or call right-hand side must stay
   clean.
2. B2: the dash (`--`) and HTML-comment gitleaks allow spellings must
   be visible GATE-DG-010 findings with soft events (the real CLI is
   needs_human, exit 2); an ordinary dash comment naming the tool
   stays clean.
3. M1+N2: seed a report target over 8 MiB (a real blocked report
   works) and rerun in the SAME UTC second with a passing diff — the
   write must be refused (exit 2, the reload cap named) and the
   target byte-intact; two racing same-id processes must BOTH be
   refused; a large report itself must land and reload correctly; a
   small reloadable report under a different id still overwrites
   normally.
4. I2: `python_files = ["test_nothing.py"]` (and the constrained
   glob, the exact class name, the exact function name) must yield
   GATE-DG-009 naming the key; `test_*.py`/`Test*`/`test_*` and
   widening spellings stay clean.
5. L7: NOW.md's round-11 record must state the literal replay (the
   delivered head is 1 failed, 1595 passed; the 1596-green head is
   the ci follow-up), and README and the PR-body text carry the same
   correction.
6. I7: the delivered branch structure is stated exactly (three
   commits over a74ab1d with full hashes; the 15-commit history
   squashed by the owner before the push) and the 95-commit
   branch-wide count is checkable.
7. I8: `uv run bandit -r src` reports No issues identified; the
   record states the literal replays at 76b0b45, fc1f7f9, 35919a9 and
   9bd1e38; the suite's automated pin binds the claim.
8. N1: in a clone of main after the squash merge, the reachability
   and byte-figure checks pass (they stand down — the simulated
   merged clone in the round-12 suite reproduces why); on the branch
   they enforce everything.
9. N3: a same-named method added to a NEW class while the context
   shows another class's method of that name is clean (the real CLI
   exits 0); a same-class redefinition and a module-level shadow
   still signal.
10. N4: with the report directory's flock held by another process,
    a run must refuse within the lock timeout (exit 2, the directory
    and the timeout named), never hang; after the release the same
    run writes normally.
11. Honesty of the trust boundaries: caller attestations remain
    CLAIMS (M1); both digests remain unkeyed integrity digests (M1);
    Gate never scans file content for secrets. Flag any doc that
    claims otherwise.
12. Hygiene: ruff and pyright strict clean; minimal diff; no dead
    code; no stray artifacts; no weakened or deleted tests (the
    re-pointed pins each carry the justification in the test body);
    the round-12 diff's self-gate enumeration is disclosed in
    NOW.md's self-gating section.

## Verdict format (reply with exactly this structure)

- VERDICT: PASS or FAIL
- FINDINGS: numbered list (file:line, severity, explanation)
- TESTS-RUN: paste the literal pytest summary line you got (or state
  explicitly that you did not execute tests)
- REVIEWER-MODEL: name and version of the reviewing model
