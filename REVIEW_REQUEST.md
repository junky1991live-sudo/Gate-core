# REVIEW_REQUEST.md — independent review before merge

Gate's rule: nothing enters the upstream repository without
(a) executed tests shown verbatim, (b) green CI, and (c) a review by a
model DIFFERENT from the one that wrote the code. This file is the
review brief for M0 Session 5 round 13 (the Claude round-13 fix round
on `feat/session-5-cli-report`, based on the pushed round-12 delivery
head `5c231319fff2e8e42cda4ad2cc21813ca37600c1`, PR #8, official CI
run 53047550232 green 5/5, coordinator 1647 passed).

## Scope under review

The full M0 codebase on this branch — Sessions 1-5 plus the round-2
through round-13 consolidated review hardening. The round-13 changes
(the full finding → fix mapping with every RED/GREEN literal is the
"Round-13 disposition table" in NOW.md) cover the coordinator's
pasted note list — N1, R1, B2, B1, N3, L3, R2, I2, R3, R4 and the
docs sweep — with no deferral:

- `src/gate_core/diff_guard.py` — the rebind/del test-disabling
  evasions are tiered by what the diff can prove (block when the
  disabled test's definition is visible in the hunk at the same
  scope level; needs_human when the original may sit outside the
  window; an added/copied file is its own whole window); ANY added
  line carrying the gitleaks allow directive is a visible GATE-DG-010
  finding with a soft event (needs_human, never a silent pass); the
  class-scope resolver accepts every class header (a unittest class
  not named `Test*` included) and an undeterminable scope needs a
  human rather than blocking; the discovery comparison uses pytest's
  own prefix-or-glob semantics for `python_classes`/`python_functions`
  while `python_files` keeps the glob-only rule.
- `src/gate_core/cli.py` — a refused over-cap report write mirrors
  the verdict through `_refused_write_status` (a refused BLOCK exits
  1; a refused PASS stays needs_human 2) and the stderr states the
  previous report stays byte-intact.
- `tests/` — the round-13 suite (written RED-first, note by note in
  the review's order) plus the re-pointed round-11/round-12 pins
  (each carries the review-mandated change named in its body).
- Docs — the wrong squash claim (the fork's own merge commit called
  "on main's own history") corrected on every surface with the
  correction disclosed; the round-11/round-12 figures restated as
  historical pairings; README's over-cap contract and round-13
  bullet; the round-13 record; this brief.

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
(the count is stated in NOW.md's round-13 record — verify it matches
your literal run), coverage above the enforced threshold (90) at the
measured level recorded in NOW.md, ruff check clean, ruff format
clean, pyright strict **0 errors**, bandit **No issues identified**,
`uv lock --check` clean. If you get anything else, the verdict is
FAIL. Reviewers who cannot execute the suite should say so explicitly
(an execution-limits-only review is acceptable — claiming counts you
did not execute is not). gitleaks is NOT executed locally by the
delivery environment (no binary, no token) — it runs in official CI;
no local gitleaks result is claimed.

Verification standard (the round-8 CI correction, standing): the
counts above are claimed for a FRESH clone only. Every head cited in
the repo docs must be reachable from the pushed branch refs in that
fresh clone; a commit that exists only in a local or bundle history is
never evidence. The round-13 N1 claim is checkable in YOUR environment
and is the review's core: a clone of the squash-merged state must run
the suite green — `git fetch <this-remote> 1680004b7355d5fac283ec935fbdc30e2205da87`,
checkout, apply the branch tree as one commit, then `uv run pytest` —
and a later src comment must not fail the docs figure checks either
(both are replayed inside the round-13 suite's own simulations).

## Checklist

1. N1: in a clone of official main after the squash merge, the full
   suite runs green (the round-13 suite replays it against a
   faithful simulation; do it for real in a plain clone); after one
   src comment on top of the delivery, still green; the round-12
   record states the fork's own merge commit for what it is and the
   merge base with official main is `1680004…`.
2. R1: `test_value = 5`, `test_name = None`, `test_user = user`,
   `test_id = 123`, `test_flag: bool = True`, `del test_file` — no
   visible definition of the same name in the diff — must be
   needs_human (exit 2), never block (1), never pass (0); the same
   names WITH a visible definition must block (exit 1).
3. B1: the fifteen disabling forms (the stub def/class bodies, the
   `__test__` switch, the list/str/paren/chained rebinds, the
   import-as rebind, the parenthesized and multi-name dels, the
   dotted class-attribute rebind/delete, the bare class
   rebind/delete) must never pass silently — block where the disabled
   test is visible, needs_human where it is not.
4. B2: any added line containing the gitleaks allow directive — after
   prose, behind a semicolon or percent prefix, inside an HTML opener
   or a JSON string — must be a visible GATE-DG-010 finding with a
   soft event (the real CLI is needs_human, exit 2); prose naming the
   tool without the directive stays clean.
5. N3: a same-named method in a new class is clean when both headers
   are visible; needs_human (not a block) when a header sits outside
   the window; a same-class redefinition still blocks.
6. L3: a >8 MiB PASS report at the target, then a BLOCK run — exit 1
   (the refusal mirrors the verdict), the file byte-intact, the
   stderr saying so.
7. R2+I2: `python_functions = test_` and `python_classes = Test` stay
   clean (pytest really collects — verified against the real pytest);
   `python_files = test_nothing.py` still triggers GATE-DG-009 itself
   on every configuration surface and blocks the real CLI.
8. R3: an over-cap target refuses a different-id write too; after the
   file is moved aside the write proceeds; README states the
   contract.
9. R4: the record states gitleaks is not executed locally; no surface
   claims every local equivalent of the CI jobs passed.
10. Honesty of the trust boundaries: caller attestations remain
    CLAIMS (M1); both digests remain unkeyed integrity digests (M1);
    Gate never scans file content for secrets. Flag any doc that
    claims otherwise.
11. Hygiene: ruff and pyright strict clean; minimal diff; no dead
    code; no stray artifacts; no weakened or deleted tests (the
    re-pointed pins each carry the justification in the test body);
    the round-13 diff's self-gate enumeration is disclosed in
    NOW.md's round-13 self-gating section.

## Verdict format (reply with exactly this structure)

- VERDICT: PASS or FAIL
- FINDINGS: numbered list (file:line, severity, explanation)
- TESTS-RUN: paste the literal pytest summary line you got (or state
  explicitly that you did not execute tests)
- REVIEWER-MODEL: name and version of the reviewing model
