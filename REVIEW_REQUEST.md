# REVIEW_REQUEST.md — independent review before merge

Gate's rule: nothing enters the upstream repository without
(a) executed tests shown verbatim, (b) green CI, and (c) a review by a
model DIFFERENT from the one that wrote the code. This file is the
review brief for M0 Session 5 round 14 (the Claude round-14 fix round
on `feat/session-5-cli-report`, based on the pushed round-13 delivery
head `8062dae4a321e74de9bd948411b7c499ccd89a36`, PR #8, official CI
run 53081249752 green 5/5, coordinator 1753 passed on both Pythons).

## Scope under review

The full M0 codebase on this branch — Sessions 1-5 plus the round-2
through round-14 consolidated review hardening. The round-14 changes
(the full finding → fix mapping with every RED/GREEN literal is the
"Round-14 disposition table" in NOW.md) cover the coordinator's
pasted note list — B1, B2, N3, R1, DOCS, the tracked report file, I2,
R4 and the depth-1 clone — with no deferral:

- `src/gate_core/diff_guard.py` — the evasion detector is retuned to
  parse the line before it searches it: the two-line stub bodies (the
  docstring-plus-pass and the formatter-produced spellings), the
  non-`Test*` unittest-class rebind/del/stub, the plain and
  parenthesised `test_*` imports, the `__test__` falsy spellings
  behind any test-like receiver, the setattr forms and the tuple
  unpacking all signal — block where the disabled test is visible,
  needs_human where it is not — while a comment, a keyword argument
  and a subscript write never become candidates (R1: ordinary code is
  clean), and the class scope joins the provability check so a local
  test-named rebind in ANOTHER class than the visible method no longer
  hard-blocks; the gitleaks allow directive is matched as the
  SUBSTRING the real tool matches (the suffixed spellings that
  silenced it need a human); the enclosing-class walk stops at hunk
  gaps (N3: a header hidden in the gap never resolves a scope —
  needs_human, never a block); the probe-exact discovery spellings
  fire (I2: `python_functions = test_probe` collects nothing, and
  DG-009 itself fires).
- `tests/` — the round-14 suite (written RED-first, note by note in
  the review's order; 97 of its 125 tests failed at the review head)
  plus the re-pointed pins (each carries the review-mandated change
  named in its body: the round-13 probe-exact pin is REVERSED, the
  round-10 shadow pins take the stub tier, the round-11/12/13
  stand-downs become explicit skips and the five history tests gain
  the depth-1 guards).
- `gate-report.json` is removed from the index and ignored — the CLI
  default report path is never a tracked file, so a local run at the
  default path cannot dirty tracked state (guarded by test).
- Docs — the false statements corrected on every surface (the
  README's blanket exit-2 sentence vs the round-13 L3
  mirror-the-verdict contract; the "fifteen forms" coverage claim; the
  "never false-blocked" absolute; the stale suite count), REVIEW_REQUEST
  replaced by this brief, the round-14 record in NOW.md, README's
  round-14 bullet and CHANGELOG's round-14 section.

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
git clone --depth 1 --no-local file://$(pwd) ../d1 && cd ../d1 && uv sync --locked && uv run pytest
# the depth-1 clone: green with the five history skips visible
```

Expected (as executed locally before this review request, on the exact
dev pins in `pyproject.toml`): the full suite passes on CPython 3.12
(the count is stated in NOW.md's current-state section — verify it
matches your literal run), coverage above the enforced threshold (90)
at the measured level recorded in NOW.md, ruff check clean, ruff
format clean, pyright strict **0 errors**, bandit **No issues
identified**, `uv lock --check` clean. If you get anything else, the
verdict is FAIL. Reviewers who cannot execute the suite should say so
explicitly (an execution-limits-only review is acceptable — claiming
counts you did not execute is not). gitleaks is NOT executed locally
by the delivery environment (no binary, no token) — it runs in
official CI; no local gitleaks result is claimed. The depth-1 clone
is green with the history skips visible (5 skipped, the rest passed)
— the same honesty the R4 standing-down checks carry.

Verification standard (the round-8 CI correction, standing): the
counts above are claimed for a FRESH clone only. Every head cited in
the repo docs must be reachable from the pushed branch refs in that
fresh clone; a commit that exists only in a local or bundle history is
never evidence.

## Checklist

1. B1: every reproduced silent form — the two-line stub `def`/`class`
   bodies (docstring-plus-pass, ellipsis and the real `ruff format`
   output included), the non-`Test*` unittest-class
   rebind/del/stub/attribute forms, the plain `import test_refund`,
   the plain and parenthesised from-imports (single-line, comma lists
   and the multi-line parenthesised spelling), the `__test__` falsy
   spellings, the setattr forms and the tuple unpacking — must never
   pass silently: block where the disabled test (or the class AND the
   method) is visible, needs_human where it is not. The real pytest
   collects nothing under every form (verified in the suite).
2. B1 controls: the ordinary twins (a plain helper assignment, a
   non-test import, a setattr on an ordinary object, an ordinary
   unpacking, a truthy `__test__`, a docstring-only placeholder and a
   plain non-unittest class) stay clean — ordinary code never
   hard-blocks.
3. B2: any added line containing the `gitleaks:allow` SUBSTRING —
   including the suffixed `gitleaks:allowed`/`allowlist`/
   `allow_test`/`allow2` spellings that silence the real tool — is a
   visible GATE-DG-010 finding with a soft event (the real CLI is
   needs_human, exit 2); prose naming the tool without the directive
   substring stays clean.
4. N3: a same-named method added far below, inside a class whose
   header sits in the hunk gap, is needs_human (never the false
   block); a contiguous same-class shadow still blocks; the
   different-visible-classes case stays clean.
5. R1: the comment, keyword-argument and subscript shapes
   (`# test_value = 5`, `client.update(test_flag=True)`,
   `def process(test_config=None):`, `del env[test_key]`) are CLEAN
   (exit 0); the plain rebind shapes with no visible definition stay
   needs_human (exit 2); the same name with a visible definition at
   the same class scope still blocks (exit 1); a local test-named
   rebind in ANOTHER class than the visible method never hard-blocks.
6. I2: `python_functions = test_probe` and
   `python_classes = TestProbe` fire GATE-DG-009 themselves (the real
   pytest collects nothing under the probe-exact function value —
   verified in the suite); the default prefix, the conventional glob
   and the widening/mixed spellings stay clean.
7. R4: the standing-down figure checks and the five history proofs
   raise the explicit skip ("stands down, not verified in this clone")
   where their anchor objects are absent — the suite output reports
   skipped, never passed; the controls run where the history exists.
8. The depth-1 clone: `git clone --depth 1` of this branch runs the
   suite green with the five history skips visible (CI is a full
   fetch and unaffected).
9. The report path: `gate-report.json` is not a tracked file and is
   gitignored; a run at the default path leaves the path's tracked
   state exactly as it was.
10. DOCS: README's exit-code paragraph states the
    mirror-the-verdict contract (a refused BLOCK write still exits 1);
    no surface claims the "fifteen forms" as the current coverage;
    the current brief and the record name round 14; the suite count in
    NOW.md matches the live collection.
11. Honesty of the trust boundaries: caller attestations remain
    CLAIMS (M1); both digests remain unkeyed integrity digests (M1);
    Gate never scans file content for secrets. Flag any doc that
    claims otherwise.
12. Hygiene: ruff and pyright strict clean; minimal diff; no dead
    code; no stray artifacts; no weakened or deleted tests (the
    re-pointed pins each carry the justification in the test body);
    the round-14 diff's self-gate enumeration is disclosed in
    NOW.md's round-14 self-gating section.

## Verdict format (reply with exactly this structure)

- VERDICT: PASS or FAIL
- FINDINGS: numbered list (file:line, severity, explanation)
- TESTS-RUN: paste the literal pytest summary line you got (or state
  explicitly that you did not execute tests)
- REVIEWER-MODEL: name and version of the reviewing model
