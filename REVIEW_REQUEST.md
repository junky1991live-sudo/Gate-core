# REVIEW_REQUEST.md — independent review before merge

Gate's rule: nothing enters the upstream repository without
(a) executed tests shown verbatim, (b) green CI, and (c) a review by a
model DIFFERENT from the one that wrote the code. This file is the
review brief for M0 Session 5 round 15 (the round-15 fix round
on `feat/session-5-cli-report`, based on the pushed round-14 delivery
head `ca5a398f4bbda195144560b2688515f4d5bba6e6`, tree
`a49f7c6afab9e34be2bbd7618381400b7bd184ec`, official CI run 53153537309
green, coordinator+reviewer 1877 passed 1 skipped on both Pythons).

## Scope under review

The full M0 codebase on this branch — Sessions 1-5 plus the round-2
through round-15 consolidated review hardening. The round-15 changes
(the full finding → fix mapping with every RED/GREEN literal is the
"Round-15 disposition table" in NOW.md) cover the coordinator's pasted
note list — the NOW.md live-count pin (NEW), the stub forms (B1), the
framework imports (IMPORTS), the module-function local (R1), the
docs claims (DOCS) and the silent stand-downs (R4) — with no
deferral:

- `src/gate_core/diff_guard.py` — the evasion detector is retuned
  again: the stub headers accept the repo-style return annotation
  (`-> None`, `-> ...`) and one nesting level of parentheses in the
  parameter list, the multi-line signature walker assembles the
  header to its closing line, the stub-body reader accepts the
  docstring-only body (the round-14 "documented boundary" REVERSED —
  the real pytest runs nothing under it) and the real `'''` literal
  (the line-2156 string defect), the dotted `__test__` switch accepts
  the `Class.method` receiver chain, and the one-line class stub
  accepts any name with the candidacy decided in code (a unittest
  base or a test-like name; a class whose bases are explicit and
  NOT unittest-like — an Exception — is an ordinary class
  definition that signals only as a same-name redefinition); an
  imported `Test*` name signals only when the same-name class is in
  the diff (the framework `TestCase`/`TestClient` imports stay
  clean); and the enclosing-class walk stops at ANY lower-indent def
  header — the class scope ends at the unindented def, so a local
  test-named rebind inside a module function never hard-blocks.
- `tests/` — the round-15 suite (written RED-first, note by note in
  the review's order; 66 of its 87 tests failed at the review head,
  plus 5 in-commit reversals: the round-14 docstring-only pin, the
  round-14 live-count pin and the round-12/13/14 brief pins), the
  honest-skip guards in the round-12 figure pairing and the round-8
  reachability proof (R4: every stand-down is an explicit
  `pytest.skip`), and the simulated-merge proof — a scratch repo
  built from this tree, a later branch adding one test, the merge
  executed, and the suite-size pin green in the MERGED tree (NEW:
  the live-collection comparison is removed).
- Docs — the round-15 record in NOW.md (disposition table,
  self-gating figures, PR-body evidence), README's round-15 bullet,
  this brief and CHANGELOG's round-15 section; the false
  current-tense statements corrected ("every reproduced form
  signals" is now the tested truth, the formatter two-line output
  covered, the imported-`Test*` rule stated, the suite count stated
  as a record — no live-collection claim anywhere current-tense).
- The same-round signature sweep (a follow-up commit on the round-15
  delivery head): every review-tool name and signature removed from
  the tree — neutral review wording throughout code, comments, docs
  and tests; the assistant-specific pointer files and their policy
  watch-list entries removed (the three parametrize pins that
  classified those basenames with them — no coverage lost, the names
  no longer exist to classify); the execution-limits test module
  renamed; the suite re-measured 1,963 collected (1,962 passed,
  1 skipped) on both Pythons; the sweep's own self-gate disclosed in
  NOW.md's round-15 section.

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
# the depth-1 clone: green with the history skips visible
```

Expected (as executed locally before this review request, on the exact
dev pins in `pyproject.toml`): the full suite passes on CPython 3.12
at 1,963 collected (1,962 passed, 1 skipped — the standing-down
round-13 pairing; the count is stated in NOW.md's current-state
section as the round's record, and a later PR adding a test must stay
green — the simulated-merge pin proves it),
coverage above the enforced threshold (90 — measured at 94% for
this delivery, the round-15 record in NOW.md states it), ruff check
clean, ruff format clean, pyright
strict **0 errors**, bandit **No issues identified**, `uv lock
--check` clean. If you get anything else, the verdict is FAIL.
Reviewers who cannot execute the suite should say so explicitly (an
execution-limits-only review is acceptable — claiming counts you did
not execute is not). gitleaks is NOT executed locally by the delivery
environment (no binary, no token) — it runs in official CI; no local
gitleaks result is claimed. The depth-1 clone is green with the
history skips visible (executed literally: 1,946 passed, 17 skipped
— every history-verifying check stands down with its reason named:
the round-12 pairing, the round-8 reachability proof, the round-15
figure pairing, the round-13 squash proofs and the round-14/15
controls' own honest stand-downs) — the same honesty every
stand-down check carries.

Verification standard (the round-8 CI correction, standing): the
counts above are claimed for a FRESH clone only. Every head cited in
the repo docs must be reachable from the pushed branch refs in that
fresh clone; a commit that exists only in a local or bundle history is
never evidence.

## Checklist

1. NEW: the round-14 `test_now_states_the_current_suite_size` no
   longer compares NOW.md's stated count against the live collection
   (add a test file to a scratch clone of this branch — the pin must
   stay green after the simulated merge; the proof is the round-15
   suite's own `test_a_later_pr_adding_a_test_stays_green_after_a_
   simulated_merge`).
2. B1: every reproduced stub form — the repo-style annotated
   one-liners and two-line stubs (`def test_refund() -> None:
   pass`/`...`, the `self` spelling, the `-> ...` annotation), the
   docstring-only bodies (function AND class), the `'''`
   docstring-plus-pass bodies, the multi-line signatures, the
   parenthesised defaults, the `Class.method.__test__ = False`
   switch and the one-line non-`Test*` unittest class stub — must
   never pass silently: block where the disabled test (or the class
   AND the method) is visible, needs_human where it is not. The real
   pytest runs nothing (or only the toothless stub) under every form
   — verified in the suite.
3. B1 controls: the ordinary twins (an annotated stub of a non-test
   function, a docstring-only ordinary function, an ordinary
   one-line class, an ordinary dotted switch) stay clean, and the
   round-14 form set stays covered with them (the tuple unpacking,
   the imports, the setattr spellings and the `__test__` switches —
   the round-15 widening never narrows a round-14 form).
4. IMPORTS: `from unittest import TestCase`, `from django.test
   import TestCase`, `from fastapi.testclient import TestClient` and
   the plain `import TestClient` are CLEAN (exit 0); the ordinary
   `class TestError(Exception): pass` (one line, two lines,
   docstring-only body) is CLEAN; the same-name boundaries block
   from both sides (the import with the visible class, the Exception
   stub with the visible original); the `test_`-prefixed imports
   keep the round-14 tier (needs_human out-of-window, block with the
   visible original).
5. R1: a local `test_result = 5` inside a module function placed
   after the class whose method carries the same name is needs_human
   (exit 2), never a block; a method-local rebind is the same tier;
   the same-class-body rebind still blocks (exit 1).
6. R4: the round-12 figure pairing and the round-8 reachability
   proof raise the explicit skip ("stands down" / "stand down") where
   their history objects are absent — the suite output reports
   skipped, never passed; the controls run where the history exists.
7. DOCS: README's round-15 bullet states the tested form set (the
   annotation, docstring-only and multi-line signature spellings,
   the formatter's two-line output); no current-tense surface claims
   the live-verified count; the current brief names round 15 and the
   round-2 through round-15 scope; the round-15 record, disposition
   table and figures are in NOW.md; CHANGELOG carries the round.
8. Honesty of the trust boundaries: caller attestations remain
   CLAIMS (M1); both digests remain unkeyed integrity digests (M1);
   Gate never scans file content for secrets. Flag any doc that
   claims otherwise.
9. Hygiene: ruff and pyright strict clean; minimal diff; no dead
   code; no stray artifacts; no weakened or deleted tests (the
   re-pointed pins each carry the justification in the test body);
   the round-15 diff's self-gate enumeration is disclosed in NOW.md's
   round-15 self-gating section.
10. SWEEP: no review-tool name or signature remains anywhere in the
    tree — scan case-insensitively for tool names in file content AND
    filenames; the pointer files are gone and their watch-list entries
    with them; the digest literal moved with the policy-table retune;
    the count statement re-measured at the swept tree.

## Verdict format (reply with exactly this structure)

- VERDICT: PASS or FAIL
- FINDINGS: numbered list (file:line, severity, explanation)
- TESTS-RUN: paste the literal pytest summary line you got (or state
  explicitly that you did not execute tests)
- REVIEWER-MODEL: name and version of the reviewing model
