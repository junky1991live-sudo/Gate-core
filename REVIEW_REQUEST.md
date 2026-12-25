# REVIEW_REQUEST.md — independent review before merge

Gate's rule: nothing enters the upstream repository without
(a) executed tests shown verbatim, (b) green CI, and (c) a review by a
model DIFFERENT from the one that wrote the code. This file is the
review brief for M0 Session 5 round-8 (the consolidated review
hardening round on `feat/session-5-cli-report`, on the
coordinator-relaunched round-7 head `0db9537ea094…`).

## Scope under review

The full M0 codebase on this branch — Sessions 1-5 plus the round-2
through round-8 consolidated review hardening. The round-8 changes
(the full finding → fix mapping is the "Round-8 disposition table" in
NOW.md):

- `src/gate_core/diff_guard.py` — alias-tracked disabling detection
  (a disabling mark through ANY dotted chain signals: `pytestmark =
  m.skip`, `[m.xfail]`, `d = m.skip` then `@d`, the inline
  `@getattr(pytest, 'mark').skip` decorator, `g = getattr(pytest,
  'mark')` with `pytestmark = g.skip`), `marks=` and string-form hook
  injections, the annotated `__test__: bool = False`, any-receiver
  `tc.skipTest(...)`, per-OCCURRENCE marker findings (two marks on a
  line — two findings), EXACT disabling names (no `skip*` prefixes),
  and isort/yapf disabling-directive-only suppression matching.
- `src/gate_core/report.py` — the wrap model serializer carries no
  return annotation, restoring the FULL serialization JSON schema
  (round-7 regression); tamper refusal unchanged on every
  serialisation path; the stale "pinned literal gate-report/2"
  docstring claim corrected.
- `src/gate_core/py.typed` — ships in the wheel (PEP 561), backing the
  `Typing :: Typed` classifier; the built wheel contents are tested.
- Docs — the PR-body evidence cites a REACHABLE head; the self-gate
  figures re-measured at the round-8 final state; the Python floor,
  typo, badge and TOCTOU/determinism wording corrected.
- `tests/` — 1473 tests, including the 76-test round-8 suite written
  RED-first (44 failed / 32 pins against the pushed PR head
  `0db9537ea094…` before the fixes landed).

## How to reproduce the evidence

```bash
git clone https://github.com/mememamaly-oss/Gate-core
cd Gate-core
git checkout feat/session-5-cli-report
uv sync
uv run pytest
uv run pytest --cov=src/gate_core --cov-fail-under=90
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run bandit -r src
uv run --python 3.11 pytest   # the matrix floor is executed, not assumed
```

Expected (as executed locally before this review request, on the exact
dev pins in `pyproject.toml`): **1473 tests pass** on CPython 3.12
(and on 3.11.18), coverage at the measured level above the enforced
threshold (90), ruff check clean, ruff format clean, pyright strict
**0 errors**, bandit **0 issues**. If you get anything else, the
verdict is FAIL. Reviewers who cannot execute the suite should say so
explicitly (an execution-limits-only review is acceptable — claiming
counts you did not execute is not).

Verification standard (round-8 CI correction): the counts above are
claimed for a FRESH clone only. The round-8 delivery first cited an
evidence head that existed solely in the agent's local history — the
working clone's suite passed while the official CI's fresh clone
failed on exactly one test — so no evidence citation is trusted until
it is re-run in a clone that shares no history with the working
clone. Every head cited in the repo docs must be reachable from the
pushed branch refs in that fresh clone; a commit that exists only in
a local or bundle history is never evidence.

## Checklist

1. H1 (blocking): build a diff that adds `from pytest import mark as
   m` plus `pytestmark = m.skip` (or `[m.xfail]`, `d = m.skip` then
   `@d`, `@getattr(pytest, 'mark').skip`, `g = getattr(pytest,
   'mark')` plus `pytestmark = g.skip`) to `tests/…`, run the real
   CLI over it, and verify exit 1 with GATE-DG-009; then the
   legitimate direction — `from pytest import mark as m` +
   `@m.parametrize` — must PASS (exit 0).
2. H2: `pytest.param(1, marks=pytest.mark.skip)` and
   `request.node.add_marker('xfail')` must block the real CLI;
   `marks=pytest.mark.slow` must not signal.
3. M1: `__test__: bool = False` blocks; a line with two weakening
   marks yields TWO GATE-DG-009 findings (each naming its added line
   and fragment); `tc.skipTest('x')` blocks.
4. M2: `RunReport.model_json_schema(mode='serialization')` returns
   the FULL schema (compare with the validation mode's properties);
   a tampered report still raises on TypeAdapter/to_json/dict().
5. L2/L3/L4/L5/L6/L7: `@app.skip_auth_for_health` is not flagged;
   `# isort:on`, `# isort: split`, `#yapf:enable` raise nothing while
   `# isort: skip_file` and `# yapf: disable` still raise; the wheel
   carries `gate_core/py.typed`; `items[:] = []` signals; NOW.md says
   the 3.11 floor and the typo is gone; the badge URLs carry no
   `%20`.
6. D1: two runs with identical inputs but different clocks produce
   identical `evidence_digest` and verdict, differing only in the
   wall-clock fields (`run_id`, stage timing, `run_binding_digest`).
7. D4: the malformed-input, error-stage-digest-determinism,
   symlinked-parent and stdout behaviours are pinned by test; the
   TOCTOU posture (open-once reads, O_NOFOLLOW walks, atomic writes;
   post-read TOCTOU for the caller's own path use M1-deferred) is
   stated honestly in NOW.md.
8. Honesty of the trust boundaries: caller attestations remain
   CLAIMS, not proof of execution (M1); both digests remain unkeyed
   integrity digests, not signatures (M1); raw `__dict__` access
   remains non-interceptable (documented). Flag any doc that claims
   otherwise.
9. Hygiene: ruff and pyright strict clean; minimal diff; no dead
   code; no stray artifacts.

## Verdict format (reply with exactly this structure)

- VERDICT: PASS or FAIL
- FINDINGS: numbered list (file:line, severity, explanation)
- TESTS-RUN: paste the literal pytest summary line you got (or state
  explicitly that you did not execute tests)
- REVIEWER-MODEL: name and version of the reviewing model
