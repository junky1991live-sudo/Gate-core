# REVIEW_REQUEST.md — independent review before merge

Gate's rule: nothing enters the upstream repository without
(a) executed tests shown verbatim, (b) green CI, and (c) a review by a
model DIFFERENT from the one that wrote the code. This file is the
review brief for M0 Session 5 round-7 (the consolidated owner-review
hardening round on `feat/session-5-cli-report`, on the
coordinator-landed round-6 head `9aea47250a44…`).

## Scope under review

The full M0 codebase on this branch — Sessions 1-5 plus the round-2
through round-7 consolidated review hardening. The round-7 changes
(the full note → fix mapping is the "Round-7 disposition table" in
NOW.md):

- `src/gate_core/diff_guard.py` — ten more disabled-test spellings
  detected (the unittest instance skip call, the qualified
  `unittest.case.SkipTest` raise, the aliased-module and
  `unittest.case` decorators, the multiline/augmented/annotated
  `pytestmark` assignments, the request-hook marker injections), the
  round-6 false positives removed (importing or binding the pytest
  mark object is not weakening — `@mark.parametrize` passes), and the
  fmt:skip/isort/yapf suppression families, with the genuine
  line-matching limit still documented.
- `src/gate_core/report.py` — the re-verification moved inside the
  pydantic core schema (a wrap-mode model serializer plus the
  `__iter__` override), so TypeAdapter dumps, `pydantic_core.to_json`,
  `dict()` and parent-model serialisation all refuse a tampered
  report; `model_copy` verifies its base first; the schema is
  versioned to `gate-report/3` with a clear legacy error and no
  in-place migration.
- CI / packaging / docs — the Python 3.11/3.12 test matrix with the
  enforced coverage threshold (90, measured 94), `requires-python
  >=3.11` with the suite green under 3.11, pyproject classifiers and
  keywords (no license classifier — no LICENSE file, an owner
  decision), README badges and the no-`gate.yaml` configuration note,
  CHANGELOG.md, and the updated SECURITY.md integrity description.
- `tests/` — 1397 tests, including the 111-test round-7 suite written
  RED-first (93 failed / 20 pins against the pushed anchor head
  `9aea47250a44…` before the fixes landed) and the mutation-
  sensitivity meta-tests for the gate's own rules.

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
dev pins in `pyproject.toml`): **1397 tests pass** on CPython 3.12
(and on 3.11.18), coverage **94%** (threshold 90 enforced in CI),
ruff check clean, ruff format clean, pyright strict **0 errors**,
bandit **0 issues**. If you get anything else, the verdict is FAIL.
Reviewers who cannot execute the suite should say so explicitly (an
execution-limits-only review is acceptable — claiming counts you did
not execute is not).

## Checklist

1. Note 1 (blocking): build a diff that adds `self.skipTest(...)` (or
   the qualified SkipTest raise, `@ut.expectedFailure`,
   `@unittest.case.expectedFailure`, a multiline/`+=`/annotated
   `pytestmark`, or a request-hook injection) above a failing test in
   `tests/…`, run the real CLI over it, and verify exit 1 with
   GATE-DG-009 — the ten scenarios in
   `TestDisabledTestsThroughTheRealCliRound7` cover the full set.
2. Note 2 (blocking): run the real CLI over `from pytest import mark`
   + `@mark.parametrize` and over `mark = pytest.mark` +
   `@mark.parametrize` — both must PASS (exit 0); then the disabling
   spellings (`@mark.skip`, `@m.skipif(True)`, …) must still BLOCK.
3. Notes 3/4: `TypeAdapter(RunReport).dump_json(...)`,
   `pydantic_core.to_json(...)`, `dict(...)` and a parent-model dump
   over an `object.__setattr__`-tampered report must each raise;
   `model_copy(update=...)` over a tampered base must raise (over an
   honest base it round-trips).
4. Note 5: `# fmt: skip`, `# isort: skip_file` and `# yapf: disable`
   must emit GATE-DG-010 with a soft event.
5. Note 6: a round-5-era `gate-report/2` document (no
   `run_binding_digest`) and a round-6-era one (binding present) must
   each be rejected with the clear legacy error naming
   `gate-report/3` and the rebuild path; a current document missing
   the binding is still a truncation error.
6. Notes 9-16: verify the CI matrix and the coverage threshold
   (`.github/workflows/ci.yml`), the pyproject metadata, the README
   badges and configuration note, CHANGELOG.md, SECURITY.md, and the
   mutation-sensitivity tests' honest documentation (they are the
   repo-local equivalent, not a full mutation tool).
7. Honesty of the trust boundaries: caller attestations remain
   CLAIMS, not proof of execution (M1); both digests remain unkeyed
   integrity digests, not signatures (M1); raw `__dict__` access
   remains non-interceptable (documented). Flag any doc that claims
   otherwise.
8. Hygiene: ruff and pyright strict clean; minimal diff; no dead
   code; no stray artifacts (the `.coverage` data file is gitignored).

## Verdict format (reply with exactly this structure)

- VERDICT: PASS or FAIL
- FINDINGS: numbered list (file:line, severity, explanation)
- TESTS-RUN: paste the literal pytest summary line you got (or state
  explicitly that you did not execute tests)
- REVIEWER-MODEL: name and version of the reviewing model
