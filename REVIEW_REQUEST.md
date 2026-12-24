# REVIEW_REQUEST.md — independent review before merge

Gate's rule: nothing enters the upstream repository without
(a) executed tests shown verbatim, (b) green CI, and (c) a review by a
model DIFFERENT from the one that wrote the code. This file is the
review brief for M0 Session 5 round-6 (the consolidated owner-review
hardening round on `feat/session-5-cli-report`, on the
coordinator-landed round-5 head `5a4661890948…`).

## Scope under review

The full M0 codebase on this branch — Sessions 1-5 plus the round-2
through round-6 consolidated review hardening. The round-6 changes
(the full note → fix mapping is the "Round-6 disposition table" in
NOW.md):

- `src/gate_core/diff_guard.py` — the aliased-import disabling surface
  that passed the real CLI (`from pytest import mark` + `@mark.skip`/
  `@mark.xfail`/`@mark.skipif(True)`, `mark as m`, `mark =
  pytest.mark`, the bare and camelCase unittest decorators,
  `@unittest.expectedFailure`, the detectable `getattr` fetches) and
  the pylint/pragma/`fmt: off` suppression families, with the honest
  line-matching limit documented (variable aliasing is not
  line-detectable).
- `src/gate_core/verdict.py` — the evidence digest is timestamp-free:
  identical evidence at different wall-clock times yields the
  identical digest (the render never reads the clock fields).
- `src/gate_core/report.py` — a new `run_binding_digest` binds the
  run id and the per-stage timing (edited run ids and timestamps are
  refused on reload and at serialisation); `model_dump` /
  `model_dump_json` re-verify the report exactly like `report_json`
  (no generic-serialisation bypass); every mapping input follows the
  documented `TypeError` taxonomy (`MappingProxyType` and custom
  mappings included).
- `src/gate_core/cli.py` — the determinism wording corrected to the
  precise two-digest split.
- `NOW.md` / `README.md` / this file — the stale `gate-report/1`
  current-schema mentions, the unfillable head placeholder and the
  not-in-repo disposition-table citations fixed; the self-gating
  section states the real CLI output (one GATE-DG-007 over the
  over-capacity branch diff) with the diagnostic enumeration labelled
  as such; the review provenance distinguishes executed counts from
  execution-limits-only reviews (DeepSeek executed no tests).
- `tests/` — 1291 tests, including the 91-test round-6 suite written
  RED-first (79 failed / 12 pins against the pushed anchor head
  `5a4661890948…` before the fixes landed).

## How to reproduce the evidence

```bash
git clone https://github.com/mememamaly-oss/Gate-core
cd Gate-core
git checkout feat/session-5-cli-report
uv sync
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run bandit -r src
```

Expected (as executed locally before this review request, on the exact
dev pins in `pyproject.toml`): **1291 tests pass**, ruff check clean,
ruff format clean, pyright strict **0 errors**, bandit **0 issues**.
If you get anything else, the verdict is FAIL. Reviewers who cannot
execute the suite should say so explicitly (an execution-limits-only
review is acceptable — claiming counts you did not execute is not).

## Checklist

1. Note 1 (blocking): build a diff that adds `from pytest import
   mark` + `@mark.skip` above a failing test in `tests/…`, run the
   real CLI over it, and verify exit 1 with GATE-DG-009 — the nine
   scenarios in `TestDisabledTestsThroughTheRealCli` cover the rest
   (`mark as m`, `mark = pytest.mark`, `getattr(pytest, "mark")`,
   `@unittest.expectedFailure`, the bare unittest imports).
2. Notes 2/3 (blocking): with one injected `now` and two different
   real clocks (`cli._utc_now` monkeypatched), verify the
   `evidence_digest`, the verdict and the exit code are identical and
   the report differs only in `started`/`ended` and
   `run_binding_digest`.
3. Notes 5-7: `object.__setattr__` tampering must fail closed on
   `model_dump`/`model_dump_json` too (not just `report_json`); a
   `MappingProxyType` findings bundle must build; an edited `run_id`
   must be refused on reload.
4. Note 10: `# pylint: disable=all`, `# pragma: no cover` and
   `# fmt: off` must emit GATE-DG-010 with a soft event; check the
   documented line-matching limit is stated honestly in the
   `diff_guard` module docstring.
5. Notes 4/8/9/11 (docs honesty): no unfilled head placeholder, no
   stale `gate-report/1` current-schema claim, the self-gating
   section's CLI outcome matches what you get from
   `git diff main > self.diff && uv run gate --diff self.diff`, the
   round-6 disposition table exists in NOW.md, and the DeepSeek
   review is framed as execution limits only.
6. Honesty of the trust boundaries: caller attestations remain
   CLAIMS, not proof of execution (M1); `evidence_digest` and
   `run_binding_digest` remain unkeyed integrity digests, not
   signatures (M1). Flag any doc that claims otherwise.
7. Hygiene: ruff and pyright strict clean; minimal diff; no dead
   code.

## Verdict format (reply with exactly this structure)

- VERDICT: PASS or FAIL
- FINDINGS: numbered list (file:line, severity, explanation)
- TESTS-RUN: paste the literal pytest summary line you got (or state
  explicitly that you did not execute tests)
- REVIEWER-MODEL: name and version of the reviewing model
