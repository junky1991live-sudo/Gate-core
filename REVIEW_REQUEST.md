# REVIEW_REQUEST.md — independent review before merge

Gate's rule: nothing enters the upstream repository without
(a) executed tests shown verbatim, (b) green CI, and (c) a review by a model
DIFFERENT from the one that wrote the code. This file is the review brief
for M0 Session 5 round-5 (the consolidated CLI/report hardening round on
`feat/session-5-cli-report`).

## Scope under review

The full M0 codebase on this branch — Sessions 1-5 plus the round-2
through round-5 consolidated cross-model review hardening:

- `src/gate_core/contracts.py` — strict frozen contracts (StageResult,
  Finding, IntegrityEvent); round-5: canonical `Finding.path` (no `.`,
  empty, backslash or format-character segments), the canonical
  ISO-8601 wire datetime form, clean-line event kinds for EVERY event
  class, duplicate-JSON-key rejection on every reload.
- `src/gate_core/diff_guard.py` — the unified-diff classifier; round-5:
  the complete inline-suppression inventory (soft events — visible,
  needs_human, never a hidden pass), the complete test-weakening marker
  inventory (container/aliased pytestmark, skipIf/skipUnless, SkipTest,
  `__test__ = False`, imported skip, valued/comment returns, os._exit,
  collection clearing, duplicate test defs, multiline empty parametrize,
  moves into `src/tests`), test-evidence surfaces (`*.test.js`,
  snapshots/goldens, `tests/helpers.py` assertion removal), `.pytest.toml`
  and the requirements family as tool config, `addopts`
  collection-narrowing signals, and tab-terminated/mixed-quoted path
  parsing.
- `src/gate_core/static_analysis.py` — the ruff/bandit/pyright adapter;
  round-5: finding events are info citations, duplicates are soft human
  decision points, and the stage fails only on hard severities.
- `src/gate_core/verdict.py` — the decision engine; round-5: any skipped
  stage (optional included) and an empty required set are needs_human,
  never a pass.
- `src/gate_core/report.py` — the frozen run report; round-5: schema
  `gate-report/2` with the STORED required set, the verdict re-rendered
  from the report's own evidence and compared on reload (decision,
  trace, summary), explicit-digest-only reload, duplicate-key rejection,
  storage-level immutability (MappingProxyType + setattr guards) and
  serialisation-time digest/binding re-verification, TOCTOU-closed
  dir-fd writes that refuse FIFOs, `/dev/null` and symlinks.
- `src/gate_core/cli.py` — the CLI; round-5: containment of the
  evidence-digest binding, `--stdout` before the report write with clean
  BrokenPipe handling, report/evidence path separation, symlink-free
  `O_NOFOLLOW` evidence walks, `--require-static`, real per-stage UTC
  timestamps, config-only error digests.
- `tests/` — 1200 tests, including the 166-test round-5 suite written
  RED-first (123 failed / 43 pins against the round-5 starting head
  `eb8c8af502db…` before the fixes landed).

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
dev pins in `pyproject.toml`): **1200 tests pass**, ruff check clean,
ruff format clean, pyright strict **0 errors**, bandit **0 issues**. If
you get anything else, the verdict is FAIL.

## Checklist

1. Spec conformance: digest formats, wire forms, the verdict decision
   table, and the report schema (now `gate-report/2`; a `gate-report/1`
   document is rejected on reload — that is intended, the stored
   required set cannot bind in the old shape).
2. Tests: do the 166 round-5 tests really assert every fix? Any
   weakened or trivial test? The RED evidence (123 failed at the
   starting head) is in the branch history — re-run the suite at
   `eb8c8af` to see it fail.
3. Security: no secrets, no network, no tool execution; evidence reads
   walk `O_NOFOLLOW` (symlinks, FIFOs and devices map to `error`,
   never a hidden pass); the report write refuses special files and
   never overwrites an evidence input.
4. Honesty of the trust boundaries: caller attestations remain CLAIMS,
   not proof of execution (M1); `evidence_digest` remains an unkeyed
   integrity digest, not a signature (M1). Flag any doc that claims
   otherwise.
5. Self-gating: the branch's own diff trips the gate (see NOW.md
   "Self-gating" for the exact enumerated findings and the owner
   override path) — verify each entry is enumerated there and that no
   DiffGuard rule was weakened to hide one.
6. Hygiene: ruff and pyright strict clean; minimal diff; no dead code.

## Verdict format (reply with exactly this structure)

- VERDICT: PASS or FAIL
- FINDINGS: numbered list (file:line, severity, explanation)
- TESTS-RUN: paste the literal pytest summary line you got
- REVIEWER-MODEL: name and version of the reviewing model
