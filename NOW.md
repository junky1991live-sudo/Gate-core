# NOW.md — current state of Gate

Last updated: 2026-12-16, M0 Session 1 (contracts) — under review.

## What exists right now

- Data contracts: `src/gate_core/contracts.py` with three strict, frozen
  pydantic v2 models — `StageResult`, `Finding`, `IntegrityEvent`.
- Tests: `tests/test_contracts.py`, 44 tests (including one hypothesis
  property test), written before the implementation (red -> green).
- Tooling: uv project with exact version pins (no committed lock file),
  ruff, pyright (strict), pytest, hypothesis, bandit, pre-commit,
  devcontainer.
- CI: GitHub Actions runs the full command set on every PR plus a
  gitleaks secret scan of the whole history; Dependabot watches the
  `github-actions` and `uv` ecosystems weekly.
- Governance: CODEOWNERS, PR template, SECURITY.md, REVIEW_REQUEST.md,
  AGENTS.md.

## What does NOT exist yet (by design)

- Session 2: Diff Guard (scope enforcement).
- Session 3: static analysis adapter.
- Any CLI entry point, config parser, or report writer.

## Environment

Python >= 3.12, uv. The five gates (run before every push):

```bash
uv sync && uv run pytest && uv run ruff check . && uv run pyright && uv run bandit -r src
```

## Next step

Cross-model review of the Session 1 PR (REVIEW_REQUEST.md), then Session 2.
