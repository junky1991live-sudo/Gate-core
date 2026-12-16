# NOW.md — current state of Gate

Last updated: 2026-12-16, M0 Session 1 (contracts) — under review.

## What exists right now

- Data contracts: `src/gate_core/contracts.py` with three strict, frozen
  pydantic v2 models — `StageResult`, `Finding`, `IntegrityEvent`.
- Tests: `tests/test_contracts.py`, 54 tests (including one hypothesis
  property test), written before the implementation (red -> green) and
  extended after cross-model review.
- Tooling: uv project with exact version pins and a committed `uv.lock`,
  ruff, pyright (strict), pytest, hypothesis, bandit, pre-commit,
  devcontainer.
- CI: GitHub Actions runs the full command set on every PR, on pushes to
  `main` and `feat/**`, and on manual dispatch; a gitleaks secret scan
  covers the whole history; Dependabot watches the `github-actions` and
  `uv` ecosystems weekly.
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
