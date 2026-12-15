## Summary

<!-- What this PR does, in 2-3 sentences. -->

## Scope

- Session: <!-- e.g. M0 Session 1 (contracts) -->
- Files changed: <!-- list; out-of-scope code will be rejected -->

## Executed evidence (mandatory — paste the literal output)

- [ ] `uv sync` — completed
- [ ] `uv run pytest` — <!-- paste the summary line, e.g. "44 passed" -->
- [ ] `uv run ruff check .` — "All checks passed!"
- [ ] `uv run pyright` — "0 errors, 0 warnings, 0 informations"
- [ ] `uv run bandit -r src` — "No issues identified."

## CI

- [ ] All checks green on the PR (Actions tab)

## Review gate

- [ ] Cross-model review completed per REVIEW_REQUEST.md (verdict: PASS)
- [ ] gitleaks secret scan clean

## Rules

Merge is the owner's decision. The agent never merges its own PR.
