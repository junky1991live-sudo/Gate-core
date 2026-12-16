# REVIEW_REQUEST.md — independent review before merge

Gate's rule: nothing enters the upstream repository without
(a) executed tests shown verbatim, (b) green CI, and (c) a review by a model
DIFFERENT from the one that wrote the code. This file is the review brief
for M0 Session 1 (contracts).

## Scope under review

- `src/gate_core/contracts.py` — three strict, frozen pydantic v2 models:
  `StageResult`, `Finding`, `IntegrityEvent`.
- `tests/test_contracts.py` — 54 tests, written before the implementation
  and extended after cross-model review with path-traversal, strict-type,
  and JSON extra-field rejection cases.
- Tooling and repository skeleton: `pyproject.toml` (exact version pins
  plus a committed `uv.lock` for reproducible CI installs),
  `.pre-commit-config.yaml`, `.devcontainer/devcontainer.json`, `.github/`
  (CI, Dependabot, CODEOWNERS, PR template), `SECURITY.md`, `AGENTS.md`,
  `NOW.md`, `CLAUDE.md`, `GEMINI.md`, `.gitignore`.

Explicitly out of scope (reject if present): Session 2 Diff Guard code,
Session 3 static adapter code, any CLI entry point, any network or LLM code.

## How to reproduce the evidence

```bash
git clone https://github.com/mememamaly-oss/Gate-core
cd Gate-core
git checkout feat/session-1-contracts
uv sync
uv run pytest
uv run ruff check .
uv run pyright
uv run bandit -r src
```

Expected (as executed locally before the PR was opened): 54 tests pass,
ruff clean, pyright strict 0 errors, bandit 0 issues. If you get anything
else, the verdict is FAIL.

## Checklist

1. Spec conformance: field names, literal sets, digest formats, and
   invariants (see the model docstrings for the documented interpretation
   of digest formats — flag any deviation from the Session 1 brief).
2. Tests: do they really assert every invariant? Any weakened or trivial
   test? Count them (minimum required: 14).
3. Security: no secrets, no network, no dynamic code execution; `Finding`
   paths constrained to relative paths without `..` segments.
4. Supply chain: every third-party action pinned by a 40-character commit
   SHA resolved from its tag; dependencies MIT / Apache-2.0 / BSD, with a
   documented MPL-2.0 exception for dev-only tools that are never shipped
   with the product (current use: `hypothesis`, test-only).
   Note: `gitleaks/gitleaks-action` ships a custom license and is free for
   personal accounts (this project's case) — flag if unacceptable.
5. Hygiene: ruff and pyright strict clean; minimal diff; no dead code.

## Verdict format (reply with exactly this structure)

- VERDICT: PASS or FAIL
- FINDINGS: numbered list (file:line, severity, explanation)
- TESTS-RUN: paste the literal pytest summary line you got
- REVIEWER-MODEL: name and version of the reviewing model
