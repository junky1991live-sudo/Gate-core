# AGENTS.md — rules for AI coding agents working on Gate

## Project

Gate is an evidence-first verification gate that checks work produced by AI
coding agents and blocks merges unless the evidence passes. M0 is a pure
local CLI: no server, no network calls, no LLM calls, no code signing.
The authoritative contracts live in `src/gate_core/contracts.py`.

## Hard rules (non-negotiable)

1. Tests first: write or extend tests in `tests/` before implementation,
   and run them.
2. Minimal changes: do only what the current session scope requires.
3. Python 3.12+; package name `gate_core`; stdlib plus vetted deps only.
4. Third-party Python dependencies must be MIT / Apache-2.0 / BSD.
   Documented exception: development-only tools that are NOT shipped
   with the product may be MPL-2.0; GPL/AGPL (and GPL-compatible
   copyleft beyond MPL-2.0) remain forbidden in every case. Current
   use of this exception: `hypothesis` (MPL-2.0), a property-based
   testing library used only in `tests/` under the `dev` dependency
   group; it is never installed with the package and never shipped.
5. Free tooling only: uv, ruff (with S rules), pyright strict, pytest,
   hypothesis, pre-commit, gitleaks, bandit.
6. Pin every third-party GitHub Action by its full 40-character commit
   SHA, resolved by command (e.g. `git ls-remote`), never guessed.
   Documented license exception: `gitleaks/gitleaks-action` is free for
   personal accounts under its custom license; accepted for this
   personal, non-commercial repository (the gitleaks engine itself is
   MIT). Moving to an organization or commercial use requires replacing
   it with a direct run of the MIT-licensed gitleaks binary.
7. Never fabricate facts, test results, or CI outcomes. Report only what
   was actually executed, verbatim.
8. Never request tokens, secrets, or extra permissions; never commit
   secrets.
9. Runtime is local-only: no network calls, no LLM calls, no signing.
10. Code, comments, identifiers, and commit messages are in English;
    communication with the owner is in Arabic.
11. The agent works from the fork (machine account
    `mememamaly-oss/Gate-core`); it never writes to the protected upstream
    repository `junky1991live-sudo/Gate-core` and never merges its own PRs.

## Workflow

- Work on `feat/<session>-<topic>` branches in the fork only.
- Before every push, all of these must be green locally:
  `uv sync`, `uv run pytest`, `uv run ruff check .`, `uv run pyright`,
  `uv run bandit -r src`.
- One PR per session, from the fork branch to upstream `main`.
- Merge requires: executed tests shown verbatim, green CI, and an
  independent cross-model review (see REVIEW_REQUEST.md). The owner
  decides; the agent never merges.

## Layout

- `src/gate_core/` — implementation (Session 1: contracts only)
- `tests/` — pytest suite (written first)
- `NOW.md` — current project state, updated at session end
