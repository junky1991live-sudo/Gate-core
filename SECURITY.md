# Security Policy

## Supported versions

Only the default branch (`main`) of `junky1991live-sudo/Gate-core` is supported.

## Reporting a vulnerability

Do not open a public issue for security problems. Use GitHub's private
vulnerability reporting instead:

- Repository page -> Security -> "Report a vulnerability"
- Direct path: https://github.com/junky1991live-sudo/Gate-core/security/advisories/new

## Scope (M0)

Gate M0 is a pure local CLI: no server, no network calls, no LLM calls, and
no code signing. Evidence is content-addressed with sha256 digests defined
in `src/gate_core/contracts.py`.

## Standards in this repository

- Secrets are never committed; gitleaks scans the full history on every PR.
- Third-party GitHub Actions are pinned by full 40-character commit SHA.
- Python dependencies are limited to MIT / Apache-2.0 / BSD licensed
  packages, with one documented exception: development-only tools that
  are never installed with the product and never shipped may be MPL-2.0
  (current use: `hypothesis`, test-only). GPL/AGPL remain forbidden.
- `gitleaks/gitleaks-action` (secret scanning) ships a custom license
  that is free for personal accounts; this is accepted because the
  repository lives on the owner's personal, non-commercial account and
  the action is pinned by commit SHA. If the project ever moves to an
  organization or commercial use, replace it (e.g. run the MIT-licensed
  gitleaks binary directly in a CI step).
- The AI coding agent works from a fork and never merges its own PRs.
