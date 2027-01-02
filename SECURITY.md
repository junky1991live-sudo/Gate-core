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

Report integrity (round-7 state): the run report (schema `gate-report/3`)
carries a two-digest split — `evidence_digest`, an unkeyed sha256 over the
report's own evidence (timestamp-free, so identical evidence yields the
identical digest), and `run_binding_digest`, an unkeyed sha256 binding the
run id and every stage's `started`/`ended`. Both are integrity digests,
not signatures: they prove self-consistency on reload (a truncated or
edited document fails the re-verification) but cannot prove origin or
author. Every serialisation path re-verifies both digests and the verdict
binding before emitting (`report_json`, `model_dump`, `model_dump_json`,
`TypeAdapter` dumps, `pydantic_core.to_json`, `dict()` and parent-model
serialisation), `model_copy` refuses a tampered base, and a legacy
`gate-report/2` document is rejected clearly with the rebuild path.
Supported Python versions: 3.11 and 3.12 (CI-matrixed; `requires-python
>= 3.11`).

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
