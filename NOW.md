# NOW.md — current state of Gate

Last updated: 2026-12-19, M0 Session 5 (CLI + report) — under review.

## What exists right now

- Data contracts: `src/gate_core/contracts.py` with three strict, frozen
  pydantic v2 models — `StageResult`, `Finding`, `IntegrityEvent`.
- Diff Guard: `src/gate_core/diff_guard.py` (Session 2) — parses a git
  unified diff, classifies changed paths (policy / workflow /
  tool_config / secret_like / other, casefolded), and emits hard
  findings and integrity events for protected-path, binary, oversized
  and whole-diff signals.
- Static analysis adapter: `src/gate_core/static_analysis.py`
  (Session 3) — normalises ruff / bandit / pyright JSON output into the
  contracts, with duplicate-JSON-key rejection, metrics cross-checks,
  exit-code-vs-output cross-checks and canonical-path enforcement.
- Verdict engine: `src/gate_core/verdict.py` (Session 4/4.1) — pure,
  deterministic, fail-closed decision logic (`pass` / `block` /
  `needs_human`) with an ordered human-readable decision trace and
  summary counts; hardened per the two Session 4.1 review rounds.
- CLI: `src/gate_core/cli.py` (Session 5) — `gate --diff <path>
  [--static tool=path ...] [--report path] [--stdout]`. Reads evidence
  files, runs every stage, maps malformed diff / malformed tool output /
  unreadable files to `StageResult(outcome="error")` (closing the
  Sessions 2-4 "future CLI" notes), renders the verdict, prints the
  trace with `--stdout` and exits 0 (pass) / 1 (block) / 2
  (needs_human).
- Report writer: `src/gate_core/report.py` (Session 5) — a frozen
  `RunReport` model (schema `gate-report/1`) plus deterministic compact
  sorted-key JSON serialisation (`report_json`, `dump_report`), closing
  the deferred "report writing" note.
- Tests: 540 tests across contracts, Diff Guard, static analysis,
  verdict, report and CLI — each session's tests written before its
  implementation (red -> green).
- Tooling: uv project with exact version pins and a committed `uv.lock`,
  ruff, pyright (strict), pytest, hypothesis, bandit, pre-commit,
  devcontainer; console script `gate` registered in `pyproject.toml`.
- CI: GitHub Actions runs the full command set on every PR, on pushes to
  `main` and `feat/**`, and on manual dispatch; a gitleaks secret scan
  covers the whole history; Dependabot watches the `github-actions` and
  `uv` ecosystems weekly.
- Governance: CODEOWNERS, PR template, SECURITY.md, REVIEW_REQUEST.md,
  AGENTS.md.

## What does NOT exist yet (by design)

- Running the analysis tools from inside Gate (the caller runs the tool
  and passes its captured JSON output; M0 Gate never executes tools).
- Baseline comparison and any baseline store (every finding is `new`).
- Config files for Gate itself (CLI flags only in M0).
- SARIF or any report format other than the pinned `gate-report/1`
  JSON.
- Any server, network, LLM or signing component (out of M0 entirely).

## Environment

Python >= 3.12, uv. The five gates (run before every push):

```bash
uv sync && uv run pytest && uv run ruff check . && uv run pyright && uv run bandit -r src
```

## Next step

Cross-model review of the Session 5 PR, then the owner decides on
merging (the agent never merges its own PRs).
