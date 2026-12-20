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
  files (bounded reads: diffs at Diff Guard's 512 KiB byte limit — an
  oversized diff still blocks with the same `GATE-DG-007` signal — and
  static-analysis output at the documented 8 MiB CLI cap), runs every
  stage, maps malformed diff / malformed tool output / unreadable or
  invalid-UTF-8 files to `StageResult(outcome="error")` (closing the
  Sessions 2-4 "future CLI" notes), renders the verdict, prints the
  trace with `--stdout` and exits 0 (pass) / 1 (block) / 2
  (needs_human); a report that cannot be written is a controlled
  stderr message and exit 2, never a traceback. Hardened per the
  Session 5 consolidated review round: library entry points raise
  `GateArgumentError` (never `SystemExit`), naive clocks are rejected
  up front, and the static stage re-anchor goes through full
  `StageResult` validation.
- Report writer: `src/gate_core/report.py` (Session 5) — a frozen
  `RunReport` model (schema `gate-report/1`) plus deterministic compact
  sorted-key JSON serialisation (`report_json`, `dump_report`), closing
  the deferred "report writing" note. Hardened per the Session 5
  consolidated review round: `model_copy` validates like `__init__`
  (report and verdict models), the findings mapping is snapshotted
  before iteration, and the write refuses `..` segments and symlinked
  targets (`O_NOFOLLOW`).
- Shared-state hardening (Session 5 review round): the severity
  mappings and `DECISION_STRICTNESS` are read-only mappings now, and the
  Diff Guard byte-limit signal and stage-config digest are exported
  from the stage module (`oversized_diff_result`, `config_digest`) so
  the CLI never re-derives them.
- Tests: 582 tests across contracts, Diff Guard, static analysis,
  verdict, report and CLI — each session's tests written before its
  implementation (red -> green), including the 42 tests of the Session 5
  consolidated review round.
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
