# NOW.md — current state of Gate

Last updated: 2026-12-21, M0 Session 5 (CLI + report) — round-2 review fixes applied.

## What exists right now

- Data contracts: `src/gate_core/contracts.py` with three strict, frozen
  pydantic v2 models — `StageResult`, `Finding`, `IntegrityEvent` —
  hardened per the Session 5 round-2 review: `model_construct` and
  `model_copy(update=...)` validate exactly like `__init__`, so no code
  path can launder an empty stage name, a bogus outcome or an
  out-of-range line into a frozen contract object.
- Diff Guard: `src/gate_core/diff_guard.py` (Session 2) — parses a git
  unified diff, classifies changed paths (policy / workflow /
  tool_config / secret_like / other, casefolded), and emits hard
  findings and integrity events for protected-path, binary, oversized
  and whole-diff signals.
- Static analysis adapter: `src/gate_core/static_analysis.py`
  (Session 3) — normalises ruff / bandit / pyright JSON output into the
  contracts, with duplicate-JSON-key rejection, metrics cross-checks,
  exit-code-vs-output cross-checks and canonical-path enforcement.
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
  up front, the validated clock is normalised to UTC once at entry (the
  run id and every stage timestamp carry one canonical form, and a
  clock near `datetime` min/max whose conversion overflows is the same
  controlled argument error), evidence reads accept regular files only
  (NUL bytes, symlinked parent directories and FIFOs/special files map
  to the stage's `error` outcome — never a crash, a hang or a
  redirected read), and the static stage re-anchor goes through full
  `StageResult` validation.
- Report writer: `src/gate_core/report.py` (Session 5) — a frozen
  `RunReport` model (schema `gate-report/1`) plus deterministic compact
  sorted-key JSON serialisation (`report_json`, `dump_report`), closing
  the deferred "report writing" note. Hardened per the Session 5 review
  rounds: `model_copy` validates like `__init__` (report and verdict
  models), the findings mapping is snapshotted before iteration and
  exposed read-only after the build, the write refuses `..` segments,
  a NUL byte and symlinked components at any depth, and it is atomic
  (temp + rename, mode `0o600`), so a failed write leaves the prior
  report intact and a hardlinked target is replaced, never clobbered.
  `RunReport.model_validate_json` reloads the written report losslessly
  (round 2): tampered JSON is rejected under strict mode, with no
  silent coercion.
- Verdict engine: `src/gate_core/verdict.py` (Session 4/4.1) — pure,
  deterministic, fail-closed decision logic (`pass` / `block` /
  `needs_human`) with an ordered human-readable decision trace and
  summary counts; hardened per the two Session 4.1 review rounds and
  the Session 5 rounds (round 2 adds read-only summary counts and
  snapshot-before-iteration of the findings mapping).
- Shared-state hardening (Session 5 review rounds): the severity
  mappings, `DECISION_STRICTNESS` and the Diff Guard `_CLASS_SIGNALS`
  table are read-only mappings now, and the Diff Guard byte-limit signal
  and stage-config digest are exported from the stage module
  (`oversized_diff_result`, `config_digest`) so the CLI never re-derives
  them.
- Tests: 638 tests across contracts, Diff Guard, static analysis,
  verdict, report, CLI and the format gate — each session's tests
  written before its implementation (red -> green), including the 42
  tests of the Session 5 consolidated review round and the 56 tests of
  the Session 5 round-2 review round (35 written red-first against the
  round-1 head; 21 immediate pins of already-correct behaviour).
  `ruff format --check .` is enforced by a test, so a formatting
  regression fails the suite.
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

Cross-model review of the Session 5 round-2 review fixes, then the owner
decides on merging (the agent never merges its own PRs).
