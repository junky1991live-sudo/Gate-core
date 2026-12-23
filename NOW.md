# NOW.md — current state of Gate

Last updated: 2026-12-23, M0 Session 5 (CLI + report) — round-4
consolidated cross-model review fixes applied.

## What exists right now

- Data contracts: `src/gate_core/contracts.py` with three strict, frozen
  pydantic v2 models — `StageResult`, `Finding`, `IntegrityEvent` —
  hardened per the Session 5 round-2 review: `model_construct` and
  `model_copy(update=...)` validate exactly like `__init__`, so no code
  path can launder an empty stage name, a bogus outcome or an
  out-of-range line into a frozen contract object.
- Diff Guard: `src/gate_core/diff_guard.py` (Session 2) — parses a git
  unified diff, classifies changed paths (policy / workflow /
  git_internals / tool_config / secret_like / other, casefolded), and
  emits hard findings and integrity events for protected-path, binary,
  oversized and whole-diff signals.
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
- Round-3 consolidated hardening (cross-model review of the Session 5
  tree: DeepSeek / Manus / Perplexity / Claude notes, 2026-12-23):
  the contract models accept only EXACT contract instances (a subclass
  can override accessors and lie), timestamps canonicalise to UTC at
  validation (the documented `Z`-suffix serialisation holds for every
  accepted input, and the evidence digest is offset-independent),
  `IntegrityEvent.kind` for decision-driving events must be a single
  clean line and the verdict engine refuses to render ANY event kind
  that would forge decision-trace lines (N15), scalar `required_stages`
  and non-string findings keys get the structured type errors (L1/L2),
  the report carries and verifies an `evidence_digest` binding its own
  evidence (tampered reloads and flip-flop mappings are rejected, N5)
  and a `pass` verdict over failed stages, hard findings or blocking
  events is refused; Diff Guard covers the remaining tool-config
  surfaces (pyright/pytest/bandit/pip/poetry/nox/coverage/requirements/
  Makefile/gitlab-CI/gitleaksignore/pylintrc), treats the hyphen
  `service-account` spelling as credential-like, exempts test files
  from the secret-name false positive (`tests/test_api_key.py` is test
  code), binds its config digest to the rule tables (N11), detects
  test-weakening markers and out-of-tree renames (blocker 1 / B3 /
  N12), and surfaces inline suppressions as medium findings plus info
  events (never invisible); the static analysis adapter follows the
  REAL pyright exit semantics (0 = no errors, 1 = one or more, 2/3/4 =
  the tool failed — B2), anchors rangeless diagnostics at line 1 (N8),
  keeps repo-root paths out of finding messages (N9) and binds its
  config digest to the severity maps; the CLI accepts caller
  attestations (`--tool-version` / `--tool-executable` /
  `--tool-exit-code`, pyright included — N1/N6) that bind into the
  stage `tool_digest` and are cross-checked against the output, plus
  `--repo-root` for cwd-independent runs.
- Round-4 consolidated hardening (cross-model review of the round-3
  tree: Claude / DeepSeek / Perplexity / Manus / ChatGPT notes,
  2026-12-23): `classify_path` now fails closed on non-canonical
  paths (`ValueError` — the `_data/../…` traversal and the
  absolute/backslash/dot-segment spoofs can never classify by a
  benign-looking basename; the parser already rejected them), any
  `.git` path component is a new `git_internals` class with the
  GATE-DG-011 hard signal (repository internals: hooks execute,
  `.git/config` redefines tool behaviour), the ROOT `.github`
  directory is a governance surface (unlisted files under it are at
  least `tool_config`; nested `.github` stays inert), `.pytest.ini`
  joins the tool-config basenames (fail-closed over-coverage of the
  hidden spelling), test-weakening detection now names REMOVED
  ASSERTIONS in the message (`assert …` / `self.assertX(…)` —
  assertion erosion, not just line churn), closes the in-tree-rename
  marker evasion (a rename inside `tests/` that adds a disabling
  marker without deleting lines), and adds the empty-parametrize
  marker (a test that can never run); the CLI detects evidence
  mutation (`_EvidenceMutatedError`, an `OSError`): a file replaced
  between the check and the open (different inode) or changed in size
  under the bounded read (deleted/truncated/appended mid-read) maps
  to the stage's `error` outcome — never a truncated-but-clean pass
  (honest boundary: an unlink after the open still reads the complete
  pre-unlink content, which is internally consistent and accepted);
  the verdict render, report build and report write are fully
  contained (a `TypeError` wiring bug is a controlled stderr message
  and exit 2, never a traceback); and the two trust boundaries are
  documented honestly in code (see below) rather than claimed closed:
  tool identity attestations are CALLER CLAIMS, not proof of
  execution (the strongest honest binding — digest binding plus the
  exit-code-vs-output cross-check — is implemented; genuine execution
  attestation is M1 and DEFERRED), and the report's `evidence_digest`
  is an UNKEYED integrity digest, not a signature (it proves reload
  self-consistency, never origin; signing is M1 and DEFERRED).
- Tests: 1034 tests across contracts, Diff Guard, static analysis,
  verdict, report, CLI and the format gate — each session's tests
  written before its implementation (red -> green), including the 42
  tests of the Session 5 consolidated review round, the 56 tests of
  the Session 5 round-2 review round, the 14 dict-bypass tests, the
  139 tests of the round-3 consolidated cross-model review round and
  the 73 tests of the round-4 consolidated cross-model review round
  (verified red against the round-4 starting head `a532233aa722…`
  before the fixes landed; existing tests that pinned superseded
  behaviour were aligned in the same commits as the fixes — the
  round-4 changes to `test_diff_guard.py` are the canonical-path
  property strategy, the `git_internals` class in `FILE_CLASSES` and
  the rule-retune digest literal, each justified note-by-note in the
  disposition table).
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
- Genuine execution attestation for tool output (M1, deferred — the
  caller attestations are claims, not proof of execution; see the
  "Attestation trust boundary" sections in `gate_core.cli` and
  `gate_core.static_analysis` for the exact boundary).
- Signature-based verification of the run report (M1, deferred — the
  `evidence_digest` is an unkeyed integrity digest, not a signature;
  see the "Evidence digest trust model" section in `gate_core.report`).

## Environment

Python >= 3.12, uv. The five gates (run before every push):

```bash
uv sync && uv run pytest && uv run ruff check . && uv run pyright && uv run bandit -r src
```

## Next step

The Session 5 round-4 consolidated cross-model review fixes have landed
(this branch). Two honestly-deferred trust gaps remain for M1
(documented above): genuine execution attestation and report signing.
The branch history carries duplicate-message commits from earlier
push-transport retries and byte-verification relands (the "dirty
ancestry" the round-4 review flagged): that is coordinator-owned
history hygiene — the agent never rewrites it, never ours-merges,
never merges upstream. The upstream pull request's body still
describes the round-2 state and is stale: the PR body is owned by the
coordinator and is updated only by the coordinator — the agent never
edits, rebases, merges or closes its own PR. The owner decides on
merging (the agent never merges its own PRs).
