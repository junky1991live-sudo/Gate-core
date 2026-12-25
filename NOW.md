# NOW.md — current state of Gate

Last updated: 2026-12-24, M0 Session 5 (CLI + report) — round-8
consolidated review fixes applied, plus the round-8 CI citation fix:
the evidence heads now name only commits reachable from the pushed
branch refs, and every evidence claim is verified in a FRESH clone
(the round-8 disposition table is below; the round-6 and round-7
ones precede it).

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
  `RunReport` model (schema `gate-report/3`) plus deterministic compact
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
  silent coercion. Round-6 (owner notes 2/5/7): the report's integrity
  is a two-digest split — the verdict's `evidence_digest` is
  TIMESTAMP-FREE (identical evidence yields the identical digest
  regardless of the wall-clock time the run executed at) while a new
  `run_binding_digest` pins the run id and every stage's
  `started`/`ended`; the reload requires both digests present and
  non-empty, and `model_dump`/`model_dump_json` re-verify everything
  `report_json` does. Round-7 (owner notes 3/4/6): the re-verification
  now sits inside the pydantic core schema (a wrap-mode
  model_serializer plus an `__iter__` override), so `TypeAdapter`
  dumps, `pydantic_core.to_json`, `dict()` and parent-model
  serialisation all refuse a tampered report too; `model_copy`
  verifies its base first and refuses a tampered report instead of
  re-blessing it with fresh digests; and the schema is versioned to
  `gate-report/3` — a legacy `/2` document is rejected clearly with
  the rebuild path (no in-place migration: a missing binding is
  indistinguishable from a truncated document).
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
- Round-5 consolidated hardening (cross-model review of the round-4
  tree: DeepSeek / Antigravity / Claude notes, 2026-12-23, head
  `eb8c8af502db…`, 1034 tests green at the baseline): the report moved
  to schema `gate-report/2` (now `/3`, round-7 note 6) — it STORES the run's `required_stages`, the
  reload requires an explicit non-empty `evidence_digest` (never
  silently recomputed), rejects duplicate JSON keys at any depth
  (forged verdict/severity included, no last-key-wins), and RE-RENDERS
  the carried verdict from the report's own evidence, comparing
  decision, trace and summary — a needs_human edited to pass, a block
  downgraded, a forged trace, or a pass over empty/duplicate/
  optional-skipped/not-required-only stages can never be carried,
  built or reloaded; the read-only wrappers (findings mapping, summary
  counts) hold `MappingProxyType` storage behind `__setattr__`
  guards, and `report_json` re-verifies the evidence digest AND the
  verdict binding at serialisation time, so in-memory tampering after
  the build fails closed instead of serialising a stale digest;
  contract paths are canonical (`.`, empty, backslash, format-character
  and spacing spoofs rejected), wire datetimes carry exactly the
  canonical ISO form, and every event kind must be a clean line at
  CONSTRUCTION (info citations render in the trace too); the CLI
  contains the evidence-digest binding (B1), prints `--stdout` BEFORE
  the report write with clean BrokenPipe handling (B2), separates the
  report path from every evidence input and refuses empty/
  FIFO/`/dev/null`/symlinked targets (B3, TOCTOU-closed dir-fd
  walks on both the read and the write side, with symlinked evidence
  mapping to `error` — never a hidden pass), gains `--require-static`
  (B4: static evidence mandatory — absence is a synthesized error
  stage and needs_human), records real distinct per-stage UTC
  timestamps and a config-only error runtime digest (B5); Diff Guard
  detects the complete suppression inventory as SOFT events (visible,
  needs_human, never a hidden pass), the complete test-weakening
  inventory (container/aliased pytestmark, skipIf/skipUnless,
  SkipTest, `__test__ = False`, imported skip + bare `skip()`, valued
  and commented early returns, `os._exit`, collection clearing,
  duplicate `def test_*` shadowing, multiline empty parametrize,
  moves into `src/tests`), assertion removal in `tests/helpers.py`,
  `.test.js`/`.spec.ts` deletions and snapshot/golden edits, plus
  `.pytest.toml`, the `requirements*.txt` family and `addopts`
  collection narrowing (`--collect-only`/`--ignore`) as named
  signals, and parses tab-terminated and mixed-quoted git paths (a
  deleted test plus `my notes.md` blocks instead of erroring); the
  static adapter's finding events are info citations, duplicates are
  soft human decision points, and the stage fails only on hard
  severities (the trace's "(non-blocking)" wording is now true at
  the decision level too).
- Round-6 consolidated hardening (owner review notes 1-11 on the
  coordinator-landed round-5 head `5a4661890948…` / tree
  `f4081175c0f9…`, 2026-12-23; 1200 tests green at the baseline,
  reproduced locally before any fix): the disabled-test spellings that
  still passed the REAL CLI are detected (note 1) — `from pytest
  import mark` (aliased `mark as m` included) plus `@mark.skip` /
  `@mark.xfail` / `@mark.skipif(True)`, the bare `mark = pytest.mark`
  rebinding, `@unittest.expectedFailure` above a failing test, the
  bare unittest imports and their decorators (`@expectedFailure`,
  `@skipIf`, `@skipUnless`, `@skip`, `@xfail`, `@skipif`), and the
  detectable `getattr(pytest/unittest, …)` fetches; the determinism
  regression is fixed (notes 2/3) — the verdict's `evidence_digest` is
  timestamp-free, so identical evidence at different wall-clock times
  yields the identical digest and verdict, while a new
  `run_binding_digest` (note 7) binds the run id and the per-stage
  timing (an edited run id or timestamp is refused on reload and at
  serialisation); generic serialisation re-verifies (note 5) —
  `model_dump` / `model_dump_json` run the same checks as
  `report_json` and refuse tampered documents on every path; every
  mapping input to `RunReport` follows the documented `TypeError`
  taxonomy (note 6; `MappingProxyType` and custom mappings included,
  non-mappings are the structured TypeError); `# pylint: …`, `#
  pragma: no cover` and `# fmt: off` join the suppression inventory
  as soft events (note 10), with the genuine line-matching limit
  documented in the module docstring (variable aliasing is not
  line-detectable); and the documentation was corrected (notes
  4/8/9/11): the PR-body evidence text is current and names a real
  head, the self-gating section states the actual CLI output (below),
  the stale `gate-report/1` current-schema mentions and the unfillable
  round-5 head placeholder are gone, the round-6 disposition table
  lives in this file, and the review provenance below distinguishes
  executed counts from execution-limits-only reviews (DeepSeek
  reviewed round 6 without executing tests).
- Round-7 consolidated hardening (owner review notes 1-16 on the
  coordinator-landed round-6 head `9aea47250a44…` / tree
  `91ef10796790…`, 2026-12-24; 1291 tests green at the baseline,
  reproduced locally before any fix): ten more disabled-test spellings
  are detected (note 1, blocking) — the unittest instance skip call,
  the qualified `unittest.case.SkipTest` raise, the aliased-module
  decorators (`@ut.expectedFailure`, `@ut.skipIf`), the
  `unittest.case`-qualified spellings, the multiline/augmented/
  annotated `pytestmark` assignments, and the request-hook marker
  injections — while the round-6 over-blocking is removed (note 2,
  blocking): importing or binding the pytest mark object
  (`from pytest import mark`, `mark = pytest.mark`) is NOT weakening
  by itself, so `@mark.parametrize` and every other legitimate mark
  use passes the gate (both directions pinned through the real CLI);
  the pydantic core-schema serialisation bypasses are closed (note 3 —
  TypeAdapter, `pydantic_core.to_json`, `dict()` and parent-model
  serialisation all re-verify, via the wrap-mode model_serializer and
  the `__iter__` override); `model_copy` refuses a tampered base
  instead of re-blessing it (note 4); `# fmt: skip`, the isort
  directives and `# yapf: disable` join the suppression inventory
  (note 5); the report schema is versioned to `gate-report/3` with a
  clear legacy error and no in-place migration (note 6); the PR-body
  evidence text is current (note 7) and the self-gating section is
  re-measured at the round-7 final state (note 8); and the DeepSeek
  repo-surface notes are done in-repo (notes 9-16): the CI test job
  runs a Python 3.11/3.12 matrix with an enforced coverage threshold
  (`--cov-fail-under=90`, measured 94%), `requires-python` widens to
  3.11 (the one PEP 701 construct is rewritten and the suite was
  executed green under 3.11.18), pyproject carries classifiers and
  keywords (no license classifier — no LICENSE file exists, an owner
  decision), README carries badges and the no-`gate.yaml` configuration
  note, CHANGELOG.md records Session 5, SECURITY.md describes the
  current integrity surface, and the mutation-sensitivity meta-tests
  (note 10) verify the gate's own rules are mutation-covered:
  removing a rule kills its detection, restoring it returns the
  detection, and the repo-local equivalent is documented as exactly
  that (not a full mutation-testing tool).
- Round-8 consolidated hardening (cross-model review of the
  coordinator-relaunched round-7 head `0db9537ea094…` / tree
  `ab8927e713d2…`, 2026-12-24; 1397 tests green at the baseline,
  reproduced locally before any fix; Claude executed the suite across
  three Python versions, DeepSeek reviewed by reading/API): the
  ALIAS surface is tracked (Claude H1, blocking) — a disabling mark
  referenced through any dotted chain signals
  (``pytestmark = m.skip``, ``pytestmark = [m.xfail]``, ``d = m.skip``
  with ``@d``, the inline ``@getattr(pytest, 'mark').skip``
  decorator, ``g = getattr(pytest, 'mark')`` with
  ``pytestmark = g.skip``), every one blocking through the real CLI,
  while importing or binding the mark object stays clean and
  ``@m.parametrize``/``@g.parametrize`` pass (both directions
  pinned); ``marks=pytest.mark.skip``/``marks=pytest.mark.xfail`` and
  the string-form hook injections (``request.node.add_marker('xfail')``)
  block (H2); ``__test__: bool = False`` and any-receiver
  ``tc.skipTest(...)`` signal, and the marker emission is per
  occurrence — two weakening marks on one line produce TWO findings,
  each naming its added line and fragment (M1); the disabling names
  are EXACT, so ``@app.skip_auth_for_health`` is not a false positive
  (L2); the isort/yapf suppression families match disabling
  directives only — ``# isort:on``, ``# isort: split`` and
  ``#yapf:enable`` raise nothing (L3); the wrap model serializer
  carries no return annotation, restoring the FULL serialization JSON
  schema that an ``Any`` annotation had collapsed to ``{}`` (M2,
  pinned against the validation schema, tamper refusal unchanged);
  ``py.typed`` ships in the wheel, backing the ``Typing :: Typed``
  classifier, with the built wheel contents tested (L4); and the
  ``items[:] = []`` clearing rule is pinned (L5). Determinism (D1):
  the decision evidence — ``evidence_digest`` and the rendered
  verdict — is REPLAY-IDENTICAL for identical inputs across
  different clocks (pinned at the model and CLI level, byte-identical
  modulo the wall-clock fields), while ``run_binding_digest`` stays
  deliberately wall-clock-bound (it binds the run id and stage
  timing so edits are refused); the TOCTOU posture (D4) is honest:
  every evidence read is open-once on the file descriptor (no
  stat-then-open race; symlinked parents and final components are
  rejected by the O_NOFOLLOW component walk, error stage — never a
  hidden pass) and the report write is temp+rename atomic, while
  post-read TOCTOU between the gate and the caller's own use of the
  same paths remains M1-deferred (the gate cannot hold descriptors
  for the caller).
- Tests: 1473 tests across contracts, Diff Guard, static analysis,
  verdict, report, CLI, the format gate and the documentation-honesty
  pins — each session's tests written before its implementation
  (red -> green), including the 42 tests of the Session 5
  consolidated review round, the 56 tests of the Session 5 round-2
  review round, the 14 dict-bypass tests, the 139 tests of the
  round-3 consolidated cross-model review round, the 73 tests of the
  round-4 consolidated cross-model review round, the 166 tests of the
  round-5 consolidated cross-model review round (verified red against
  the round-5 starting head `eb8c8af502db…` before the fixes landed:
  123 failed / 43 pins in the new suite, 123 failed / 1077 passed
  over the full suite), the 91 tests of the round-6 consolidated
  owner-review round (verified red against the pushed round-6 anchor
  head `5a4661890948…` before the fixes landed: 79 failed / 12 pins
  in the new suite, 79 failed / 1212 passed over the full run) and
  the 113-test RED suite of the round-7 consolidated owner-review
  round (verified red against the pushed round-7 anchor head
  `9aea47250a44…` before the fixes landed: 93 failed / 20 pins in
  the new suite, 93 failed / 1311 passed over the full run; the suite
  settles at 111 tests after the fix commit removed two entries that
  were not weakening spellings and realigned the five round-6
  mark-object entries) and the 76-test RED suite of the round-8
  consolidated review round (verified red against the pushed PR head
  `0db9537ea094…` before the fixes landed: 44 failed / 32 pins in
  the new suite, 44 failed / 1429 passed over the full run);
  existing tests that pinned superseded behaviour were aligned in the
  same commits as the fixes — the round-5 alignment covers the report
  schema and the stored required set, the verdict-binding
  honesty of hand-built fixtures, the static severity policy, the
  real stage timestamps, the config-only error digest, the
  symlinked-evidence policy, the stdout-before-write ordering and the
  report/evidence path separation; the round-6 alignment covers the
  non-mapping findings taxonomy (TypeError, not ValidationError), the
  run-id edit rejection and the pinned Diff Guard config digest; the
  round-7 alignment covers the five mark-object inventory entries
  (importing or binding the mark object is not weakening — note 2),
  the schema literals and stale-schema expectations (gate-report/3
  with the clear legacy error — note 6) and the config digest, which
  moves with the round-7 rule retune per its documented convention —
  each justified note-by-note in the disposition tables, both of
  which are in this file).
  `ruff format --check .` is enforced by a test, so a formatting
  regression fails the suite.
- Tooling: uv project with exact version pins and a committed `uv.lock`,
  ruff, pyright (strict), pytest, hypothesis, bandit, pre-commit,
  devcontainer; console script `gate` registered in `pyproject.toml`.
- CI: GitHub Actions runs the full command set on every PR, on pushes to
  `main` and `feat/**`, and on manual dispatch — the test job is a
  Python 3.11/3.12 matrix with the coverage threshold enforced
  (`--cov-fail-under=90`, measured 94%; round-7, DeepSeek notes 9/16);
  a gitleaks secret scan
  covers the whole history; Dependabot watches the `github-actions` and
  `uv` ecosystems weekly.
- Governance: CODEOWNERS, PR template, SECURITY.md, REVIEW_REQUEST.md,
  AGENTS.md.

## What does NOT exist yet (by design)

- Running the analysis tools from inside Gate (the caller runs the tool
  and passes its captured JSON output; M0 Gate never executes tools).
- Baseline comparison and any baseline store (every finding is `new`).
- Config files for Gate itself (CLI flags only in M0).
- SARIF or any report format other than the pinned `gate-report/3`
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

Python >= 3.11, uv. The five gates (run before every push):

```bash
uv sync && uv run pytest && uv run ruff check . && uv run pyright && uv run bandit -r src
```

## Self-gating (round-8, Claude L1)

Honest correction carried from rounds 6-7, kept: the round-5 version of
this section presented a six-rule enumeration as "the literal counts"
of a real `uv run gate --diff self.diff` run, which a real run over
the over-capacity branch diff can never produce. Round 8 re-measured
everything at the round-8 final state (Claude L1: the round-7 figure
no longer matched the tree; the reviewer's own 869,372 did not
reproduce here either — the tree at `0db9537` measures 891,936 in this
environment, identical to the round-7 claim, so the docs and the
review measured different states).

A real CLI run over the round-8 branch diff vs `main` (re-measured
after the round-8 CI citation fix: 947,802 bytes, over the 512 KiB
cap) emits exactly one finding — GATE-DG-007 (oversized diff, high),
`decision=block`, exit 1 (reproduce: `git diff main > self.diff &&
uv run gate --diff self.diff`; the re-run at the branch tip is
recorded verbatim in the round-8 and round-8 CI-fix final reports,
and the CI-fix verification ran in a FRESH clone, not only in this
working clone).

The full per-rule enumeration below is a DIAGNOSTIC, not a CLI run:
the Diff Guard stage called directly with the byte limit raised, over
the same branch diff (see the round-8 final report for the exact
invocation). The numbers are at the round-8 final state:

- GATE-DG-001 (high) x3 — the policy docs changed (NOW.md,
  REVIEW_REQUEST.md, SECURITY.md): intentional, human review required.
- GATE-DG-002 (high) x1 — the CI workflow changed on the branch
  (.github/workflows/ci.yml): intentional.
- GATE-DG-003 (high) x3 — tool-config paths changed (.gitignore,
  pyproject.toml and uv.lock): intentional.
- GATE-DG-006 (high) x8 — eight files exceed 1000 changed lines on
  the cumulative branch diff (three source files — cli.py,
  diff_guard.py, report.py — and five of the largest test suites):
  intentional scale, reviewed as a whole.
- GATE-DG-009 (high) x7 — weakening-marker matches in the gate's own
  surfaces: `src/gate_core/diff_guard.py` (the detector's own source
  legitimately contains `return None` statements and marker patterns),
  NOW.md (the documentation of the weakening markers itself), and
  five test files that embed marker FIXTURES (`tests/test_contracts.py`,
  `tests/test_diff_guard.py`, `tests/test_session5_round5_hardening.py`,
  `tests/test_static_analysis.py`, `tests/test_verdict.py`). The
  round-6, round-7 and round-8 suites carry NO GATE-DG-009 finding:
  their fixtures spell every marker from fragments (`_spell`), the
  explicit, narrow, auditable convention — the detector is NOT
  weakened and no allowlist exists.
- GATE-DG-010 (medium) x22 — suppression-comment spellings inside the
  documentation and fixtures that enumerate them, on 22 paths (the six
  source files, fifteen test files — the round-6, round-7 and round-8
  suites' docstring examples included — and NOW.md and
  REVIEW_REQUEST.md, whose sections quote the spellings they
  document): intentional, and one of them is `src/gate_core/cli.py`'s
  real `# pragma: no cover` under `if __name__ == "__main__":` —
  exactly the honest visibility the reviews asked for (the pragma is
  SEEN, not hidden).

Owner override basis (honest, documented, no code bypass): the
coordinator reviews this exact enumerated diagnostic together with the
real CLI outcome (block, exit 1, GATE-DG-007 only) and decides; no
DiffGuard rule, severity or class was weakened to make the self-gate
pass, and no per-path allowlist exists in the code.

## PR-body evidence for the coordinator (round-8, M3/D2)

The upstream PR body is stale and owned by the coordinator account —
the agent never edits it. The exact current replacement evidence text
for the coordinator's owner-account update (no unfilled placeholders;
the evidence head is a real, reachable commit on this branch — the
round-7-era text cited a head from the agent's pre-reland history
that never existed in the relaunched branch, which is exactly what
this section corrects):

```text
M0 Sessions 1-5 + round-2..8 consolidated review hardening on
feat/session-5-cli-report (fork mememamaly-oss/Gate-core).

Round-8 fixes (evidence head
b1cacb439878b04a2352139cfbc31702d5ac8625 — the coordinator-landed
round-8 commit on the relaunched round-7 head 0db9537; the commits
above it are documentation-only, the round-8 CI citation fix): the
alias/getattr disabled-test spellings that
still passed the real CLI now block (pytestmark = m.skip /
[m.xfail], d = m.skip with @d, the inline @getattr(pytest, 'mark').skip
decorator, g = getattr(pytest, 'mark') with pytestmark = g.skip), with
the legitimate alias use (@m.parametrize, @g.parametrize) still passing
both directions; pytest.param(marks=pytest.mark.skip/xfail) and the
string-form request.node.add_marker('xfail') block; __test__: bool =
False and any-receiver tc.skipTest(...) signal, and two weakening marks
on one line produce two findings (per-occurrence emission naming the
added line and fragment); the disabling names are exact so
@app.skip_auth_for_health is not flagged; # isort:on, # isort: split
and #yapf:enable raise nothing (re-enables are not suppressions);
RunReport.model_json_schema(mode='serialization') returns the full
schema again (the round-7 wrap serializer's Any annotation had
collapsed it to {}) with tamper refusal unchanged on every
serialisation path; py.typed ships in the built wheel (the Typing ::
Typed classifier is backed, wheel contents tested); the decision
evidence (evidence_digest + rendered verdict) is replay-identical for
identical inputs across clocks while run_binding_digest stays
deliberately wall-clock-bound, pinned by test; the TOCTOU posture is
documented honestly (open-once evidence reads, O_NOFOLLOW component
walks, atomic temp+rename report writes; post-read TOCTOU for the
caller's own path use is M1-deferred); and the self-gate figures are
re-measured at the round-8 final state with the literal CLI output.

Evidence (executed locally by the agent on the pins in
pyproject.toml; literal summaries in the round-8 final report): 1473
tests passed on CPython 3.12 (RED first: 44 failed / 32 pins in the
new 76-test round-8 suite at 0db9537, 44 failed / 1429 passed over
the full run at that head) and the full suite also passed on CPython
3.11.18; ruff check clean; ruff format --check clean (33 files);
pyright strict 0 errors; bandit 0 issues; coverage at the enforced
threshold floor (90%, CI) at 94% measured. Provenance, not overclaim:
the coordinator verified 1397 passed at 0db9537 with CI 5/5 green;
Claude executed the round-7 suite (1397 across three Python versions)
and reviewed round 8 by execution; DeepSeek reviewed round 8 by
reading/API without executing tests; every count in this paragraph
is the agent's own local execution.
Honest M1 deferrals: execution attestation and report signing (both
digests are unkeyed; attestations are claims).
```

The agent never writes the upstream PR; this text exists so the
coordinator can copy it verbatim.

Round-8 CI correction (2026-12-24), stated plainly: the round-8
delivery first cited `ec64bf0…` — a commit from the agent's
pre-reland local history that the round-8 bundle carries — as the
evidence head, and the local verification MASKED the fault: the
reachability test checks the checkout's HEAD, the working clone's
history contains that commit, so the full 1473-test suite passed
locally while a FRESH clone of the branch failed. The official CI run
(Python 3.11/3.12) caught it: exactly one test red,
`TestDocsHonestyRound8::test_pr_body_cites_a_reachable_head`
(`cited head does not exist: ec64bf0…`, git cat-file exit 128). The
citations now name only heads reachable from the pushed branch refs
(the squashed round-8 commit above), and FRESH-CLONE verification — a
clone that shares no history with the working clone, the candidate
commits fetched in and fast-forwarded — is the standing standard for
every future evidence claim in this repository.

## Round-6 disposition table (every owner review note, 1-11)

| Note | Disposition | Where |
| --- | --- | --- |
| 1 (blocking) disabled tests pass the real CLI via `from pytest import mark` + `@mark.skip`/`@mark.xfail`/`@mark.skipif(True)`, and `@unittest.expectedFailure` | New weakening markers: the aliased pytest-mark imports (`from pytest import mark` — `mark as m` included — and `import pytest.mark`), the bare `mark = pytest.mark` rebinding, the bare/aliased mark decorators (`@mark.skip`, `@m.skipif`, `@mark.xfail`), the bare disabling decorators (pytest's `@skip`/`@skipif`/`@xfail` and unittest's camelCase `@skipIf`/`@skipUnless`/`@expectedFailure`), `@unittest.expectedFailure`, `from unittest import skip* / expectedFailure`, and the detectable `getattr(pytest/unittest, …)` fetches. Nine real-CLI scenarios (run through `run_gate` and `cli.main`) now block with exit 1 and GATE-DG-009 in the written report; the unit inventory covers 22 spellings | `diff_guard.py`, `tests/test_session5_round6_hardening.py` |
| 2 (blocking) determinism regression — real per-stage `started`/`ended` hashed by `verdict_evidence_digest` | The evidence digest is TIMESTAMP-FREE: each stage dump drops `started`/`ended` before hashing (the render never reads the clock fields), so identical evidence at different wall-clock times yields the identical digest and verdict; every determinism claim corrected in the verdict/report/CLI docstrings; the wall-clock surface moved to the new `run_binding_digest` | `verdict.py`, `report.py`, `cli.py` |
| 3 missing real-clock determinism test | `TestRealClockVariability` explicitly pins it: two runs with the same injected `now` under two different monkeypatched real clocks — identical `evidence_digest`, verdict and exit code, and report JSON identical modulo the timing surface (`started`/`ended`/`run_binding_digest`); the digest-level tests pin timestamp-free equality and that the digest still binds stage content | `tests/test_session5_round6_hardening.py` |
| 4 stale PR body (repo docs must carry the current evidence text; no upstream write) | The PR-body evidence section is rewritten for round-6 with a real, filled evidence head, executed-count provenance and the honest M1 deferrals; no upstream write attempted | `NOW.md` |
| 5 generic `model_dump_json`/`model_dump` serialisation bypass after `object.__setattr__` tamper | `RunReport.model_dump` and `model_dump_json` re-verify the report (evidence digest, run binding digest, verdict re-render) before producing any output, sharing one `_verify_serialisable` implementation with `report_json`; tampered run id, verdict, summary, findings storage and evidence digest each fail closed on BOTH generic paths | `report.py` |
| 6 direct `RunReport` with non-dict Mapping/`MappingProxyType` findings raised `ValidationError` instead of the documented `TypeError` taxonomy | The findings before-validator accepts every `Mapping` (proxies and custom mappings included) and rebuilds it through the exact per-key checks; a non-mapping (list, str, scalar) is the structured `TypeError` naming the actual type; the superseded DeepSeek expectation was aligned in the fix commit | `report.py`, `tests/test_deepseek_review_fixes.py` |
| 7 `run_id` not covered by any digest; edited `run_id` reloads | `run_binding_digest` (sha256 over the run id and every stage's `started`/`ended` in stage order): auto-filled on honest builds, required non-empty on reload (a missing binding is a truncation), verified on reload and at every serialisation path; `model_copy` re-derives it on a validated rebuild; the superseded round-5 run_id-edit pin was aligned in the fix commit | `report.py`, `tests/test_session5_round5_hardening.py` |
| 8 self-gate documentation wrong (six rule types listed; a real run emits only GATE-DG-007 because the branch diff exceeds the size limit) | The self-gating section states the real CLI outcome first (exactly one finding, GATE-DG-007, decision=block, exit 1, with the byte size and the reproduction command), labels the full per-rule enumeration as a diagnostic obtained with the byte limit raised (exact provenance), and states the override basis honestly; the counts are from the round-6 final state | `NOW.md` |
| 9 other stale docs (`gate-report/1` current-schema mentions, the unfilled round-5 head placeholder, disposition table cited by tests but not in the repo) | Both stale `gate-report/1` current-schema claims fixed (the schema is `/2` everywhere it describes the current report; the legitimate historical mentions are labelled); the unfillable head-placeholder pattern is gone (the PR-body text names a real head); this round-6 table is IN the repo, and the round-4/round-5 test docstring citations now say where those tables live (the sessions' delivered final reports) | `NOW.md`, `README.md`, `REVIEW_REQUEST.md`, `tests/test_session5_round{4,5}_hardening.py` |
| 10 undetected suppressions (`# pylint: disable=all`, `# pragma: no cover`, `# fmt: off`), getattr tricks, `from pytest import mark as m` | The suppression regex gains the pylint, pragma and `fmt: off` families (case-insensitive; `fmt: on`, the re-enable, deliberately does not match); the getattr and `mark as m` spellings join the weakening markers; the genuine line-matching limit is documented honestly in the module docstring (aliasing through variables — `m = pytest.mark; d = m.skip` — and `getattr(pytest, name)` with a variable name are not line-detectable; the inventory covers every spelling the review evidence reproduced, and the config digest binds the rule tables) | `diff_guard.py` |
| 11 DeepSeek info (execution limits only) | The review-provenance paragraph and the PR-body evidence text distinguish EXECUTED counts (the agent's local runs, with literal summaries in the round-6 final report; the coordinator's and Claude's executed round-5 observations) from DeepSeek's execution-limits-only round-6 review, which executed no tests; nothing claims CI observation as execution | `NOW.md` |

## Round-7 disposition table (every owner review note, 1-16)

| Note | Disposition | Where |
| --- | --- | --- |
| 1 (blocking) disabled tests pass via `self.skipTest(...)`, `raise unittest.case.SkipTest(...)`, `@ut.expectedFailure`, `@ut.skipIf(True)`, `@unittest.case.expectedFailure`, multiline/`+=`/annotated `pytestmark`, `request.applymarker(pytest.mark.xfail)`, `request.node.add_marker(pytest.mark.xfail)` | All ten spellings detected: the instance-skip and qualified-SkipTest rules; one consolidated dotted-decorator rule (two or more dotted names, the last a disabling name) covering the aliased-module and `unittest.case` spellings; the pytestmark assignment rule extended to annotated and augmented forms; the container-item rule for multiline pytestmark; and the request-hook injection rule. Ten real-CLI scenarios (run_gate + cli.main) block with exit 1 and GATE-DG-009 | `diff_guard.py`, `tests/test_session5_round7_hardening.py` |
| 2 (blocking) false positives: `from pytest import mark` + `@mark.parametrize`, `mark = pytest.mark` | The mark-object import/binding rules are REMOVED (importing or binding the mark object is not weakening by itself); `getattr(pytest, 'mark')` left the getattr alternation for the same reason. `@mark.parametrize` and `@mark.skip`-style disabling uses are separated by the decorator rule's disabling-name requirement; both directions pinned through the real CLI (parametrize passes exit 0; every disabling spelling blocks exit 1) and at the rule level (11 legitimate-use cases, 12 disabling cases) | `diff_guard.py`, tests |
| 3 serialisation bypasses: `TypeAdapter`, `pydantic_core.to_json`, `dict()`, parent-model | A wrap-mode `@model_serializer` inside the pydantic core schema re-verifies (evidence digest, run binding digest, verdict re-render) on every core-schema path — TypeAdapter dumps (json and python), `to_json`, parent-model serialisation — and the `__iter__` override covers `dict(report)`. Honest limit documented: raw `__dict__`/`vars()` attribute access is not interceptable | `report.py`, tests |
| 4 `model_copy(update=...)` re-blesses tampering incl. evidence hashes | `model_copy` verifies the BASE against its own bindings before any rebuild: a tampered base (swapped stage results, edited evidence hashes, forged digest, edited run id or verdict) is refused; an honest base with a legitimate update still round-trips (pinned). The derived digests re-derive only from verified state | `report.py`, tests |
| 5 undetected suppressions `# fmt: skip`, `# isort: skip_file`, `# yapf: disable` | The suppression families gain fmt:skip, the isort directives and yapf disable (case-insensitive; `fmt: on` and other re-enables deliberately do not match); soft events | `diff_guard.py`, tests |
| 6 shape changed under the gate-report/2 label; old reports break silently-generic | The schema is versioned to `gate-report/3`; the reload checks the label FIRST and a legacy/unknown label is rejected with a clear error naming the change and the rebuild path; no in-place migration (a missing binding is indistinguishable from a truncated document). Old-shape tests: round-5-era /2 (no binding), round-6-era /2 (binding present) and foreign labels each rejected clearly | `report.py`, tests |
| 7 stale PR body | The PR-body evidence section above is the round-7 replacement text with a real filled evidence head; no upstream write attempted | `NOW.md` |
| 8 self-gate diff-size figure does not match actual output | The self-gating section is re-measured at the round-7 final state: 891,936-byte branch diff, real CLI emits exactly one finding (GATE-DG-007, block, exit 1), diagnostic enumerated with literal counts (001×3, 002×1, 003×3, 006×8, 009×7, 010×21) and the honest override basis | `NOW.md` |
| 9 CI matrix Python 3.11 + 3.12 | `requires-python >=3.11`, ruff target py311, the one PEP 701 construct rewritten, CI test job matrixed over 3.11/3.12 (fail-fast off); the full suite executed green on CPython 3.11.18 locally before the commit | `pyproject.toml`, `.github/workflows/ci.yml`, `tests/test_cli.py` |
| 10 mutation-test gate hardening | The repo-local equivalent, honestly documented as exactly this: mutation-sensitivity meta-tests — remove a gate rule and its pinned detection must die, restore it and the detection must return (decorator, qualified-decorator, pytestmark-item, getattr, instance-skip and aliased-decorator rules; the suppression rule; the report verifier no-op; the digest flattened to a constant). Not a full mutation-testing tool, and documented as such | `tests/test_session5_round7_hardening.py` |
| 11 gate.yaml schema documented in README | README's Configuration section states it explicitly: no `gate.yaml` exists in M0 — CLI flags only; a config schema is M1 scope (there was no schema to document because there is no config file) | `README.md` |
| 12 README badges | CI badge (the upstream workflow), python-versions badge, ruff, pyright, bandit and coverage badges | `README.md` |
| 13 pyproject classifiers and keywords | Keywords and classifiers added (3.11/3.12, console, QA, typed); NO license classifier — the repository carries no LICENSE file and the license choice is an owner decision (reported separately, not claimed) | `pyproject.toml` |
| 14 CHANGELOG entry for Session 5 | `CHANGELOG.md` created: the Session 5 section covers the CLI+report work, rounds 1-7 (added/changed), the trust boundaries | `CHANGELOG.md` |
| 15 SECURITY.md | The scope section now describes the round-7 integrity surface: the two unkeyed digests, every-path serialisation re-verification, `model_copy`'s tampered-base refusal, the /3 legacy rejection, and the supported Python versions | `SECURITY.md` |
| 16 coverage threshold enforced in CI | pytest-cov 7.0.0 (coverage 7.18.0) on the exact dev pins; CI runs `--cov=src/gate_core --cov-fail-under=90 --cov-report=term-missing` (measured 94%; the threshold is a regression floor); `[tool.coverage]` sources and show-missing configured; the `.coverage` data file is gitignored | `pyproject.toml`, `.github/workflows/ci.yml`, `.gitignore` |

## Round-8 disposition table (every review finding, H1-L7 + D1-D4)

| Finding | Disposition | Where |
| --- | --- | --- |
| H1 (blocking) alias/getattr spellings pass: `pytestmark = m.skip`, `pytestmark = [m.xfail]`, `d = m.skip` + `@d`, `@getattr(pytest, 'mark').skip`, `g = getattr(pytest, 'mark')` + `pytestmark = g.skip` | The pytestmark rule accepts a disabling mark through ANY dotted chain; the aliased-marker assignment rule becomes a dotted-chain rule; the inline getattr decorator gains its own rule. Five real-CLI scenarios block (run_gate + cli.main); the both-directions pins keep `@m.parametrize`/`@g.parametrize` and the mark-object imports/bindings passing (the round-7 false-positive fix is not reverted) | `diff_guard.py`, round-8 suite |
| H2 `pytest.param(marks=pytest.mark.skip/xfail)` and string-form `request.node.add_marker('xfail')` pass | The marks= rule (dotted chain to an exact disabling name, custom marks clean) and the string-form hook rule (`'skip'`/`'skipif'`/`'xfail'` quoted in applymarker/add_marker); real-CLI blocks pinned | `diff_guard.py`, round-8 suite |
| M1 `__test__: bool = False`, two marks on one line, `tc.skipTest(...)` | Annotated-dunder rule; any-receiver skipTest rule; per-OCCURRENCE marker emission (`_test_weakening_marker_findings`: one finding per matched span, overlap-deduped, message names the added line and fragment) so two marks on one line yield TWO findings — the round-4 exact-message pin aligned to the new message with justification, and the pinned config digest moves with the retune per its convention | `diff_guard.py`, round-8 suite, `test_session5_round4_hardening.py` |
| M2 `model_json_schema(mode='serialization')` returns `{}` | The wrap model serializer carries NO return type annotation — pydantic derives the serialization JSON schema from that annotation, and `Any` collapsed it; undefined, it falls back to the model's FULL schema (pinned against the validation schema, binding fields and the `const` schema_version included; tamper refusal unchanged) | `report.py`, round-8 suite |
| M3 PR-body cites the unreachable head `b3b71b1` | The PR-body evidence cites the REACHABLE PUSHED round-8 head `b1cacb4…` and states the reachability requirement; a docs test resolves every 40-hex hash in NOW.md against the checkout's history (ancestor-of-HEAD) so an unreachable citation fails the suite. Correction on delivery: the round-8 session first cited its own local code head (`ec64bf0…`), which the working clone's history — and only it — contained; the local full-suite pass masked the fault and the official CI fresh-clone run caught it (one test red); the citations were repaired and fresh-clone verification is now the standing standard | `NOW.md`, round-8 suite |
| L1 self-gate byte figure wrong (891,936 claimed vs 869,372 measured by the reviewer) | Re-measured at the round-8 final state with the reproduction command and the literal output; the round-7 figure reproduced exactly at 0db9537 in this environment (891,936 — the tree is identical), and the reviewer's 869,372 does not reproduce here; the docs now carry only this session's literal measurement | `NOW.md` self-gating section |
| L2 false positive `@app.skip_auth_for_health` | The disabling names are EXACT everywhere (skip, skipIf, skipUnless, skipif, xfail, expectedFailure, skipTest) instead of `skip*` prefixes; the getattr and unittest-import sets tightened to match | `diff_guard.py`, round-8 suite |
| L3 re-enable comments are not suppressions (`# isort:on`, `# isort:split`, `#yapf:enable`) | isort/yapf left the generic `tool: \S` family and match their DISABLING directives only (isort: skip/skip_file/off; yapf: disable); the disabling directives still raise the soft event (pinned) | `diff_guard.py`, round-8 suite |
| L4 `Typing :: Typed` classifier without py.typed | `src/gate_core/py.typed` ships (PEP 561); the built wheel contents are TESTED (uv build --wheel in the test, `gate_core/py.typed` asserted in the namelist) | `py.typed`, round-8 suite |
| L5 pin `items[:] = []` | The existing collection-clearing rule is pinned by test | round-8 suite |
| L6 NOW.md claims the stale 3.12-only Python floor; the coverage-pragma misspelling | The Environment line says `>= 3.11` (the matrix floor); the typo (in a diff_guard comment, not NOW.md) is fixed; a docs test walks every tracked text file and asserts the literal is gone | `NOW.md`, `diff_guard.py`, round-8 suite |
| L7 README pyright badge malformed | The pyright and coverage badge URLs use shields-safe slugs (no `%20`; underscores for spaces) | `README.md`, round-8 suite |
| D1 run_binding_digest non-deterministic | The designed separation is now pinned AND stated: the decision evidence (`evidence_digest` + rendered verdict) is REPLAY-IDENTICAL for identical inputs across clocks (model-level and CLI-level tests, byte-identical modulo the wall-clock fields), while `run_binding_digest` deliberately binds the wall-clock run id and stage timing so edits fail closed; docs wording corrected to say exactly this | `report.py` behaviour, round-8 suite, `NOW.md` |
| D2 stale PR body | The PR-body section is the round-8 replacement text (see M3 above); no upstream write attempted | `NOW.md` |
| D3 report docstring says gate-report/2 | The "pinned literal" claim corrected to `gate-report/3` (historical mentions stay historical); a docs test pins the current-schema claim | `report.py`, round-8 suite |
| D4 DeepSeek's unverified themes | Re-verified and pinned: malformed build_report inputs (TypeError taxonomy, existing + new pins), error-stage digest DETERMINISM across runs (new pin: identical digests/evidence hash for the same failing input), symlinked parent paths (existing round-2 pins confirmed present), --stdout contract (existing pins confirmed present), TOCTOU (the open-once/O_NOFOLLOW/atomic-write posture documented honestly in the round-8 bullet; the post-read TOCTOU for the caller's own path use is M1-deferred and now stated) | round-8 suite, `NOW.md` |

## Next step

The Session 5 round-8 consolidated review fixes have landed (this
branch). The honestly-deferred trust gaps remain for M1, unchanged:
genuine execution attestation (Gate executes no tools, so
`--require-static` enforces PRESENCE — absence is needs_human, pinned
by test — while verifying that a caller-supplied output was produced
against THIS diff stays the M1 attestation deferral) and report
signing (both digests are unkeyed integrity digests, not signatures).
The genuine line-matching limits of the weakening/suppression
inventories are documented in `diff_guard`'s module docstring
(variable aliasing is not line-detectable; AST-based detection is an
M1 architecture change); the ordinary spellings — including the
round-8 alias surface — all block now.

Separately reported (owner-account and future-architecture items,
NOT claimed fixed): the upstream PR body is owned by the coordinator
account and remains stale until the coordinator updates it (the
exact current replacement evidence text is above; the agent never
writes it); the branch history carries duplicate-message commits
from earlier push-transport retries and the coordinator's own
relaunch commits (owner-owned history hygiene); the repository
carries no LICENSE file (the license choice and its classifier are
an owner decision); and the M1 architecture items (static-tool
execution and provenance, keyed/signed digests, AST-based marker
detection, a gate.yaml config schema) are future scope. The agent
never rewrites history, never ours-merges, never merges upstream,
and never merges its own PRs; the owner decides.
