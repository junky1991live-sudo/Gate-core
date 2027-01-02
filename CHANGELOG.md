# Changelog

All notable changes to Gate are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/) with one section per
session; the project remains at version 0.1.0 during M0 (no releases
are published yet — the upstream owner decides when to tag).

## [Session 5, round 15] — 2027-01-02 (M0: consolidated review hardening, review notes NEW B1 IMPORTS R1 DOCS R4)

The thirteenth consolidated review round on Session 5, fixed tests-first
per item in the review's order (reproduction RED against the round-15
review head `ca5a398f4bbda195144560b2688515f4d5bba6e6`, the baseline
replayed literally there: 1877 passed 1 skipped on both Pythons; literal
RED/GREEN counts in NOW.md's round-15 disposition table). Every note
the coordinator pasted was processed — none deferred, none dropped.

### Fixed

- The NOW.md suite-size live pin (NEW): the round-14 docs pin compared
  the stated count against the LIVE pytest collection — green exactly
  once at the round-14 head, broken by the very next PR adding or
  removing a test. The comparison is removed (the figure is the
  round's measured record), and the guarantee a later PR stays green
  is itself a test: a scratch repo built from this tree, a `later-pr`
  branch adding one test, the merge executed, and the re-pointed pin
  green in the MERGED tree.
- The repo-style stub forms (B1): the header patterns accept the
  return annotation (`-> None`, `-> ...`) and one nesting level of
  parentheses in the parameter list; the multi-line signature walker
  assembles the header to its closing line; the stub-body reader
  accepts the docstring-only body (the round-14 "documented boundary"
  reversed — the real pytest collects the redefinition and runs
  nothing under it) and the real `'''` literal (the string defect);
  the dotted `__test__` switch accepts the `Class.method` receiver
  chain; and the one-line class stub accepts any name, with the
  candidacy decided in code and the stub's own header no longer
  proving the stub. Block where the disabled test (or the class and
  the method) is visible, needs_human where undeterminable, ordinary
  code never hard-blocked.
- The framework imports (IMPORTS): an imported `Test*`-prefixed name
  signals only when the same-name class is in the diff —
  `from unittest import TestCase`, `from django.test import
  TestCase` and `from fastapi.testclient import TestClient` are
  ordinary imports, and a class stub whose bases are explicit and not
  unittest-like (an Exception) is an ordinary class definition that
  signals only as a same-name redefinition.
- The module-function local (R1): the enclosing-class walk stops at
  ANY lower-indent def header — the class scope ends at the
  unindented def, so a local test-named rebind inside a module
  function after the class is needs_human, never a hard block.
- The silent stand-downs (R4): the round-12 figure pairing and the
  round-8 reachability proof report SKIPPED with the reason named
  where their history objects are absent — never a passed check that
  verified nothing.
- Docs (DOCS): the false current-tense statements corrected on every
  surface; NOW.md states the suite count as a record (no
  live-collection claim anywhere current-tense); REVIEW_REQUEST is
  the round-15 brief; README and this changelog carry the round-15
  record.
- The simulated-merge proof's hermeticity (the coordinator's
  verification follow-up, a second follow-up commit): the test's
  `git merge --no-ff` leaned on an ambient git identity the CI runner
  does not carry — 1962 passed 1 skipped only WITH an ambient
  identity, and without it the merge exited 128 (committer identity
  unknown). The merge invocation now carries the same
  `-c user.name=t -c user.email=t@t` identity the test's own commit
  steps already carry — no assertion touched, the same `--no-ff`
  merge; the full suite runs green on both Pythons under a fully
  hermetic environment (no identity environment variables, the
  global and system git configs redirected away), the same 1962
  passed 1 skipped.

### Changed

- The same-round signature sweep (a follow-up commit on the round-15
  delivery head): every review-tool name and signature removed from
  the tree, replaced with neutral review wording throughout code,
  comments, docs and tests; the execution-limits test module renamed
  (`test_execution_limits_review_fixes.py`, its references with it);
  the stage-config digest literal moved with the policy-table retune
  (the same-commit convention, disclosed in the round-15 self-gating
  section of NOW.md).

### Removed

- The assistant-specific pointer files at the repository root and
  under `.github` (each only pointed at AGENTS.md, which remains) and
  their `policy` watch-list entries in the Diff Guard, plus the three
  parametrize pins that classified those basenames — no coverage lost:
  the names no longer exist to classify (the suite re-measured: 1963
  collected, 1962 passed, 1 skipped, on both Pythons).

## [Session 5, round 14] — 2027-01-01 (M0: consolidated review hardening, review notes B1 B2 N3 R1 I2 R4 DOCS REPORT CLONE)

The twelfth consolidated review round on Session 5, fixed tests-first
per item in the review's order (reproduction RED against the round-14
review head `8062dae4a321e74de9bd948411b7c499ccd89a36`, the baseline
replayed literally there: 1753 tests green on both Pythons; literal
RED/GREEN counts in NOW.md's round-14 disposition table). Every note
the coordinator pasted was processed — none deferred, none dropped.

### Fixed

- Silent test-disabling forms (B1): the detector now parses the line
  before it searches it, so the two-line stub `def`/`class` bodies
  (the docstring-plus-pass and ellipsis spellings, the real
  `ruff format` output included), the non-`Test*` unittest-class
  rebind/del/stub/attribute forms, the plain `import test_refund`,
  the plain and parenthesised from-imports (single-line, comma lists
  and the multi-line parenthesised spelling), the `__test__` falsy
  spellings behind any test-like receiver, the setattr forms and the
  tuple unpacking all signal — block where the disabled test (or the
  class AND the method) is visible in the hunk, needs_human where it
  is not, ordinary code never hard-blocked.
- Ordinary-code false signals (R1): a comment (pure or trailing), a
  keyword argument in a call or a signature, and a subscript write or
  delete (`del env[test_key]`) never become candidates — clean; and
  the provability check is class-scoped, so a local test-named rebind
  in another class than the visible method is needs_human, never a
  block.
- Suffixed gitleaks directives (B2): the directive is matched as the
  SUBSTRING the real tool matches — `gitleaks:allowed`,
  `gitleaks:allowlist`, `gitleaks:allow_test` and `gitleaks:allow2`
  silence a real finding in the tool and now need a human (a visible
  GATE-DG-010 finding plus a soft event); prose without the substring
  stays clean.
- Hunk-gap scope resolution (N3): the enclosing-class walk stops at a
  hunk gap — a same-named method added to a class whose header sits in
  the gap is needs_human, never the false block; a contiguous
  same-class shadow still blocks.
- Probe-exact discovery values (I2): `python_functions = test_probe`
  and `python_classes = TestProbe` fire GATE-DG-009 themselves (the
  real pytest collects nothing under them — verified); the default
  prefix, conventional glob and widening spellings stay clean.
- Honest skip reporting (R4): the standing-down byte-figure checks and
  the ancestry premise report SKIPPED with the reason named — never a
  silent pass; a corrupted recorded figure is no longer reported as a
  verified pass where its anchor is absent.
- Depth-1 clones (Info): the five history tests that failed a
  `git clone --depth 1` now stand down with explicit skips (CI is a
  full fetch and unaffected).
- The tracked report file (REPORT): `gate-report.json` is removed from
  the index and gitignored — a local run at the CLI default output
  path can never overwrite tracked state; guarded by test.

### Changed

- Docs (DOCS): the README's exit-code paragraph states the
  mirror-the-verdict refusal contract (a refused BLOCK write still
  exits 1) instead of the blanket exit-2 claim; the "fifteen forms"
  coverage claim is replaced by the round-14 form set; the
  "never false-blocked" absolute is corrected to the tested tier
  wording; the stale suite count is re-measured; REVIEW_REQUEST is
  the round-14 brief.
- Pins aligned in-commit (the standing convention): the round-13
  probe-exact pin is reversed with the retune; the round-10 shadow
  pins take the round-14 stub tier; the round-11/12/13 stand-down
  patterns become explicit skips; the Diff Guard config digest literal
  moves with the rule retune.


## [Session 5, round 12] — 2027-01-01 (M0: consolidated review hardening, review notes B1 B2 M1 I2 L7 I7 I8 N1 N2 N3 N4)

The eleventh consolidated review round on Session 5, fixed
tests-first per item in the review's order (reproduction RED against
the round-12 review head
`9bd1e38469141d5d8feaf2b3b945d5998d16b824`, the baseline replayed
literally there: 1596 tests green, coverage 94.01%; literal RED/GREEN
counts in NOW.md's round-12 disposition table). Every note the
coordinator pasted was processed — none deferred, none dropped; M1 and
N2 were treated as one design requirement with two dispositions.

### Fixed

- Test-removal evasions (B1): a rebind of a collected test name
  (`= None`, `= stub`, `= lambda: None`), a `del` of the name, and a
  later `class Test…: pass` redefinition all fail closed with
  GATE-DG-009; a structured or call right-hand side stays clean (data
  fixtures and test factories are not rebinds).
- Dash/HTML-comment gitleaks suppressions (B2): the double-dash
  comment prefix and the HTML comment opener carrying the allow
  directive are visible GATE-DG-010 findings with soft events —
  needs_human, never a silent pass.
- Oversized report targets (M1+N2): an over-cap (>8 MiB) REGULAR
  report target is refused at the write point
  (`_OversizedReportTargetError`, needs_human, exit 2, the cap named,
  the previous file byte-intact) — never a silent replace, proven
  under concurrency; a large report itself lands and reloads
  correctly; any over-cap regular target is refused (fail-closed
  over-coverage, documented).
- Discovery-pattern matching (I2): a pytest discovery pattern keeps
  the standard naming only when the canonical probe actually MATCHES
  it (fnmatchcase) — an exact name or a constrained glob collecting
  nothing is a named narrowing, while the standard and widening
  spellings stay clean; the probes are bound into the stage-config
  digest.
- The round-11 success claim (L7), the delivered commit structure
  (I7) and the bandit claims (I8) corrected or verified by literal
  replay on every surface, with a new automated bandit pin binding
  the claim to the suite.
- Squash-merge fragility (N1): the docs tests (the round-8
  reachability proof, the round-11 byte figure) gate their
  git-dependent half on the session history being the checkout's own
  — on the branch the enforcement is unchanged; after the squash
  merge to main the checks hold as prose assertions, never
  unresolvable git errors; the round-12 figure anchors at the merge
  base with main (squash-stable, live-checkable on both surfaces).
  Round-13 correction, disclosed: that anchor (`a16106c…`) was the
  FORK's own merge commit — official main never had it; the true
  merge base with official main is `1680004…`, and the figures are
  restated as historical pairings (measured head ↔ stated bytes),
  never live-tree comparisons.
- Class-scoped shadows (N3): a same-named method added to a DIFFERENT
  class no longer false-blocks; a same-class redefinition, a
  module-level shadow and a header-invisible shadow (fail closed)
  signal exactly as before.
- Report lock timeout (N4): the exclusive report-directory flock is
  acquired under a bounded deadline (polling LOCK_NB, 10s default) —
  a held lock refuses the write (needs_human, the directory and the
  timeout named) instead of hanging forever.

## [Session 5, round 13] — 2027-01-01 (M0: consolidated review hardening, review notes N1 R1 B2 B1 N3 L3 R2 I2 R3 R4 DOCS)

The round-13 review at the head `5c23131…` (PR #8), every note
reproduced RED-first and fixed, none deferred (the full disposition
table with every RED/GREEN literal is in NOW.md):

- Squash proof on the OFFICIAL repository (N1): the round-12 anchors
  were the fork's own merge commit — an object official main never
  had; every anchor is now the official merge base `1680004…`, the
  branch-surface halves are gated, and the byte figures are
  historical pairings verified between immutable objects. The suite
  holds in a plain clone of the squash-merged official main (the
  reproduced 4 failed/1643 is fixed) and after a later src change
  (the reproduced live-tree figure break is fixed); both surfaces are
  replayed inside the round-13 suite.
- Tiered rebind/del detection (R1+B1): a disabling shape blocks
  exactly when the disabled test's definition is visible in the hunk
  at the same scope level; otherwise it fails closed as needs_human
  (medium finding, soft event) — ordinary test-named code (the R1
  six) is never false-blocked, and all fifteen B1 forms signal. The
  right-hand side never decides the tier.
- The gitleaks allow directive matches ANYWHERE on an added line
  (B2) — after prose, behind any prefix, inside a string — needs_human.
- Class-scope comparison (N3): every class header resolves the scope
  (unittest classes not named `Test*` included); an undeterminable
  scope needs a human rather than blocking; same-class comparisons
  still block.
- A refused over-cap report write mirrors the verdict (L3): block
  exits 1, pass stays needs_human 2, the previous file byte-intact
  and the stderr says so; the until-moved contract is documented
  (R3).
- Pytest's real discovery semantics (R2+I2): python_classes and
  python_functions are prefix-or-glob (a bare `test_`/`Test` keeps
  the suite collected — verified against the real pytest);
  python_files keeps the glob-only rule and `test_nothing.py` still
  triggers GATE-DG-009 itself on every configuration surface.
- Skipped checks reported honestly (R4): gitleaks is not executed
  locally (no binary, no token; it runs in official CI) — stated
  explicitly, never claimed as passed. The docs sweep replaced the
  stale brief and corrected every wrong squash claim (DOCS).

## [Session 5, round 11] — 2026-12-31 (M0: consolidated review hardening, review notes L1-L9 + I1-I8)

The tenth consolidated review round on Session 5, fixed tests-first
per item in the review's order (reproduction RED against the round-11
starting tree, identical to the round-10 final state, 1542 tests
green at the baseline; literal RED/GREEN counts in NOW.md's round-11
disposition table). Every L1-L9 and I1-I8 note the coordinator
supplied was processed; no item was silently dropped.

### Fixed

- Spaced-directory renames: a pure rename whose path embeds the
  plain-header separator ` b/` now resolves from the rename from/to
  extended headers when the pair reconstructs the header
  byte-for-byte, so a legitimate real-git diff is gated; every other
  multi-candidate shape keeps the fail-closed ambiguity error.
- Fingerprint collisions: two DISTINCT findings sharing a fingerprint
  raise a `fingerprint_collision` event (never a mislabelled
  `duplicate_finding` that invites a consumer to drop one), while
  content-identical copies keep the duplicate label — in both the
  Diff Guard and the static analysis adapter; both kinds keep every
  finding and are soft.
- Refused-write exit code: a write refused under a REUSED run id (two
  runs in one UTC second) still mirrors a BLOCK verdict — exit 1 —
  while a refused PASS stays needs_human (2): its report never
  landed, so nothing may claim it passed.
- Gutting-rename anchors: removed-line findings carry the OLD path
  with the old-file line (side-consistent); added-line weakening in a
  renamed file keeps anchoring the new path.
- Discovery-pattern narrowing: the pytest `python_files` /
  `python_classes` / `python_functions` keys join the GATE-DG-009
  config-surface rule — a value excluding the standard test naming
  is a named narrowing, value-side and fail-closed; the narrowing key
  patterns are bound into the stage-config digest.
- Oversized-diff diagnostic: the GATE-DG-007 finding names the
  threshold, the counting method (raw bytes of the whole unified
  diff text) and the exclusions (none — generated or vendored content
  included).
- CI lockfile pin: every job installs with `uv sync --locked`; a
  stale or drifted `uv.lock` fails the job loudly instead of silently
  re-resolving.

### Added

- `--stdout` ends with the report's bound `evidence_digest` line:
  the printed verdict is pinnable to its evidence without reading the
  report file, identical across clocks, surviving a refused write.

### Documentation

- The README status and usage walls restructured into readable
  sections (every fact preserved; structure tests pin the shape).
- NOW.md editing-script remnants removed (spliced line, stray fence,
  duplicated paragraph) with structure tests.
- Every replayable evidence count re-executed in fresh worktrees and
  matched; the self-gate figures re-measured with a live
  anti-staleness check.
- The no-secret-content-scan boundary disclosed on every surface
  (Gate classifies secret-like PATHS, never file CONTENT — pinned).
- The unkeyed-digest trust model verified honest on every surface and
  pinned against overclaims.
- The B105 comment corrected to the verified bandit behaviour, pinned
  by test.
- REVIEW_REQUEST.md replaced with the current round-11 brief.

## [Session 5, round 10] — 2026-12-31 (M0: consolidated review hardening, review notes B1-B3 + M1-M2)

The ninth consolidated review round on Session 5, fixed tests-first
per category in the review's order (reproduction RED against the
pushed round-9 final head
`a74ab1df51a7d2dffd663bce993e81765dc6f1f6`, 1518 tests green at the
baseline; literal RED/GREEN counts in NOW.md's round-10 disposition
table). The review's L1-L9 and I1-I8 note texts were not available
in this session; nothing is claimed for them.

### Fixed

- Shadowing an existing test: an added `def` re-using the name of a
  test the same hunk's context still shows (Python keeps the last
  definition, so the failing test never runs again) emits GATE-DG-009
  anchored to the shadowing definition's real file line and naming
  the shadowed original; the real CLI blocks. A differently-indented
  def (another scope) is not shadowing; an original outside the hunk
  context is invisible to a diff-only gate — documented and pinned.
- Slash-comment gitleaks suppressions: gitleaks matches its allow
  directive line-wise regardless of comment syntax, so the
  double-slash and block-comment spellings suppressed secrets in
  this repository's own CI while Gate's hash-anchored GATE-DG-010
  marker saw nothing. Both spellings are now visible findings with
  soft events (needs_human); an ordinary slash comment and the
  tool's name without the directive stay clean.
- Report-target read discipline: the duplicate-run-id read at the
  write point is bounded, non-blocking and regular-only — a FIFO
  target no longer hangs the run, an endless device (the /dev/zero
  case) no longer grows the read into a MemoryError, and a
  /dev/stdout symlink no longer feeds the process's own stdout
  pipe; the real CLI over a FIFO target is the controlled exit 2.
- run_id atomicity under concurrency: the same-run-id refusal and
  the report write are one serialized step (an exclusive flock on
  the target's parent directory), so two same-second racing runs
  leave exactly one report — the loser is refused naming the run id —
  instead of silently replacing the winner.
- Non-marker GATE-DG-009 findings (an empty parametrize list, a
  within-added duplicate `def test_*`) anchor the offending content's
  real file line instead of the line-1 file anchor.

## [Session 5, round 9] — 2026-12-31 (M0: consolidated review hardening, review notes 1-6 + review notes 7-8)

The eighth consolidated review round on Session 5, fixed tests-first
per category in the review's exact order (reproduction RED against
the pushed round-8 head `41d52ee9a150df68a813728ebbd938f20f5d5118`,
1473 tests green at the baseline; literal RED/GREEN counts in
NOW.md's round-9 disposition table).

### Fixed

- Verdict-evidence binding: `build_report` verifies the caller's
  bound evidence digest over the SNAPSHOT the report carries, so a
  flip-flopping findings mapping can no longer have the binding
  verify evidence the report never carried.
- Report fingerprints: per-occurrence marker fingerprints are unique
  (`rule:path:line:span-start`), and a genuine fingerprint collision
  keeps both findings and emits a soft `duplicate_finding` event
  (needs_human) — a collision is never a silent finding loss.
- Test disabling: a disabled test fails closed even in a brand-new,
  copied-in or renamed-in test file (six disabling spellings block
  through the real CLI); an added test file without a disabling
  marker stays clean.
- Suppression comments: the `# gitleaks:allow`, `# pytype:`,
  `# ty: ignore` and `# shellcheck disable=` families are visible
  GATE-DG-010 findings with soft events (gitleaks runs in this
  repository's own CI).
- `.pytest.toml` DG-009: the collection rule covers the pytest
  configuration surfaces pytest 9.2 reads — `testpaths` dropping the
  tests tree, `norecursedirs` excluding tests, `collect_ignore`
  presence, and `--deselect` in addopts — with the honest
  `testpaths = ["tests"]` spelling clean.
- Spaced filenames: real-git diffs for paths containing ` b/` and
  binary ` and ` names parse through the unique equal-split
  candidate; genuine ambiguity still fails closed.
- run_id uniqueness: a report target that already carries the SAME
  run id (two runs in the same UTC second) is a refused write —
  controlled exit 2, previous report intact.
- DG-009 diagnostics report the offending content's real file line
  (markers, narrowing keys, first removed lines), not the added-line
  ordinal placeholder.

## [Session 5] — 2026-12-24 (M0: CLI + report, review rounds 1-7)

Sessions 1-4 (contracts, Diff Guard, the static-analysis adapter, the
verdict engine) landed earlier on this branch; Session 5 adds the CLI
and the run report, then seven consolidated cross-model/owner review
rounds of hardening. Each round was fixed tests-first (RED counts
recorded verbatim in NOW.md and the session's final report) with the
five gates (pytest, ruff check, ruff format, pyright strict, bandit)
kept green throughout.

### Added

- CLI (`gate`): `--diff`, `--static tool=path`, `--report`,
  `--stdout`, `--require-static`, `--tool-version`,
  `--tool-exit-code`, `--repo-root`; injected clock (naive clocks
  rejected, normalised to UTC once), bounded evidence reads,
  `O_NOFOLLOW` component walks, per-stage real UTC timestamps,
  contained errors (exit 2, never a traceback).
- Run report: frozen `RunReport` (schema `gate-report/3`), the
  deterministic compact JSON serialisation (`report_json`,
  `dump_report` with atomic `0o600` writes), lossless strict reload
  with duplicate-JSON-key rejection, verdict re-render binding, and
  the two-digest integrity split — the timestamp-free
  `evidence_digest` plus the `run_binding_digest` binding the run id
  and stage timing.
- Diff Guard rule inventory: protected-path, binary, oversized and
  whole-diff signals; the suppression families (noqa, nosec, type,
  mypy, pyright, ruff, flake8, pylint, pragma, `fmt: off`/`fmt: skip`,
  isort, yapf) as soft events; the test-weakening inventory
  (pytestmark in every container/annotation/augmentation, multiline
  container items, the aliased mark import surface, bare and camelCase
  disabling decorators, `@unittest.expectedFailure` and its aliases,
  `self.skipTest`, qualified `SkipTest` raises, request-hook marker
  injections, `getattr` fetches of disabling names, `__test__ = False`,
  collection clearing, early returns, `os._exit`, empty parametrize);
  assertion-removal visibility; test-evidence surfaces (`.test.js`,
  snapshots, goldens, `tests/helpers.py`); `addopts` collection
  narrowing.
- CI: Python 3.11 and 3.12 matrix with a coverage threshold
  (`--cov-fail-under=90`, measured 94%); gitleaks history scan;
  lint/type/security jobs on exact dev pins.
- Repo surfaces: README badges, the no-`gate.yaml` configuration note,
  pyproject classifiers and keywords, this changelog, and the
  repo-local mutation-sensitivity tests for the gate's own rules.

### Changed (round 8)

- CI citation fix: the PR-body evidence head names the pushed branch
  head (reachable in a fresh clone), not the agent's local history;
  the local-history masking that hid the fault is documented, and
  fresh-clone verification is the stated standard.

- The disabling-marker inventory tracks aliases: a disabling mark
  referenced through any dotted chain (`pytestmark = m.skip`,
  `d = m.skip`, the inline `@getattr(pytest, 'mark').skip`) blocks,
  while importing or binding the mark object stays clean; the
  disabling names are exact (`skip`, `skipIf`, `skipUnless`,
  `skipif`, `xfail`, `expectedFailure`), so skip-prefixed legitimate
  names are not flagged; `pytest.param(marks=…)` and string-form hook
  injections block; the marker emission is per occurrence (two marks
  on one line — two findings).
- The isort/yapf suppression families match disabling directives only
  (`# isort:on`, `# isort:split`, `#yapf:enable` raise nothing).
- `RunReport.model_json_schema(mode='serialization')` returns the
  full schema again (an `Any` serializer return annotation had
  collapsed it to `{}`); the wrap serializer keeps its tamper refusal.
- `py.typed` ships in the wheel (PEP 561), backing the
  `Typing :: Typed` classifier.

### Changed

- The verdict's evidence digest is timestamp-free (identical evidence
  at different wall-clock times yields the identical digest and
  verdict); the wall-clock surface is pinned separately by
  `run_binding_digest`.
- Every serialisation path re-verifies the report (`report_json`,
  `model_dump`, `model_dump_json`, `TypeAdapter`, `pydantic_core.to_json`,
  `dict()`, parent-model serialisation); `model_copy` verifies its base
  first and refuses a tampered report instead of re-blessing it.
- The report schema is `gate-report/3`; legacy `/2` documents are
  rejected with a clear error naming the change and the rebuild path
  (no in-place migration — a missing binding is indistinguishable from
  a truncated document).
- Legitimate pytest mark use (`from pytest import mark` +
  `@mark.parametrize`, `mark = pytest.mark`) no longer signals; only
  disabling spellings do (the round-6 over-blocking removed by
  round-7).

### Security / trust boundaries (unchanged, honestly documented)

- Caller tool attestations remain claims, not proof of execution
  (execution attestation is M1 scope).
- Both report digests remain unkeyed integrity digests, not signatures
  (signing is M1 scope).

[Session 5]: https://github.com/junky1991live-sudo/Gate-core/compare/main...mememamaly-oss:Gate-core:feat/session-5-cli-report
