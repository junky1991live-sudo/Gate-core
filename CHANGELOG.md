# Changelog

All notable changes to Gate are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/) with one section per
session; the project remains at version 0.1.0 during M0 (no releases
are published yet — the upstream owner decides when to tag).

## [Session 5, round 10] — 2026-12-31 (M0: consolidated review hardening, Claude B1-B3 + M1-M2)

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

## [Session 5, round 9] — 2026-12-31 (M0: consolidated review hardening, Antigravity 1-6 + Claude 7-8)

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
