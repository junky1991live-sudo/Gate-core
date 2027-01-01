# Gate-core

[![CI](https://github.com/junky1991live-sudo/Gate-core/actions/workflows/ci.yml/badge.svg)](https://github.com/junky1991live-sudo/Gate-core/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11_%7C_3.12-blue)](https://github.com/junky1991live-sudo/Gate-core)
[![Ruff](https://img.shields.io/badge/ruff-0.17.7-261230?logo=ruff&logoColor=white)](https://docs.astral.sh/ruff/)
[![Pyright](https://img.shields.io/badge/pyright-strict_0_errors-blueviolet)](https://microsoft.github.io/pyright/)
[![Bandit](https://img.shields.io/badge/bandit-0_issues-brightgreen)](https://bandit.readthedocs.io/)
[![Coverage](https://img.shields.io/badge/coverage-94%25_(threshold_90%25)-success)](https://github.com/junky1991live-sudo/Gate-core/actions/workflows/ci.yml)

Gate is a verification gate that checks work produced by AI coding agents and
blocks it from merging unless the evidence passes.

## Status

M0 is in progress. Sessions 1-4.1 landed; Session 5 (CLI + report) is open in
PR #8 and not yet merged. The branch carries the contracts, Diff Guard, the
static analysis adapter, the verdict engine, and the CLI + report, hardened
by the round-2 through round-15 consolidated cross-model reviews (the
round-11 delivery head was 1595-passing until its ci follow-up — the round-12
L7 correction, replayed literally; every finding-to-fix mapping is a
disposition table in NOW.md).

Highlights of the review hardening, by round:

- Round 12 — the rebind/del/class-redefinition test-removal evasions
  fail closed; the dash/HTML-comment gitleaks suppressions are
  visible; an oversized report target fails closed, never a silent
  replace (the concurrency proof); a discovery pattern matching no
  canonical test name narrows; the round-11 success claim and commit
  structure corrected by literal replay; the bandit claims verified
  literally and pinned; the docs tests survive the squash merge to
  main; a same-named method in a different class no longer
  false-blocks; the report lock times out instead of hanging.
- Round 13 — the squash proofs anchor at the official merge base
  (green in a clone of official main after the squash and after a
  later src change); the test-disabling rebind/del evasions are
  tiered by visibility; the gitleaks allow directive matches anywhere
  on an added line; an undeterminable class scope needs a human; a
  refused over-cap write mirrors the verdict; pytest's real
  prefix-or-glob discovery semantics; skipped checks reported as
  skipped.
- Round 14 — every reproduced silent test-disabling form signals (the
  two-line stub bodies the formatter produces, the non-`Test*`
  unittest-class rebind/del/stub, the plain and parenthesised
  `test_*` imports, the `__test__` falsy spellings, the setattr forms
  and the tuple unpacking): parsed line-first, block where the
  disabled test is visible, needs_human where undeterminable — while
  ordinary code (a comment, a keyword argument, a subscript write)
  never blocks and never signals; the `gitleaks:allow` directive is
  matched as a substring, so the suffixed spellings that silence the
  real tool need a human too; a class header hidden in a hunk gap no
  longer resolves a scope (needs_human, never a block); the
  probe-exact discovery spellings (`python_functions = test_probe`)
  fire — they collect nothing; the standing-down history checks
  report SKIPPED, never passed, and a depth-1 clone runs green with
  the skips visible; the CLI's default report path is untracked
  (a local run never dirties tracked state).
- Round 15 — every reproduced form signals: the repo-style annotated
  stubs (`def test_refund() -> None: pass` and its two-line spelling,
  the `-> ...` annotation), the docstring-only bodies (the round-14
  "clean boundary" reversed — the real pytest runs nothing under them),
  the `'''` docstring spelling, the multi-line signature and the
  parenthesised defaults, the `Class.method.__test__ = False` switch
  and the one-line non-`Test*` unittest class stub all join the
  covered set (the formatter's two-line output covered with them);
  an imported `Test*` name signals only when the same-name class is
  in the diff — the framework imports (`from unittest import
  TestCase`, `from django.test import TestCase`, `from
  fastapi.testclient import TestClient`) and the ordinary
  Exception-based classes stay clean; the class scope ends at the
  unindented def, so a local test-named rebind inside a module
  function never hard-blocks; the NOW.md suite size is a stated
  record, never a live-collection pin — a later PR adding a test
  stays green after the merge (proven by the simulated-merge pin);
  every stand-down is an explicit skip (the round-12 figure pairing
  and the round-8 reachability proof report SKIPPED where their
  history is absent, never a passed that verified nothing).
- Round 11 — a real-git pure rename in a spaced directory parses;
  distinct fingerprint collisions are named, never mislabelled
  duplicates; a refused same-second write still mirrors a BLOCK
  verdict; gutting-rename removals anchor the old side; `--stdout`
  ends with the bound evidence digest; the pytest discovery-pattern
  keys join the DG-009 narrowing; the oversized-diff diagnostic names
  threshold, method and exclusions; CI installs with the committed
  lockfile; the no-secret-content-scan boundary is disclosed on every
  surface; the README walls are restructured and every replayable
  evidence count re-verified.
- Round 10 — shadowing an existing failing test fails closed; the
  slash-comment gitleaks suppressions are visible; the report-target
  read is bounded and non-hanging; the same-run-id check is atomic
  with the write; the non-marker DG-009 findings anchor the real line.
- Round 9 — the report's bound evidence digest verifies the snapshot the
  report actually carries; Diff Guard fingerprint collisions are surfaced as
  soft events; a disabled test fails closed even in a brand-new, copied-in
  or renamed-in test file; the `gitleaks`/`pytype`/`ty`/`shellcheck`
  suppression families are visible findings; DG-009 covers the pytest
  configuration surfaces (`testpaths`/`norecursedirs`/`collect_ignore`,
  `--deselect`) and reports the offending content's real file line; real-git
  spaced filenames (paths containing the plain-header separator ` b/`, and
  binary ` and ` names) parse while genuine ambiguity still fails closed; a
  reused run id at the report write point is refused.
- Round 8 — alias-tracked disabling detection (a disabling mark through any
  dotted chain blocks while legitimate alias use passes); `marks=` and
  string-form hook injections block; two marks on one line are both reported;
  the disabling names are exact so `@app.skip_auth_for_health` stays clean;
  re-enable comments are not suppressions; the full serialization JSON
  schema is restored; `py.typed` ships in the wheel.
- Rounds 2-7 — exact contract types with UTC-canonical timestamps, real
  pyright exit semantics, tool-config basenames with test-weakening and
  inline-suppression visibility, CLI tool attestations and `--repo-root`,
  report evidence-digest binding, the round-5 alias/marker surface, and the
  round-6/7 digest and serialisation hardening (see NOW.md's disposition
  tables for every note).

See NOW.md for the current state and the round-6 through round-12
disposition tables, and AGENTS.md for the rules.

## Honest trust boundaries (documented in code, deferred to M1)

- Caller tool attestations are claims, not proof of execution: Gate cannot
  verify that a supplied tool output was produced against the reviewed diff.
  `--require-static` enforces that static evidence is PRESENT; verifying its
  provenance is the M1 execution-attestation deferral.
- Gate never scans file CONTENT for secrets: the secret-like PATH rules
  (GATE-DG-004) classify file names and locations, but a literal access
  key added inside an ordinary source file raises no Gate finding. The
  secret-content scanner of record for this repository is the gitleaks
  action in its own CI; a content-scanning stage inside Gate is M1
  scope.
- The report's `evidence_digest` and `run_binding_digest` are unkeyed
  integrity digests, not signatures (see the "Evidence digest trust model"
  section in `gate_core.report` for exactly what they do and do not prove).
- The branch history carries duplicate-message push-retry commits
  (coordinator-owned hygiene).

The exact current evidence text lives in NOW.md.

## Configuration (no `gate.yaml` in M0)

There is no configuration file: M0 Gate is configured entirely through CLI
flags (`gate --help`), and no `gate.yaml` (or any other config file) exists
or is read. A configuration-file schema is M1 scope (see NOW.md's "What does
NOT exist yet" list) — until then the flags in the usage block are the whole
surface.

## Usage (M0, local only)

```bash
uv sync
uv run gate --diff changes.diff --static ruff=ruff.json --static bandit=bandit.json \
  --tool-version ruff=0.17.7 --tool-exit-code ruff=0 --repo-root /abs/repo \
  --report gate-report.json --stdout
```

### Exit codes

0 = pass, 1 = block, 2 = needs_human. Argument errors exit 2. A report
write that is refused (a duplicate run id, or an over-cap target the
reload cap cannot clear) mirrors the verdict the run already rendered
and printed: a blocked change still exits 1, a pass that never landed
stays 2. A report that cannot be written at all (for example an
unwritable path) exits 2.

### The run report

The JSON run report (schema `gate-report/3`) carries the full evidence: the
run's required-stage set, per-stage results, findings, integrity events, and
the verdict with its decision trace.

Integrity is a two-digest split:

- The verdict's `evidence_digest` is timestamp-free — identical evidence
  yields the identical digest and verdict regardless of the wall-clock time
  the run executed at.
- `run_binding_digest` pins the run id and every stage's `started`/`ended`
  (an edited run id or timestamp is refused).

The report reloads losslessly through `RunReport.model_validate_json` with
the verdict re-rendered from the report's own evidence and compared
(decision, trace, summary). Tampered JSON, a missing or empty digest,
duplicate JSON keys, an edited verdict, run id or timestamp, and legacy
`gate-report/2` documents (rejected clearly, with the rebuild path; there is
no in-place migration) are all refused — and every serialisation path
(`report_json`, `model_dump`, `model_dump_json`, `TypeAdapter` dumps,
`pydantic_core.to_json`, `dict()`, parent-model serialisation) re-verifies
before emitting, so in-memory tampering fails closed.

### Bounded, symlink-safe reads; atomic writes

Evidence reads are bounded and walk `O_NOFOLLOW` component-by-component;
symlinks, FIFOs and devices map to the stage's `error` outcome — never a
hidden pass. Diffs cap at Diff Guard's 512 KiB byte limit with the same
GATE-DG-007 signal; static-analysis output at 8 MiB.

The report write is atomic (temp + rename, mode `0o600`) and refuses empty
paths, `..`/NUL, FIFO or special-file targets (never replacing `/dev/null`),
and any path that would overwrite a `--diff`/`--static` input. A target that
already reloads as a current gate report carrying the SAME run id (two runs
in the same UTC second) is likewise refused — a controlled stop that leaves
the previous report intact, never a silent replace under a reused identity.

A regular target over the 8 MiB reload cap is also refused, whatever the run
id and whatever the verdict: Gate cannot read it, so it cannot prove it is
not a previously landed report, and such a file is never silently replaced —
every later write to that path is blocked until the file is moved aside or
the run writes to a different `--report` path (the refusal names the cap
and that remedy, and the exit code mirrors the verdict the run rendered:
block still exits 1, a refused pass stays needs-human 2).

With `--stdout` the decision and trace print before the report write (a
failed write no longer suppresses them).
