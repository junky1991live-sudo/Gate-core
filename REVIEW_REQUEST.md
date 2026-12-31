# REVIEW_REQUEST.md — independent review before merge

Gate's rule: nothing enters the upstream repository without
(a) executed tests shown verbatim, (b) green CI, and (c) a review by a
model DIFFERENT from the one that wrote the code. This file is the
review brief for M0 Session 5 round-11 (the Claude L1-L9 + I1-I8 fix
round on `feat/session-5-cli-report`, based on the pushed round-10
base `a74ab1df51a7d2dffd663bce993e81765dc6f1f6` — the squashed
round-10 delivery `fc1f7f91534af3e13b6a4a846be811fdad83cbd8` whose
tree is identical to the round-10 final head, verified before any
change).

## Scope under review

The full M0 codebase on this branch — Sessions 1-5 plus the round-2
through round-11 consolidated review hardening. The round-11 changes
(the full finding → fix mapping with every RED/GREEN literal is the
"Round-11 disposition table" in NOW.md):

- `src/gate_core/diff_guard.py` — a real-git pure rename in a spaced
  directory resolves from the rename from/to extended headers when the
  pair reconstructs the plain header byte-for-byte (ambiguity still
  fails closed); distinct findings colliding on a fingerprint raise
  `fingerprint_collision` while content-identical copies keep
  `duplicate_finding` (both soft, both findings kept, never a pass);
  removed-line findings on a gutting rename anchor the OLD path with
  the old-file line; the pytest discovery-pattern keys
  (`python_files`/`python_classes`/`python_functions`) join the
  DG-009 config-surface narrowing (value-side, fail-closed); the
  oversized-diff diagnostic names the threshold, the counting method
  and the exclusions; the no-secret-content-scan boundary is stated
  next to the secret rules; the narrowing KEY patterns are bound into
  the stage-config digest.
- `src/gate_core/static_analysis.py` — the same L2 collision/duplicate
  split as Diff Guard (distinct entries sharing a fingerprint raise
  `fingerprint_collision`, genuine duplicates keep
  `duplicate_finding`).
- `src/gate_core/cli.py` — a refused same-second write still mirrors a
  BLOCK verdict (exit 1; a refused PASS stays needs_human 2); `--stdout`
  ends with the report's bound `evidence_digest` line; the B105
  comment states only the verified bandit behaviour.
- `.github/workflows/ci.yml` — every job installs with
  `uv sync --locked`.
- Docs — the README status/usage walls restructured (every fact
  preserved, structure tests pin the shape); NOW.md's editing-script
  remnants removed with structure tests; every replayable evidence
  count re-executed in fresh worktrees; the self-gate figures
  re-measured with a live anti-staleness check; the no-secret-content
  and unkeyed-digest disclosures on every surface.
- `tests/` — 1596 tests, including the 54-test round-11 suite written
  RED-first item by item in the review's order.

## How to reproduce the evidence

```bash
git clone https://github.com/mememamaly-oss/Gate-core
cd Gate-core
git checkout feat/session-5-cli-report
uv sync --locked
uv run pytest
uv run pytest --cov=src/gate_core --cov-fail-under=90
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run bandit -r src
uv run --python 3.11 pytest   # the matrix floor is executed, not assumed
```

Expected (as executed locally before this review request, on the exact
dev pins in `pyproject.toml`): **1596 tests pass** on CPython 3.12,
coverage above the enforced threshold (90) at the measured level
recorded in NOW.md's round-11 table, ruff check clean, ruff format
clean, pyright strict **0 errors**, bandit **0 issues**. If you get
anything else, the verdict is FAIL. Reviewers who cannot execute the
suite should say so explicitly (an execution-limits-only review is
acceptable — claiming counts you did not execute is not).

Verification standard (the round-8 CI correction, standing): the
counts above are claimed for a FRESH clone only. Every head cited in
the repo docs must be reachable from the pushed branch refs in that
fresh clone; a commit that exists only in a local or bundle history is
never evidence.

## Checklist

1. L1: build a real-git rename of a file whose directory path
   contains spaces (e.g. `git mv "dir b/x.py" "renamed dir b/x.py"`),
   gate the `git diff` output, and verify it PARSES and is gated; then
   the ambiguous shapes (a multi-candidate header whose extended
   headers do NOT reconstruct it) must still fail closed.
2. L2: two distinct findings sharing a fingerprint (different line or
   message) must raise `fingerprint_collision` — not
   `duplicate_finding` — and both findings are kept; identical copies
   keep the duplicate label; same for the static adapter.
3. L3: run 1 lands pass; run 2 in the SAME UTC second with a blocking
   diff must exit 1 (the block mirrors through the refusal) while the
   landed report stays byte-identical; a refused passing run exits 2.
4. L4: a gutting rename's removed-line finding carries the OLD path
   with the old-file line; a marker added inside the renamed file
   still anchors the new path.
5. L5/L6/L7/L8/L9: the README prose is structured (no wall), NOW.md
   has no spliced line/stray fence/duplicated paragraph, the replayed
   counts match, the self-gate figure recomputes live, and this file
   is the current (round-11) brief.
6. I1: `--stdout` ends with `gate: evidence_digest=sha256:…` equal to
   the written report's `evidence_digest`.
7. I2: `python_files = ["check_*.py"]` in an added pytest config
   surface yields GATE-DG-009 naming python_files; the standard and
   widening spellings stay clean.
8. I3/I4: the no-secret-content-scan boundary is stated in README,
   NOW.md and the diff_guard docstring; no doc claims the unkeyed
   digests authenticate.
9. I5: an over-cap diff's GATE-DG-007 message names the threshold, the
   counting method and the exclusions.
10. I6: every CI job's install is `uv sync --locked`; `uv lock
    --check` passes.
11. I7/I8: the branch history is one commit per review item with its
    RED/GREEN literals; the B105 comment matches the pinned bandit
    behaviour.
12. Honesty of the trust boundaries: caller attestations remain
    CLAIMS (M1); both digests remain unkeyed integrity digests (M1);
    Gate never scans file content for secrets. Flag any doc that
    claims otherwise.
13. Hygiene: ruff and pyright strict clean; minimal diff; no dead
    code; no stray artifacts; no weakened or deleted tests (the six
    re-pointed pins each carry the justification in the test body).

## Verdict format (reply with exactly this structure)

- VERDICT: PASS or FAIL
- FINDINGS: numbered list (file:line, severity, explanation)
- TESTS-RUN: paste the literal pytest summary line you got (or state
  explicitly that you did not execute tests)
- REVIEWER-MODEL: name and version of the reviewing model
