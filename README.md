# Gate-core

Gate is a verification gate that checks work produced by AI coding agents and blocks it from merging unless the evidence passes.

Status: M0 in progress. Sessions 1-5 landed (contracts, Diff Guard, static analysis adapter, verdict engine, CLI + report) plus the round-2 through round-5 consolidated cross-model review hardening; see NOW.md for the current state and AGENTS.md for the rules. Honest trust boundaries (documented in code, deferred to M1): caller tool attestations are claims, not proof of execution — Gate cannot verify that a supplied tool output was produced against the reviewed diff (`--require-static` enforces that static evidence is PRESENT; verifying its provenance is the M1 execution-attestation deferral) — and the report's `evidence_digest` is an unkeyed integrity digest, not a signature. The branch history carries duplicate-message push-retry commits (coordinator-owned hygiene). The upstream pull request's body is stale and owned by the coordinator; the agent never edits its own PR (the exact current evidence text lives in NOW.md).

## Usage (M0, local only)

```bash
uv sync
uv run gate --diff changes.diff --static ruff=ruff.json --static bandit=bandit.json --tool-version ruff=0.17.7 --tool-exit-code ruff=0 --repo-root /abs/repo --report gate-report.json --stdout
```

Exit codes: 0 pass, 1 block, 2 needs_human (argument errors and a report that cannot be written also exit 2). The JSON run report (schema `gate-report/2`) carries the full evidence: the run's required-stage set, per-stage results, findings, integrity events and the verdict with its decision trace; it reloads losslessly through `RunReport.model_validate_json` with the verdict RE-RENDERED from the report's own evidence and compared (decision, trace, summary) — tampered JSON, a missing/empty digest, duplicate JSON keys or an edited verdict are rejected. Evidence reads are bounded and walk `O_NOFOLLOW` component-by-component (symlinks, FIFOs and devices map to the stage's `error` outcome — never a hidden pass; diffs cap at Diff Guard's 512 KiB byte limit with the same GATE-DG-007 signal, static output at 8 MiB), and the report write is atomic (temp + rename, mode `0o600`) while refusing empty paths, `..`/NUL, FIFO or special-file targets (never replacing `/dev/null`) and any path that would overwrite a `--diff`/`--static` input. With `--stdout` the decision and trace print before the report write (a failed write no longer suppresses them).
