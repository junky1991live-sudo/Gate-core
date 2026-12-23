# Gate-core

Gate is a verification gate that checks work produced by AI coding agents and blocks it from merging unless the evidence passes.

Status: M0 in progress. Sessions 1-5 landed (contracts, Diff Guard, static analysis adapter, verdict engine, CLI + report) plus the round-3 and round-4 consolidated cross-model review hardening; see NOW.md for the current state and AGENTS.md for the rules. Honest trust boundaries (documented in code, deferred to M1): caller tool attestations are claims, not proof of execution, and the report's `evidence_digest` is an unkeyed integrity digest, not a signature. The branch history carries duplicate-message push-retry commits (coordinator-owned hygiene). Note: the upstream pull request's body predates the round-3 fixes and is stale — it is owned by the coordinator, and the agent never edits or merges its own PR.

## Usage (M0, local only)

```bash
uv sync
uv run gate --diff changes.diff --static ruff=ruff.json --static bandit=bandit.json --tool-version ruff=0.17.7 --tool-exit-code ruff=0 --repo-root /abs/repo --report gate-report.json --stdout
```

Exit codes: 0 pass, 1 block, 2 needs_human (argument errors and a report that cannot be written also exit 2). The JSON run report (schema `gate-report/1`) carries the full evidence: per-stage results, findings, integrity events and the verdict with its decision trace, and reloads losslessly through `RunReport.model_validate_json` (tampered JSON is rejected). Evidence reads are bounded and accept regular files only (diffs at Diff Guard's 512 KiB byte limit — an oversized diff still blocks with the same `GATE-DG-007` signal; static-analysis output at 8 MiB, over which the stage errors), and the report path must not contain `..` segments, a NUL byte, or any symlinked component; the write is atomic (temp + rename, mode `0o600`).
