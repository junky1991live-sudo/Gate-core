# Gate-core

Gate is a verification gate that checks work produced by AI coding agents and blocks it from merging unless the evidence passes.

Status: M0 in progress. Sessions 1-5 landed (contracts, Diff Guard, static analysis adapter, verdict engine, CLI + report); see NOW.md for the current state and AGENTS.md for the rules.

## Usage (M0, local only)

```bash
uv sync
uv run gate --diff changes.diff --static ruff=ruff.json --static bandit=bandit.json --report gate-report.json --stdout
```

Exit codes: 0 pass, 1 block, 2 needs_human (argument errors and a report that cannot be written also exit 2). The JSON run report (schema `gate-report/1`) carries the full evidence: per-stage results, findings, integrity events and the verdict with its decision trace, and reloads losslessly through `RunReport.model_validate_json` (tampered JSON is rejected). Evidence reads are bounded and accept regular files only (diffs at Diff Guard's 512 KiB byte limit — an oversized diff still blocks with the same `GATE-DG-007` signal; static-analysis output at 8 MiB, over which the stage errors), and the report path must not contain `..` segments, a NUL byte, or any symlinked component; the write is atomic (temp + rename, mode `0o600`).
