# Gate-core

Gate is a verification gate that checks work produced by AI coding agents and blocks it from merging unless the evidence passes.

Status: M0 in progress. Sessions 1-5 landed (contracts, Diff Guard, static analysis adapter, verdict engine, CLI + report); see NOW.md for the current state and AGENTS.md for the rules.

## Usage (M0, local only)

```bash
uv sync
uv run gate --diff changes.diff --static ruff=ruff.json --static bandit=bandit.json --report gate-report.json --stdout
```

Exit codes: 0 pass, 1 block, 2 needs_human. The JSON run report (schema `gate-report/1`) carries the full evidence: per-stage results, findings, integrity events and the verdict with its decision trace.
