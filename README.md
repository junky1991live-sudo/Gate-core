# Gate-core

[![CI](https://github.com/junky1991live-sudo/Gate-core/actions/workflows/ci.yml/badge.svg)](https://github.com/junky1991live-sudo/Gate-core/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11_%7C_3.12-blue)](https://github.com/junky1991live-sudo/Gate-core)
[![Ruff](https://img.shields.io/badge/ruff-0.17.7-261230?logo=ruff&logoColor=white)](https://docs.astral.sh/ruff/)
[![Pyright](https://img.shields.io/badge/pyright-strict_0_errors-blueviolet)](https://microsoft.github.io/pyright/)
[![Bandit](https://img.shields.io/badge/bandit-0_issues-brightgreen)](https://bandit.readthedocs.io/)
[![Coverage](https://img.shields.io/badge/coverage-94%25_(threshold_90%25)-success)](https://github.com/junky1991live-sudo/Gate-core/actions/workflows/ci.yml)

Gate is a verification gate that checks work produced by AI coding agents and blocks it from merging unless the evidence passes.

Status: M0 in progress. Sessions 1-5 landed (contracts, Diff Guard, static analysis adapter, verdict engine, CLI + report) plus the round-2 through round-8 consolidated review hardening (round 8: alias-tracked disabling detection — a disabling mark through any dotted chain (`pytestmark = m.skip`, `d = m.skip`, the inline `@getattr(pytest, 'mark').skip`) blocks while legitimate alias use passes, `marks=` and string-form hook injections block, two marks on one line are both reported, the disabling names are exact so `@app.skip_auth_for_health` is clean, re-enable comments are not suppressions, the full serialization JSON schema is restored, and `py.typed` ships in the wheel); see NOW.md for the current state and the round-6/7/8 disposition tables, and AGENTS.md for the rules. Honest trust boundaries (documented in code, deferred to M1): caller tool attestations are claims, not proof of execution — Gate cannot verify that a supplied tool output was produced against the reviewed diff (`--require-static` enforces that static evidence is PRESENT; verifying its provenance is the M1 execution-attestation deferral) — and the report's `evidence_digest` and `run_binding_digest` are unkeyed integrity digests, not signatures. The branch history carries duplicate-message push-retry commits (coordinator-owned hygiene). The upstream pull request's body is stale and owned by the coordinator; the agent never edits its own PR (the exact current evidence text lives in NOW.md).

## Configuration (no `gate.yaml` in M0)

There is no configuration file: M0 Gate is configured entirely through CLI flags (`gate --help`), and no `gate.yaml` (or any other config file) exists or is read. A configuration-file schema is M1 scope (see NOW.md's "What does NOT exist yet" list) — until then the flags in the usage block are the whole surface.

## Usage (M0, local only)

```bash
uv sync
uv run gate --diff changes.diff --static ruff=ruff.json --static bandit=bandit.json --tool-version ruff=0.17.7 --tool-exit-code ruff=0 --repo-root /abs/repo --report gate-report.json --stdout
```

Exit codes: 0 pass, 1 block, 2 needs_human (argument errors and a report that cannot be written also exit 2). The JSON run report (schema `gate-report/3`) carries the full evidence: the run's required-stage set, per-stage results, findings, integrity events and the verdict with its decision trace. Integrity is a two-digest split: the verdict's `evidence_digest` is timestamp-free — identical evidence yields the identical digest and verdict regardless of the wall-clock time the run executed at — while `run_binding_digest` pins the run id and every stage's `started`/`ended` (an edited run id or timestamp is refused). The report reloads losslessly through `RunReport.model_validate_json` with the verdict RE-RENDERED from the report's own evidence and compared (decision, trace, summary) — tampered JSON, a missing/empty digest, duplicate JSON keys, an edited verdict, run id or timestamp, and legacy `gate-report/2` documents (rejected clearly with the rebuild path; there is no in-place migration) are all refused — and EVERY serialisation path (`report_json`, `model_dump`, `model_dump_json`, `TypeAdapter` dumps, `pydantic_core.to_json`, `dict()`, parent-model serialisation) re-verifies before emitting, so in-memory tampering fails closed. Evidence reads are bounded and walk `O_NOFOLLOW` component-by-component (symlinks, FIFOs and devices map to the stage's `error` outcome — never a hidden pass; diffs cap at Diff Guard's 512 KiB byte limit with the same GATE-DG-007 signal, static output at 8 MiB), and the report write is atomic (temp + rename, mode `0o600`) while refusing empty paths, `..`/NUL, FIFO or special-file targets (never replacing `/dev/null`) and any path that would overwrite a `--diff`/`--static` input. With `--stdout` the decision and trace print before the report write (a failed write no longer suppresses them).
