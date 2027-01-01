"""Static analysis adapter for Gate (M0, Session 3).

Normalises the output of static-analysis tools into the existing wire
contracts (``Finding`` / ``IntegrityEvent`` / ``StageResult`` from
``gate_core.contracts``). Pure local logic: no network, no LLM, no
server, no database, and it never invokes the tools themselves — callers
run the tool, capture its stdout, and pass that text here. ``contracts.py``
and ``diff_guard.py`` are untouched consumers of this module.

Documented interpretation of the Session 3 (frozen v5.2) brief
===============================================================

Supported tools and input formats (fail closed on anything else)
-----------------------------------------------------------------

Exactly three tools are supported, each selected by the ``tool``
keyword (``"ruff"``, ``"bandit"``, ``"pyright"``); any other value
raises. The input text is the tool's stdout only: capturing stderr, exit
codes or stdout+stderr interleaving is out of M0 scope — but a caller
that DID capture the tool's exit code can pass it as ``tool_exit_code``,
and it is then cross-checked against the parsed output (see
"Exit-code vs output mismatch" below). The pinned versions this module
is calibrated against are ruff 0.17.7, bandit 1.9.4 and
pyright 1.1.414 (the project's exact dev pins). The formats are:

- ruff ``--output-format json``: a top-level JSON list; each entry has
  ``code`` (rule), ``filename`` (path), ``location.row`` (1-based
  line), ``message``, and ``severity`` (``error`` / ``warning`` /
  ``info``).
- bandit ``-f json``: a top-level JSON object with ``errors`` (list),
  ``results`` (list) and ``metrics``; each result has ``test_id``,
  ``filename``, ``line_number`` (1-based), ``issue_severity``
  (``UNDEFINED`` / ``LOW`` / ``MEDIUM`` / ``HIGH``) and ``issue_text``.
- pyright ``--outputjson``: a top-level JSON object with
  ``generalDiagnostics`` (list) and ``summary``; each diagnostic has
  ``file``, ``severity`` (``error`` / ``warning`` /
  ``information``), ``message``, ``range.start.line`` (0-based) and an
  optional ``rule``.

Parsing is fail-closed: non-JSON input, a wrong top-level shape, an
entry that is not a JSON object, a missing required field, a field of
the wrong type, a line number outside ``1 .. 10**12``, an unknown
severity, or an unknown tool all raise ``StaticAnalysisParseError`` — a
parse error must never silently pass. A duplicate JSON object key at any
nesting depth is likewise rejected (``json.loads`` would otherwise keep
the last value, letting a repeated key shadow findings, downgrade a
severity or launder a path); a huge integer literal (CPython's int
conversion limit) and pathologically deep nesting are converted rather
than leaked as ``ValueError`` / ``RecursionError``. Empty output (or
whitespace only)
is malformed — a tool that printed nothing did not emit JSON — while a
JSON document ``[]`` or an empty diagnostics list is a genuine clean
result. Extra fields in entries (ruff's ``fix``/``url``/``noqa_row``,
bandit's ``code``/``col_offset``, pyright's missing ``rule``) are
ignored, never required. A lone surrogate anywhere in the output makes
the evidence hash uncomputable, so it raises
``StaticAnalysisParseError`` rather than leaking
``UnicodeEncodeError``.

Cross-validation (tamper detection)
-----------------------------------

bandit's ``metrics._totals`` per-severity counts must equal the number
of results of that severity, and a non-empty ``errors`` list fails
closed. pyright's ``summary`` error/warning/information counts must
equal the number of diagnostics of that severity. These re-computations
catch truncated or edited output: a metrics/summary claim inconsistent
with the results body is a parse error, not a green pass.

Exit-code normalisation (per tool, one cross-check)
---------------------------------------------------

When ``tool_exit_code`` is supplied it is cross-checked against the
parsed output through ONE normalisation with documented per-tool
semantics (round-3 review hardening, B2 — verified against pyright
1.1.414): ruff and bandit exit 1 iff any finding exists (0 = clean,
warnings included in the count). pyright exits 0 with NO error
diagnostics, 1 with ONE OR MORE error diagnostics (the exit code is a
signal, not the count; warnings and information diagnostics ride
along as info findings and never count), and 2/3/4 when pyright
itself failed (configuration, usage or internal error) — that output
cannot be trusted as evidence and is rejected rather than parsed. Any
deviation — a zero exit with error diagnostics, an exit 1 with a
warnings-only document, an exit 2/3/4 regardless of the body, or a
negative code — raises ``StaticAnalysisParseError``. Passing ``None``
(the default) skips the check — callers that cannot capture the exit
code opt out deliberately. Mismatch is fail-closed because a spoofed
exit status is exactly the evidence-tampering Gate exists to catch.

Paths (fail closed; relativised against the repo root)
------------------------------------------------------

All paths must be relative, POSIX and canonical: no leading ``/``, no
Windows drive prefix, no backslash anywhere (rejected, not rewritten),
no empty ``//`` segment, no ``.`` or ``..`` segment, no leading or
trailing space, no control or non-printable characters, non-empty and
``isprintable()`` overall. Non-canonical paths raise: they are never
silently normalised, so ``./src/a.py``, ``src\\a.py`` or ``/etc/passwd``
can never pass as findings. bandit emits ``./sample.py``-style paths —
that specific leading ``./`` framing is the one documented exception:
it is stripped (the tool prepends it for relative-path invocations; it
is bandit's own framing, not a traversal attempt). Any other
non-canonical form raises.

When ``repo_root`` is supplied (an absolute POSIX path — the Session 5
CLI passes the run's repository root), absolute tool paths INSIDE
that root are relativised to it: real pyright emits absolute host
paths by default and ruff does when invoked with absolute arguments,
and relativising keeps host paths out of findings, reports and
verdicts. Anything that normalises OUTSIDE the root
(``/repo/../etc/evil.py``) still fails closed — the tool has no
business reporting files outside the repository — and without a
``repo_root`` the strict relative-only rejection above stays (the
opt-out never relativises against an assumed root).

Severity mapping (documented decision)
--------------------------------------

Tool severities map onto the contract's five levels conservatively:

- ruff ``error`` -> ``low``; ruff ``warning``/``info`` -> ``info``.
- bandit ``UNDEFINED``/``LOW`` -> ``info``; ``MEDIUM`` -> ``medium``;
  ``HIGH`` -> ``high``.
- pyright ``error`` -> ``low``; ``warning``/``information`` -> ``info``.

Rationale: Gate's M0 signals are advisory evidence, not verdicts; a
tool "error" is the ordinary severity of a lint diagnostic (ruff emits
``error`` for everything from F401 unused-import up), so mapping it
straight to ``critical`` would make severity meaningless. The mapping
is exposed as module constants (``RUFF_SEVERITY_MAP`` etc.) — read-only
mappings, so no in-process caller can corrupt the severity table every
later run consults — and a later session re-tunes them by editing the
source, not by mutating them at runtime.

Fingerprints and duplicates
----------------------------

``fingerprint`` = ``"<TOOL>-<rule>:<path>:<line>"`` (for ruff
``RUF-F401:src/a.py:1``), deterministic across runs. Two entries with
the same fingerprint are kept (never silently dropped — the tool
reported them twice, the evidence must show them twice) and exactly
one extra ``IntegrityEvent`` is emitted per repeated fingerprint,
whose KIND says which of two anomalies it is (round-11, review note L2):
content-identical entries are a *genuine duplicate* — kind
``duplicate_finding`` — while entries that differ in severity or
message are DISTINCT findings sharing an identity — kind
``fingerprint_collision``. Labelling distinct findings "duplicate"
invited a consumer keying by fingerprint to drop one copy as
redundant, silently deleting evidence; both kinds are soft and keep
every finding.

Baseline vs new status (documented decision)
---------------------------------------------

M0 has no baseline store, so every finding carries ``status="new"``.
The contract keeps ``"baseline"`` for the later sessions that will
compare against a persisted baseline; pinning ``"new"`` now keeps the
adapter honest about what it actually knows.

Events
------

One ``IntegrityEvent`` (``event_class="info"``) per finding with kind
``"finding"`` — a citation, not a tamper signal: the finding itself
already drives the decision through its severity, and a hard event per
low finding made the run block while the trace called the findings
"(non-blocking)" (round-5 review hardening, B4). One event per
repeated fingerprint carries ``event_class="soft"`` —
``duplicate_finding`` when the copies are content-identical,
``fingerprint_collision`` when they are distinct findings sharing
the identity (round-11, review note L2) — a bookkeeping anomaly is a
human decision point (never a pass), not tampering (never a block).
Their ``evidence_hash`` is sha256 over ``"<rule_id>\n<path>\n<message>"``
(``"...duplicate"`` / ``"...fingerprint-collision"`` for the two
repetition variants).

StageResult
-----------

``stage`` = ``"static_analysis"``; ``required`` = ``True`` (the M0
stage is mandatory); ``outcome`` = ``"failed"`` iff any finding carries
a HARD severity (``high``/``critical``) and ``"passed"`` otherwise —
soft findings are advisory evidence, counted and cited, never a
failed stage (round-5, B4: a failed required stage would block the
run and contradict the documented "soft severities never block"
policy); ``tool_digest`` =
``tool_identity_digest(tool, ...)`` — sha256 over the tool name alone
when the caller attests nothing, or over the canonical
``tool=``/``version=``/``executable=`` payload when the caller attests
the version and executable it actually observed (the digest binds
WHAT ran, not just the tool's name); ``stage_config_digest`` = the documented
``STATIC_ANALYSIS_CONFIG_DIGEST`` (the default-config digest — the
config carries no tool-specific fields); ``runtime_config_digest``
reflects the config actually applied; ``baseline_ref`` = ``None`` (no
baseline store); ``evidence_hashes`` = the sha256 hexdigest of the
tool's raw output text (the exact evidence being normalised);
``started``/``ended`` are caller-supplied and default ``None`` so the
stage stays deterministic and testable.

Size limits (documented decision)
---------------------------------

At most ``DEFAULT_MAX_FINDINGS`` (10 000) findings per tool output:
more raises ``StaticAnalysisParseError``. Unbounded input normalisation
is a resource-exhaustion vector; the limit is generous (the largest
realistic ruff JSON on this repo is ~200 entries) and configurable via
``StaticAnalysisConfig.max_findings``. A raw byte-size limit is out of
M0 scope: the entry-count limit bounds the work done per output.

Attestation trust boundary (round-4 review hardening, note 8)
----------------------------------------------------------------
``tool_version`` / ``tool_executable`` / ``tool_exit_code`` are CALLER
ATTESTATIONS — claims about the tool that produced the output — not
proof that a tool actually ran: this adapter never invokes tools
(callers run them and pass the captured stdout). The strongest honest
binding available is implemented: the attested identity binds into
``tool_digest`` (two builds of the same tool name with different
attested versions/executables never share a digest) and the attested
exit code is cross-checked against the parsed output — an INTERNALLY
inconsistent quadruple fails closed. The residual trust boundary,
stated plainly: a dishonest caller can fabricate a fully consistent
(version, executable, exit code, output) quadruple, because no
execution was observed by Gate. Genuine execution attestation (Gate
running the tools itself, or signed attestation records) is M1 scope
and deferred — no doc, digest or report in this project claims the
execution was verified.

Out of M0 scope (documented decision): running the tools, capture of
exit codes/stderr, baseline persistence, config files, sarif/other
formats, text (non-JSON) output of the three tools, and any tool
beyond ruff/bandit/pyright. (The CLI and report writer landed in
Session 5: ``gate_core.cli`` consumes this module and
``gate_core.report`` renders the run report.)
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Literal, NamedTuple, cast

from gate_core.contracts import Finding, IntegrityEvent, StageResult
from gate_core.verdict import HARD_SEVERITIES

FindingSeverity = Literal["info", "low", "medium", "high", "critical"]

STAGE_NAME: str = "static_analysis"
STATIC_ANALYSIS_STAGE_NAME: str = STAGE_NAME
TOOL_IDS: frozenset[str] = frozenset({"ruff", "bandit", "pyright"})

# Largest line number accepted from any tool: hostile "row": 10**20
# entries fail closed here instead of flowing into fingerprints, and
# Finding.line stays well inside int64 for any downstream consumer.
MAX_LINE_NUMBER: int = 10**12
DEFAULT_MAX_FINDINGS: int = 10_000

RUFF_SEVERITY_MAP: Mapping[str, FindingSeverity] = MappingProxyType(
    {
        "error": "low",
        "warning": "info",
        "info": "info",
    }
)
BANDIT_SEVERITY_MAP: Mapping[str, FindingSeverity] = MappingProxyType(
    {
        "UNDEFINED": "info",
        "LOW": "info",
        "MEDIUM": "medium",
        "HIGH": "high",
    }
)
PYRIGHT_SEVERITY_MAP: Mapping[str, FindingSeverity] = MappingProxyType(
    {
        "error": "low",
        "warning": "info",
        "information": "info",
    }
)
BANDIT_SEVERITY_NAMES: tuple[str, ...] = ("UNDEFINED", "LOW", "MEDIUM", "HIGH")
PYRIGHT_MISSING_RULE_ID: str = "unknown"

_WINDOWS_DRIVE: re.Pattern[str] = re.compile(r"[A-Za-z]:")


class StaticAnalysisParseError(ValueError):
    """Raised when a tool's output fails closed validation."""


class _DuplicateJSONKeyError(ValueError):
    """Internal: a repeated JSON object key, raised at any nesting depth."""

    def __init__(self, key: str) -> None:
        self.key = key
        super().__init__(f"duplicate key {key!r}")


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """``object_pairs_hook`` for ``json.loads``: no repeated keys, ever."""
    seen: set[str] = set()
    for key, _value in pairs:
        if key in seen:
            raise _DuplicateJSONKeyError(key)
        seen.add(key)
    return dict(pairs)


class _Entry(NamedTuple):
    """One validated tool finding, pre-contract."""

    rule_id: str
    path: str
    line: int
    severity: FindingSeverity
    message: str


@dataclass(frozen=True, slots=True)
class StaticAnalysisConfig:
    """Limits for the static-analysis stage normalisation."""

    max_findings: int = DEFAULT_MAX_FINDINGS

    def __post_init__(self) -> None:
        _require_positive_int("max_findings", self.max_findings)


def _require_positive_int(name: str, value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer")


@dataclass(frozen=True, slots=True)
class StaticAnalysisResult:
    """Outcome of one static-analysis normalisation run."""

    tool: str
    findings: tuple[Finding, ...]
    events: tuple[IntegrityEvent, ...]
    stage_result: StageResult


def _sha256(tool: str, text: str) -> str:
    """sha256 hexdigest of UTF-8 text, failing closed on lone surrogates."""
    try:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()
    except UnicodeEncodeError as exc:
        raise StaticAnalysisParseError(
            f"{tool}: tool output is not UTF-8 encodable: {exc}"
        ) from exc


def _rules_payload() -> dict[str, object]:
    """The live rule tables the normalisation consults (N11).

    Read from the module globals AT CALL TIME so a retuned severity
    map changes the digest every later run reports — two runs with
    different rules can never share a stage digest.
    """
    return {
        "bandit_severity_map": dict(BANDIT_SEVERITY_MAP),
        "pyright_severity_map": dict(PYRIGHT_SEVERITY_MAP),
        "ruff_severity_map": dict(RUFF_SEVERITY_MAP),
    }


def _config_digest(config: StaticAnalysisConfig) -> str:
    payload = json.dumps(
        {"config": {"max_findings": config.max_findings}, "rules": _rules_payload()},
        sort_keys=True,
        separators=(",", ":"),
    )
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


STATIC_ANALYSIS_CONFIG_DIGEST: str = _config_digest(StaticAnalysisConfig())


def config_digest(config: StaticAnalysisConfig | None = None) -> str:
    """sha256 stage-config digest binding the limits AND the rule tables.

    Round-3 review hardening (N11): the severity maps are rules, and a
    rule change must change the digest — a digest over the numeric
    limits alone would let two runs with different severity mappings
    share a stage digest. ``_assemble`` embeds this digest (computed
    live) in every stage result, so an error stage built by the CLI
    carries the same digest the real stage would have carried.
    """
    return _config_digest(config if config is not None else StaticAnalysisConfig())


def _parse_json(text: str, tool: str) -> object:
    """Parse the tool output, failing closed on malformed JSON.

    Duplicate JSON keys are rejected at any nesting depth: ``json.loads``
    otherwise keeps the last value for a repeated key, letting crafted
    output shadow findings, downgrade severities or launder paths. The
    int conversion limit (a plain ``ValueError``) and deeply nested input
    (``RecursionError``) are likewise converted, so malformed output can
    never leak a non-contract exception from the parser.
    """
    if not text or not text.strip():
        raise StaticAnalysisParseError(f"{tool}: empty tool output")
    try:
        parsed: object = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise StaticAnalysisParseError(f"{tool}: malformed JSON output: {exc.msg}") from exc
    except _DuplicateJSONKeyError as exc:
        raise StaticAnalysisParseError(f"{tool}: duplicate JSON key: {exc.key}") from exc
    except RecursionError as exc:
        raise StaticAnalysisParseError(f"{tool}: malformed JSON output: nesting too deep") from exc
    except ValueError as exc:
        # CPython's int conversion limit (huge integer literals) lands here.
        raise StaticAnalysisParseError(f"{tool}: malformed JSON output: {exc}") from exc
    return parsed


def _as_list(tool: str, value: object) -> list[object]:
    if not isinstance(value, list):
        raise StaticAnalysisParseError(f"{tool}: wrong top-level JSON shape (expected a list)")
    return cast("list[object]", value)


def _as_dict(tool: str, value: object, description: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise StaticAnalysisParseError(
            f"{tool}: wrong top-level JSON shape (expected an object) in {description}"
        )
    return cast("dict[str, object]", value)


def _as_entry(tool: str, raw: object, index: int) -> dict[str, object]:
    if not isinstance(raw, dict):
        raise StaticAnalysisParseError(f"{tool}: entry {index} is not a JSON object")
    return cast("dict[str, object]", raw)


def _require_field(tool: str, entry: dict[str, object], field: str) -> object:
    if field not in entry:
        raise StaticAnalysisParseError(f"{tool}: missing {field!r} field")
    return entry[field]


def _validate_relative_path(tool: str, value: object) -> str:
    """Validate a canonical relative POSIX path (never normalise it)."""
    if not isinstance(value, str):
        raise StaticAnalysisParseError(f"{tool}: path must be a string")
    path = value
    if not path:
        raise StaticAnalysisParseError(f"{tool}: empty path in finding")
    if path.startswith(("/", "\\")) or _WINDOWS_DRIVE.match(path) is not None:
        raise StaticAnalysisParseError(f"{tool}: path must be relative: {path[:60]!r}")
    if "\\" in path:
        raise StaticAnalysisParseError(f"{tool}: backslash in path: {path[:60]!r}")
    segments = path.split("/")
    if any(segment == "" for segment in segments):
        raise StaticAnalysisParseError(f"{tool}: empty path segment: {path[:60]!r}")
    if ".." in segments:
        raise StaticAnalysisParseError(f"{tool}: parent-directory segment in path: {path[:60]!r}")
    if "." in segments:
        raise StaticAnalysisParseError(f"{tool}: current-directory segment in path: {path[:60]!r}")
    if path[0] == " " or path[-1] == " ":
        raise StaticAnalysisParseError(f"{tool}: leading or trailing space in path: {path[:60]!r}")
    if not path.isprintable():
        raise StaticAnalysisParseError(f"{tool}: non-printable character in path: {path[:60]!r}")
    return path


def _validate_repo_root(tool: str, repo_root: object) -> str:
    """Validate and canonicalise the repository root (absolute POSIX)."""
    if not isinstance(repo_root, str):
        raise StaticAnalysisParseError(f"{tool}: repo_root must be a string")
    if not repo_root:
        raise StaticAnalysisParseError(f"{tool}: repo_root must be a non-empty path")
    if not repo_root.isprintable():
        raise StaticAnalysisParseError(
            f"{tool}: non-printable character in repo_root: {repo_root[:60]!r}"
        )
    root = posixpath.normpath(repo_root)
    if not root.startswith("/"):
        raise StaticAnalysisParseError(
            f"{tool}: repo_root must be an absolute POSIX path: {repo_root[:60]!r}"
        )
    return root


def _resolve_tool_path(tool: str, value: object, repo_root: str | None) -> str:
    """Resolve one tool-reported path, fail closed, never silently normalised.

    Without a ``repo_root`` the documented strict relative-only rule
    applies. With one, an absolute path inside the root relativises to
    it (real pyright emits absolute host paths by default); anything
    that normalises outside the root is rejected — the tool has no
    business reporting files outside the repository.
    """
    if not isinstance(value, str):
        raise StaticAnalysisParseError(f"{tool}: path must be a string")
    if repo_root is None or not value.startswith("/"):
        return _validate_relative_path(tool, value)
    resolved = posixpath.normpath(value)
    if resolved == repo_root:
        raise StaticAnalysisParseError(f"{tool}: path is the repo root itself: {value[:60]!r}")
    prefix = "/" if repo_root == "/" else repo_root + "/"
    if not resolved.startswith(prefix):
        raise StaticAnalysisParseError(f"{tool}: path outside the repo root: {value[:60]!r}")
    return _validate_relative_path(tool, resolved[len(prefix) :])


def _validate_line(tool: str, field: str, value: object) -> int:
    """Validate a 1-based line number of integral type."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise StaticAnalysisParseError(f"{tool}: {field} must be an integer")
    if value < 1 or value > MAX_LINE_NUMBER:
        raise StaticAnalysisParseError(f"{tool}: {field} out of range: {value}")
    return value


def _severity_key(
    tool: str,
    mapping: Mapping[str, FindingSeverity],
    value: object,
) -> str:
    """Return the validated raw severity string (a key of ``mapping``)."""
    if not isinstance(value, str) or value not in mapping:
        raise StaticAnalysisParseError(f"{tool}: unknown severity: {value!r}")
    return value


def _validate_rule_id(tool: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise StaticAnalysisParseError(f"{tool}: rule id must be a non-empty string")
    if not value.isprintable():
        raise StaticAnalysisParseError(
            f"{tool}: non-printable character in rule id: {value[:60]!r}"
        )
    return value


def _validate_message(tool: str, value: object) -> str:
    if not isinstance(value, str):
        raise StaticAnalysisParseError(f"{tool}: message must be a string")
    return value


def _strip_bandit_dot_slash(path: str) -> str:
    """Strip the documented bandit ``./`` framing prefix."""
    while path.startswith("./"):
        path = path[2:]
    return path


# --- per-tool entry parsing ---------------------------------------------


def _relativise_message(message: str, repo_root: str | None) -> str:
    """Keep machine-absolute repo-root paths out of finding messages (N9).

    Real tools quote the repo root inside message text (``'os' imported
    but unused in /abs/repo/src/a.py``); with a ``repo_root`` every
    occurrence of the root prefix is stripped from the message, so the
    report and verdict carry repository-relative paths only. Without a
    root the message is unchanged — the opt-out never guesses a prefix.
    """
    if repo_root is None:
        return message
    return message.replace(repo_root + "/", "")


def _parse_ruff_entry(tool: str, raw: object, index: int, repo_root: str | None) -> _Entry:
    entry = _as_entry(tool, raw, index)
    code = _validate_rule_id(tool, _require_field(tool, entry, "code"))
    path = _resolve_tool_path(tool, _require_field(tool, entry, "filename"), repo_root)
    location = _as_dict(tool, _require_field(tool, entry, "location"), "'location'")
    row = _validate_line(tool, "location.row", _require_field(tool, location, "row"))
    message = _relativise_message(
        _validate_message(tool, _require_field(tool, entry, "message")), repo_root
    )
    severity_key = _severity_key(tool, RUFF_SEVERITY_MAP, _require_field(tool, entry, "severity"))
    return _Entry(
        rule_id=f"RUF-{code}",
        path=path,
        line=row,
        severity=RUFF_SEVERITY_MAP[severity_key],
        message=message,
    )


def _parse_bandit_entry(tool: str, raw: object, index: int, repo_root: str | None) -> _Entry:
    entry = _as_entry(tool, raw, index)
    test_id = _validate_rule_id(tool, _require_field(tool, entry, "test_id"))
    raw_path = _require_field(tool, entry, "filename")
    if not isinstance(raw_path, str):
        raise StaticAnalysisParseError(f"{tool}: 'filename' must be a string")
    path = _resolve_tool_path(tool, _strip_bandit_dot_slash(raw_path), repo_root)
    line = _validate_line(tool, "line_number", _require_field(tool, entry, "line_number"))
    message = _relativise_message(
        _validate_message(tool, _require_field(tool, entry, "issue_text")), repo_root
    )
    severity_key = _severity_key(
        tool, BANDIT_SEVERITY_MAP, _require_field(tool, entry, "issue_severity")
    )
    return _Entry(
        rule_id=f"BANDIT-{test_id}",
        path=path,
        line=line,
        severity=BANDIT_SEVERITY_MAP[severity_key],
        message=message,
    )


def _parse_pyright_entry(tool: str, raw: object, index: int, repo_root: str | None) -> _Entry:
    entry = _as_entry(tool, raw, index)
    path = _resolve_tool_path(tool, _require_field(tool, entry, "file"), repo_root)
    severity_key = _severity_key(
        tool, PYRIGHT_SEVERITY_MAP, _require_field(tool, entry, "severity")
    )
    message = _relativise_message(
        _validate_message(tool, _require_field(tool, entry, "message")), repo_root
    )
    # Round-3 review hardening (N8): a diagnostic without a range — or
    # with an explicit null range, which real pyright emits for
    # file-level diagnostics — anchors at line 1 instead of failing the
    # whole stage; a range that is PRESENT but malformed still fails
    # closed (it is a parse error, not a missing anchor).
    raw_range = entry.get("range")
    if raw_range is None:
        line = 1
    else:
        range_ = _as_dict(tool, raw_range, "'range'")
        start = _as_dict(tool, _require_field(tool, range_, "start"), "'range.start'")
        zero_based = _require_field(tool, start, "line")
        if isinstance(zero_based, bool) or not isinstance(zero_based, int):
            raise StaticAnalysisParseError(f"{tool}: 'range.start.line' must be an integer")
        if zero_based < 0:
            raise StaticAnalysisParseError(f"{tool}: 'range.start.line' out of range: {zero_based}")
        line = zero_based + 1
        if line > MAX_LINE_NUMBER:
            raise StaticAnalysisParseError(f"{tool}: line out of range: {line}")
    rule = _validate_rule_id(tool, entry.get("rule", PYRIGHT_MISSING_RULE_ID))
    return _Entry(
        rule_id=f"PYRIGHT-{rule}",
        path=path,
        line=line,
        severity=PYRIGHT_SEVERITY_MAP[severity_key],
        message=message,
    )


# --- per-tool document parsing (shape + cross-validation) ----------------


def _parse_ruff(tool: str, data: object, repo_root: str | None) -> list[_Entry]:
    items = _as_list(tool, data)
    return [_parse_ruff_entry(tool, raw, index, repo_root) for index, raw in enumerate(items)]


def _parse_bandit(tool: str, data: object, repo_root: str | None) -> list[_Entry]:
    document = _as_dict(tool, data, "top-level document")
    errors = _require_field(tool, document, "errors")
    if not isinstance(errors, list):
        raise StaticAnalysisParseError(f"{tool}: 'errors' must be a list")
    if errors:
        raise StaticAnalysisParseError(f"{tool}: tool reported internal errors: {errors[:2]!r}")
    results = _require_field(tool, document, "results")
    if not isinstance(results, list):
        raise StaticAnalysisParseError(f"{tool}: 'results' must be a list")
    metrics = _require_field(tool, document, "metrics")
    metrics_dict = _as_dict(tool, metrics, "'metrics'")
    result_items = cast("list[object]", results)
    entries = [
        _parse_bandit_entry(tool, raw, index, repo_root) for index, raw in enumerate(result_items)
    ]
    severity_tallies: dict[str, int] = {}
    for raw in result_items:
        entry = _as_entry(tool, raw, 0)
        key = _severity_key(
            tool, BANDIT_SEVERITY_MAP, _require_field(tool, entry, "issue_severity")
        )
        severity_tallies[key] = severity_tallies.get(key, 0) + 1
    _cross_check_bandit_metrics(tool, metrics_dict, severity_tallies, len(result_items))
    return entries


def _cross_check_bandit_metrics(
    tool: str,
    metrics: dict[str, object],
    severity_tallies: dict[str, int],
    result_count: int,
) -> None:
    if "_totals" not in metrics:
        raise StaticAnalysisParseError(f"{tool}: missing metrics '_totals' block")
    totals = _as_dict(tool, metrics["_totals"], "'metrics._totals'")
    claimed_total = 0
    for name in BANDIT_SEVERITY_NAMES:
        raw = totals.get(f"SEVERITY.{name}", 0)
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise StaticAnalysisParseError(f"{tool}: metrics 'SEVERITY.{name}' must be an integer")
        claimed_total += raw
        actual = severity_tallies.get(name, 0)
        if raw != actual:
            raise StaticAnalysisParseError(
                f"{tool}: metrics totals inconsistent for severity {name}: "
                f"{raw} claimed, {actual} in results"
            )
    if claimed_total != result_count:
        raise StaticAnalysisParseError(
            f"{tool}: metrics totals inconsistent: {claimed_total} findings "
            f"claimed, {result_count} in results"
        )


def _parse_pyright(tool: str, data: object, repo_root: str | None) -> tuple[list[_Entry], int]:
    """Parse a pyright document; return (entries, reported-error count)."""
    document = _as_dict(tool, data, "top-level document")
    diagnostics = _require_field(tool, document, "generalDiagnostics")
    if not isinstance(diagnostics, list):
        raise StaticAnalysisParseError(f"{tool}: 'generalDiagnostics' must be a list")
    summary = _require_field(tool, document, "summary")
    summary_dict = _as_dict(tool, summary, "'summary'")
    items = cast("list[object]", diagnostics)
    entries = [_parse_pyright_entry(tool, raw, index, repo_root) for index, raw in enumerate(items)]
    severity_tallies: dict[str, int] = {}
    for raw in items:
        entry = _as_entry(tool, raw, 0)
        key = _severity_key(tool, PYRIGHT_SEVERITY_MAP, _require_field(tool, entry, "severity"))
        severity_tallies[key] = severity_tallies.get(key, 0) + 1
    _cross_check_pyright_summary(tool, summary_dict, severity_tallies)
    return entries, severity_tallies.get("error", 0)


def _cross_check_pyright_summary(
    tool: str,
    summary: dict[str, object],
    severity_tallies: dict[str, int],
) -> None:
    pairs = (
        ("errorCount", "error"),
        ("warningCount", "warning"),
        ("informationCount", "information"),
    )
    for field, severity in pairs:
        if field not in summary:
            raise StaticAnalysisParseError(f"{tool}: missing summary {field!r}")
        claimed = summary[field]
        if isinstance(claimed, bool) or not isinstance(claimed, int):
            raise StaticAnalysisParseError(f"{tool}: summary {field!r} must be an integer")
        actual = severity_tallies.get(severity, 0)
        if claimed != actual:
            raise StaticAnalysisParseError(
                f"{tool}: summary inconsistent for {severity}: {claimed} "
                f"claimed, {actual} in diagnostics"
            )


# --- contract assembly ---------------------------------------------------


def _finding_event(tool: str, rule_id: str, path: str, message: str) -> IntegrityEvent:
    """One INFO citation event per finding (round-5, B4 policy).

    The finding itself is already the evidence — its severity drives
    the decision (high/critical findings block through the verdict's
    hard-severity rule, soft findings are cited non-blockingly). A HARD
    event would mean a tamper signal, which an ordinary lint finding is
    not: previously every low ruff finding arrived with a hard event,
    so the trace called the findings "(non-blocking)" while the run
    blocked anyway — the decision-driving channel and the wording now
    agree (documented in the module's "Severity policy" section).
    """
    return IntegrityEvent(
        event_class="info",
        kind="finding",
        evidence_hash=_sha256(tool, f"{rule_id}\n{path}\n{message}"),
    )


def _duplicate_event(tool: str, rule_id: str, path: str) -> IntegrityEvent:
    """One SOFT duplicate event per GENUINE duplicate (round-5, B4).

    Round-11 (review note L2) narrowed the label to content-identical
    findings: two copies of one finding, where consuming either copy
    loses nothing. Two DISTINCT findings sharing a fingerprint raise
    :func:`_collision_event` instead, so a consumer reading the event
    kind never drops one as redundant. Both kinds stay soft — a
    bookkeeping anomaly is a human decision point (never a pass), not
    evidence of tampering (never a block).
    """
    return IntegrityEvent(
        event_class="soft",
        kind="duplicate_finding",
        evidence_hash=_sha256(tool, f"{rule_id}\n{path}\nduplicate"),
    )


def _collision_event(tool: str, rule_id: str, path: str) -> IntegrityEvent:
    """One SOFT fingerprint_collision event for DISTINCT findings (L2).

    Two findings that differ in content (severity, message) while
    sharing one fingerprint (rule/path/line) are NOT duplicates — a
    consumer keying findings by fingerprint would silently DELETE one
    of them if the event called it a duplicate. The event says what it
    is: a fingerprint collision, both findings kept, soft,
    needs_human.
    """
    return IntegrityEvent(
        event_class="soft",
        kind="fingerprint_collision",
        evidence_hash=_sha256(tool, f"{rule_id}\n{path}\nfingerprint-collision"),
    )


def _entries_are_content_identical(group: list[_Entry]) -> bool:
    """True when every entry of one fingerprint group carries the same content.

    The fingerprint already fixes rule id, path and line, so only
    severity and message can diverge; ANY divergence makes the entries
    distinct findings that merely share an identity (L2).
    """
    first = group[0]
    return all(
        entry.severity == first.severity and entry.message == first.message for entry in group[1:]
    )


def _emit_findings(
    tool: str,
    entries: list[_Entry],
) -> tuple[tuple[Finding, ...], tuple[IntegrityEvent, ...]]:
    """Turn validated entries into contract findings plus events.

    Duplicates are kept, and exactly one soft event per fingerprint
    that appears more than once is emitted (anchored to the first
    entry carrying it), never one per extra copy. Round-11 (review
    note L2): the event KIND distinguishes the two anomalies —
    content-identical entries are a GENUINE duplicate (consuming
    either copy loses nothing); DISTINCT entries that merely share an
    identity are a FINGERPRINT COLLISION, because labelling those
    ``duplicate_finding`` invited a consumer to drop one as redundant,
    silently deleting evidence. Both kinds are soft and keep every
    finding.
    """
    findings: list[Finding] = []
    events: list[IntegrityEvent] = []
    by_fingerprint: dict[str, list[_Entry]] = {}
    for entry in entries:
        fingerprint = f"{entry.rule_id}:{entry.path}:{entry.line}"
        findings.append(
            Finding(
                fingerprint=fingerprint,
                severity=entry.severity,
                status="new",
                rule_id=entry.rule_id,
                path=entry.path,
                line=entry.line,
                message=entry.message,
            )
        )
        events.append(_finding_event(tool, entry.rule_id, entry.path, entry.message))
        by_fingerprint.setdefault(fingerprint, []).append(entry)
    for _fingerprint, group in by_fingerprint.items():
        if len(group) > 1:
            events.append(
                _duplicate_event(tool, group[0].rule_id, group[0].path)
                if _entries_are_content_identical(group)
                else _collision_event(tool, group[0].rule_id, group[0].path)
            )
    return tuple(findings), tuple(events)


def _check_exit_code(tool: str, exit_code: int, finding_count: int, error_count: int) -> None:
    """Normalise the exit code per tool, fail closed on any mismatch.

    One cross-check, per-tool semantics: ruff and bandit exit 1 iff any
    finding exists. pyright follows the REAL CLI semantics (round-3
    review hardening, B2 — verified against pyright 1.1.414): exit 0
    means no error diagnostics, exit 1 means ONE OR MORE errors (the
    count is not the exit code), and exits 2/3/4 mean the tool itself
    failed (configuration/usage/internal error) — that output cannot be
    trusted as evidence, so it is rejected rather than parsed. Warnings
    and information diagnostics never count towards the exit code.
    ``exit_code`` is typed int at the boundary; bool is refused.
    """
    if isinstance(exit_code, bool):
        raise StaticAnalysisParseError(f"{tool}: exit code must be an integer, not bool")
    if tool in ("ruff", "bandit"):
        expected = 1 if finding_count else 0
        if exit_code != expected:
            raise StaticAnalysisParseError(
                f"{tool}: exit code {exit_code} contradicts the output "
                f"({finding_count} finding(s), expected exit code {expected}) "
                f"(exit code vs output mismatch)"
            )
    elif exit_code == 0:
        if error_count != 0:
            raise StaticAnalysisParseError(
                f"{tool}: exit code 0 contradicts the output "
                f"({error_count} error diagnostic(s) — expected exit code 1) "
                "(exit code vs output mismatch)"
            )
    elif exit_code == 1:
        if error_count < 1:
            raise StaticAnalysisParseError(
                f"{tool}: exit code 1 contradicts the output "
                f"({error_count} error diagnostic(s) — exit 1 requires at least "
                "one error diagnostic) (exit code vs output mismatch)"
            )
    else:
        raise StaticAnalysisParseError(
            f"{tool}: exit code {exit_code} is not 0 or 1 — pyright exits 2/3/4 "
            "on its own configuration, usage or internal errors, so the output "
            "cannot be trusted as evidence (exit code vs output mismatch)"
        )


def _validate_identity_attestation(tool: str, field: str, value: object) -> str:
    """Validate one caller-attested identity string (version/executable)."""
    if not isinstance(value, str):
        raise StaticAnalysisParseError(
            f"{tool}: {field} identity attestation must be a string, got {type(value).__name__}"
        )
    if not value.strip():
        raise StaticAnalysisParseError(f"{tool}: {field} identity attestation must not be blank")
    if not value.isprintable():
        raise StaticAnalysisParseError(
            f"{tool}: {field} identity attestation must be printable: {value[:60]!r}"
        )
    return value


def tool_identity_digest(
    tool: str,
    *,
    tool_version: str | None = None,
    tool_executable: str | None = None,
) -> str:
    """The ``tool_digest`` binding the tool with its attested identity.

    Without an attestation this is the documented name-only digest
    (``"sha256:" + sha256(tool id)``) — the adapter never invents facts
    it did not observe. With attested version and/or executable it is
    sha256 over the canonical ``tool=``/``version=``/``executable=``
    payload, so two builds of the same tool name with different
    versions or executables never share a digest; recomputing the
    helper over the same attestations verifies it. Blank or
    non-printable attestations fail closed.

    The attestations are CALLER CLAIMS about what ran, not proof of
    execution — see the module's "Attestation trust boundary" section
    (round-4, note 8) for the exact boundary and the M1 deferral.
    """
    if tool not in TOOL_IDS:
        raise StaticAnalysisParseError(f"unknown tool: {tool!r}")
    if tool_version is None and tool_executable is None:
        return "sha256:" + hashlib.sha256(tool.encode("utf-8")).hexdigest()
    parts = [f"tool={tool}"]
    if tool_version is not None:
        parts.append(
            f"version={_validate_identity_attestation(tool, 'tool_version', tool_version)}"
        )
    if tool_executable is not None:
        parts.append(
            f"executable={_validate_identity_attestation(tool, 'tool_executable', tool_executable)}"
        )
    return "sha256:" + hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def _assemble(
    tool: str,
    entries: list[_Entry],
    output: str,
    *,
    tool_exit_code: int | None = None,
    error_count: int = 0,
    tool_version: str | None = None,
    tool_executable: str | None = None,
    config: StaticAnalysisConfig | None = None,
    started: datetime | None = None,
    ended: datetime | None = None,
) -> StaticAnalysisResult:
    """Build the contract objects from validated entries."""
    applied_config = config if config is not None else StaticAnalysisConfig()
    if len(entries) > applied_config.max_findings:
        raise StaticAnalysisParseError(
            f"{tool}: too many findings: {len(entries)} (limit {applied_config.max_findings})"
        )
    findings, events = _emit_findings(tool, entries)
    if tool_exit_code is not None:
        _check_exit_code(tool, tool_exit_code, len(findings), error_count)
    # Round-5 review hardening (B4): the stage FAILS only on hard
    # severities. Soft findings are advisory evidence — counted, cited
    # in the trace and carried in the report — and a "failed" required
    # stage would block the run through the verdict engine, making the
    # documented "soft severities never block" policy a lie in the
    # decision while the trace wording claimed "(non-blocking)". A
    # high/critical finding fails the stage AND blocks through the
    # verdict's hard-severity rule: both channels agree.
    outcome: Literal["passed", "failed"] = (
        "failed" if any(finding.severity in HARD_SEVERITIES for finding in findings) else "passed"
    )
    stage_result = StageResult(
        stage=STAGE_NAME,
        required=True,
        outcome=outcome,
        tool_digest=tool_identity_digest(
            tool, tool_version=tool_version, tool_executable=tool_executable
        ),
        stage_config_digest=config_digest(),
        runtime_config_digest=_config_digest(applied_config),
        baseline_ref=None,
        evidence_hashes=(_sha256(tool, output),),
        started=started,
        ended=ended,
    )
    return StaticAnalysisResult(
        tool=tool,
        findings=findings,
        events=events,
        stage_result=stage_result,
    )


def _parse_entries(tool: str, output: str, repo_root: str | None) -> tuple[list[_Entry], int]:
    """Parse one tool's output into validated entries (fail closed).

    Returns ``(entries, error_count)`` where ``error_count`` is the
    number of raw-``error`` diagnostics — the count pyright's exit code
    must equal; ruff and bandit do not use it.
    """
    data = _parse_json(output, tool)
    if tool == "ruff":
        return _parse_ruff(tool, data, repo_root), 0
    if tool == "bandit":
        return _parse_bandit(tool, data, repo_root), 0
    return _parse_pyright(tool, data, repo_root)


def normalise_ruff_json(output: str) -> StaticAnalysisResult:
    """Normalise ruff ``--output-format json`` output into contracts."""
    tool = "ruff"
    return _assemble(tool, _parse_ruff(tool, _parse_json(output, tool), None), output)


def normalise_bandit_json(output: str) -> StaticAnalysisResult:
    """Normalise bandit ``-f json`` output into contracts."""
    tool = "bandit"
    return _assemble(tool, _parse_bandit(tool, _parse_json(output, tool), None), output)


def normalise_pyright_json(output: str) -> StaticAnalysisResult:
    """Normalise pyright ``--outputjson`` output into contracts."""
    tool = "pyright"
    entries, _error_count = _parse_pyright(tool, _parse_json(output, tool), None)
    return _assemble(tool, entries, output)


def run_static_analysis(
    output: str,
    *,
    tool: str,
    tool_exit_code: int | None = None,
    repo_root: str | None = None,
    tool_version: str | None = None,
    tool_executable: str | None = None,
    config: StaticAnalysisConfig | None = None,
    started: datetime | None = None,
    ended: datetime | None = None,
) -> StaticAnalysisResult:
    """Normalise one tool's JSON output into Gate contracts.

    ``tool`` selects the dialect (``"ruff"``, ``"bandit"``,
    ``"pyright"``); ``tool_exit_code``, when the caller captured it, is
    normalised per tool and a mismatch fails closed; ``repo_root`` (an
    absolute POSIX path) relativises absolute tool paths inside it,
    keeping host paths out of findings, reports and verdicts;
    ``tool_version`` and ``tool_executable`` are the caller's identity
    attestations — claims, not proof of execution — and bind into
    ``tool_digest`` (see the module's "Attestation trust boundary"
    section). Raises ``StaticAnalysisParseError`` on malformed or
    inconsistent input; the Session 5 CLI (``gate_core.cli``) maps that
    to a ``StageResult`` with outcome ``error``.
    """
    if tool not in TOOL_IDS:
        raise StaticAnalysisParseError(f"unknown tool: {tool!r}")
    root = _validate_repo_root(tool, repo_root) if repo_root is not None else None
    entries, error_count = _parse_entries(tool, output, root)
    return _assemble(
        tool,
        entries,
        output,
        tool_exit_code=tool_exit_code,
        error_count=error_count,
        tool_version=tool_version,
        tool_executable=tool_executable,
        config=config,
        started=started,
        ended=ended,
    )
