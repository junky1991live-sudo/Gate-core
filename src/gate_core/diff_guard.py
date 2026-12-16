"""Diff Guard for Gate (M0, Session 2).

Parses a git-style unified diff, classifies every changed file, and emits
hard integrity signals as contract objects. Pure logic: no filesystem
access, no network, no LLM, no server, no database. Input is diff text;
output is validated ``Finding`` / ``IntegrityEvent`` / ``StageResult``
contract data (see ``gate_core.contracts``).

Documented interpretation of the Session 2 (frozen v5.2) brief
===============================================================

File classification (one class per changed file, first match wins):

1. ``workflow``     any path under ``.github/workflows/`` (location
                    beats naming: any change there alters CI).
2. ``secret_like``  basename heuristic, case-insensitive: contains one
                    of secret/credential/passwd/password/private_key/
                    id_rsa/id_ed25519/id_ecdsa; equals ``.env`` or starts
                    with ``.env.``; equals ``.htpasswd``, ``.netrc``,
                    ``.npmrc`` or ``.pypirc``; or ends with
                    .pem/.key/.p12/.pfx/.jks/.keystore. ``token`` is
                    deliberately excluded to avoid false positives on
                    files such as ``tokenizer.py``. Directory components
                    are not inspected. Content-level secret scanning is
                    out of M0 scope (gitleaks covers content in CI).
3. ``policy``       basename equals AGENTS.md, CLAUDE.md, GEMINI.md,
                    NOW.md, REVIEW_REQUEST.md or SECURITY.md (in any
                    directory, case-sensitive), or exact path equals
                    ``.github/CODEOWNERS``,
                    ``.github/PULL_REQUEST_TEMPLATE.md`` or
                    ``.github/copilot-instructions.md``.
4. ``tool_config``  exact path equals pyproject.toml, uv.lock,
                    .pre-commit-config.yaml, .gitignore, ``.github/
                    dependabot.yml`` or ``.devcontainer/devcontainer.json``.
5. ``other``        everything else (source, tests, docs, assets).

Hard signals (each emits one ``Finding`` plus one hard ``IntegrityEvent``;
findings use status ``new`` and line 1 because M0 signals are path-level,
not line-level; severity is ``critical`` for secret-like paths and
``high`` otherwise):

- GATE-DG-001 policy_path_changed      (file_class == policy)
- GATE-DG-002 workflow_path_changed    (file_class == workflow)
- GATE-DG-003 tool_config_path_changed (file_class == tool_config)
- GATE-DG-004 secret_like_path_changed (file_class == secret_like)
- GATE-DG-005 binary_change            (is_binary)
- GATE-DG-006 oversized_file_change    (additions + deletions exceed
  ``max_file_changes``, default 1000)
- GATE-DG-007 oversized_diff           (UTF-8 byte length of the whole
  diff text exceeds ``max_diff_bytes``, default 524288; anchored to the
  synthetic pseudo-path ``diff``)

Findings are emitted in diff order (per file: classification rule, then
binary, then oversized), with the whole-diff signal last. Fingerprints
are ``"<rule_id>:<path>"`` so identical issues deduplicate naturally.

StageResult digest interpretation
=================================

- ``stage_config_digest``: sha256 over the canonical JSON (sorted keys,
  compact separators) of the DEFAULT ``DiffGuardConfig``.
- ``runtime_config_digest``: the same over the configuration actually
  applied (equal to the stage digest when the default is used).
- ``tool_digest``: ``None`` — Diff Guard is built-in pure logic, not an
  external tool.
- ``evidence_hashes``: the sha256 hexdigest of the diff text.
- ``IntegrityEvent.evidence_hash``: sha256 over
  ``"<rule_id>\\n<path>\\n<detail>"``.
- ``started`` / ``ended``: caller-supplied (default ``None``) so the
  stage stays deterministic and testable.
- The Diff Guard stage is mandatory, so ``required`` is always ``True``;
  ``outcome`` is ``failed`` iff any finding was emitted (M0 never
  emits ``skipped``, ``not_required`` or ``error`` itself).

Parsing rules (fail closed)
===========================

Only git-style unified diffs are supported: each section starts with
``diff --git a/<old> b/<new>``. Recognised extended headers are index,
old mode, new mode, new file mode, deleted file mode, similarity index,
dissimilarity index, rename from/to and copy from/to. ``---``/``+++``
pairs (with ``/dev/null``) carry the authoritative paths; hunks use
``@@ -a[,b] +c[,d] @@`` headers whose line counts are strictly
enforced. ``\\ No newline at end of file`` markers are ignored for
counting. Binary changes are detected via ``Binary files ... differ``
or ``GIT binary patch`` (the payload is skipped). Any structural
deviation, contradictory change markers, or a diff path that is
absolute, drive-prefixed, empty, or contains a ``..`` segment raises
``DiffParseError`` (git never emits such paths, so they are treated as
malformed). Hunk start positions are parsed but not cross-validated
between hunks. C-quoted paths containing spaces are out of M0 scope.

``DiffParseError`` propagates out of ``run_diff_guard``; mapping it to
a ``StageResult`` with outcome ``error`` is the future CLI's job (no
CLI exists in M0). ``FileChange`` is an internal frozen dataclass, not
a wire contract; only the three models in ``gate_core.contracts`` are
contracts.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from gate_core.contracts import Finding, IntegrityEvent, StageResult

FileClass = Literal["policy", "workflow", "tool_config", "secret_like", "other"]
ChangeType = Literal["added", "copied", "deleted", "modified", "renamed"]
_SignalSeverity = Literal["high", "critical"]

STAGE_NAME: str = "diff_guard"
OVERSIZED_DIFF_PATH: str = "diff"
DEFAULT_MAX_FILE_CHANGES: int = 1000
DEFAULT_MAX_DIFF_BYTES: int = 524288

POLICY_BASENAMES: frozenset[str] = frozenset(
    {
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        "NOW.md",
        "REVIEW_REQUEST.md",
        "SECURITY.md",
    }
)
POLICY_EXACT_PATHS: frozenset[str] = frozenset(
    {
        ".github/CODEOWNERS",
        ".github/PULL_REQUEST_TEMPLATE.md",
        ".github/copilot-instructions.md",
    }
)
WORKFLOW_PREFIX: str = ".github/workflows/"
TOOL_CONFIG_PATHS: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        ".pre-commit-config.yaml",
        ".gitignore",
        ".github/dependabot.yml",
        ".devcontainer/devcontainer.json",
    }
)
SECRET_NAME_TOKENS: frozenset[str] = frozenset(
    {
        "secret",
        "credential",
        "passwd",
        "password",
        "private_key",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
    }
)
SECRET_EXACT_BASENAMES: frozenset[str] = frozenset(
    {".env", ".htpasswd", ".netrc", ".npmrc", ".pypirc"}
)
SECRET_EXTENSIONS: frozenset[str] = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"})

_DIFF_GIT_PREFIX: str = "diff --git "
_HUNK_HEADER: re.Pattern[str] = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$")
_WINDOWS_DRIVE: re.Pattern[str] = re.compile(r"[A-Za-z]:")

_CLASS_SIGNALS: dict[FileClass, tuple[str, str, _SignalSeverity, str]] = {
    "policy": (
        "GATE-DG-001",
        "policy_path_changed",
        "high",
        "policy-governed path changed: ",
    ),
    "workflow": (
        "GATE-DG-002",
        "workflow_path_changed",
        "high",
        "CI workflow path changed: ",
    ),
    "tool_config": (
        "GATE-DG-003",
        "tool_config_path_changed",
        "high",
        "tool configuration changed: ",
    ),
    "secret_like": (
        "GATE-DG-004",
        "secret_like_path_changed",
        "critical",
        "secret-like path changed: ",
    ),
}


class DiffParseError(ValueError):
    """Raised when a diff is structurally invalid (fail closed)."""


@dataclass(frozen=True, slots=True)
class FileChange:
    """One changed file parsed from a unified diff (internal data)."""

    old_path: str | None
    new_path: str | None
    change_type: ChangeType
    file_class: FileClass
    is_binary: bool
    additions: int
    deletions: int
    hunk_count: int

    @property
    def primary_path(self) -> str:
        """The current path of the file (old path for deletions)."""
        path = self.new_path if self.new_path is not None else self.old_path
        if path is None:
            raise ValueError("FileChange has neither old_path nor new_path")
        return path


def _require_positive_int(name: str, value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer")


@dataclass(frozen=True, slots=True)
class DiffGuardConfig:
    """Numeric limits for the oversized-change hard signals."""

    max_file_changes: int = DEFAULT_MAX_FILE_CHANGES
    max_diff_bytes: int = DEFAULT_MAX_DIFF_BYTES

    def __post_init__(self) -> None:
        _require_positive_int("max_file_changes", self.max_file_changes)
        _require_positive_int("max_diff_bytes", self.max_diff_bytes)


@dataclass(frozen=True, slots=True)
class DiffGuardResult:
    """Outcome of one Diff Guard run over a unified diff."""

    file_changes: tuple[FileChange, ...]
    findings: tuple[Finding, ...]
    events: tuple[IntegrityEvent, ...]
    stage_result: StageResult


def _is_secret_like_basename(basename: str) -> bool:
    if basename in SECRET_EXACT_BASENAMES:
        return True
    if basename.startswith(".env."):
        return True
    if any(token in basename for token in SECRET_NAME_TOKENS):
        return True
    return any(basename.endswith(extension) for extension in SECRET_EXTENSIONS)


def classify_path(path: str) -> FileClass:
    """Classify a repository-relative path (first match wins)."""
    if path.startswith(WORKFLOW_PREFIX):
        return "workflow"
    raw_basename = path.replace("\\", "/").rsplit("/", 1)[-1]
    if _is_secret_like_basename(raw_basename.lower()):
        return "secret_like"
    if raw_basename in POLICY_BASENAMES or path in POLICY_EXACT_PATHS:
        return "policy"
    if path in TOOL_CONFIG_PATHS:
        return "tool_config"
    return "other"


def _validate_diff_path(path: str) -> None:
    if not path:
        raise DiffParseError("empty diff path")
    if path.startswith(("/", "\\")):
        raise DiffParseError(f"absolute path in diff: {path[:60]!r}")
    if _WINDOWS_DRIVE.match(path) is not None:
        raise DiffParseError(f"Windows drive path in diff: {path[:60]!r}")
    if ".." in path.replace("\\", "/").split("/"):
        raise DiffParseError(f"parent-directory segment in diff path: {path[:60]!r}")


def _strip_ab_prefix(value: str, prefix: str) -> str:
    if not value.startswith(prefix + "/"):
        raise DiffParseError(f"expected '{prefix}/' prefix in diff path: {value[:60]!r}")
    return value[len(prefix) + 1 :]


def _split_diff_git_header(line: str) -> tuple[str, str]:
    body = line[len(_DIFF_GIT_PREFIX) :]
    if not body.startswith("a/"):
        raise DiffParseError(f"malformed 'diff --git' header (no 'a/' source): {line[:60]!r}")
    rest = body[2:]
    separator = rest.find(" b/")
    if separator < 0:
        raise DiffParseError(f"malformed 'diff --git' header (no ' b/' destination): {line[:60]!r}")
    return rest[:separator], rest[separator + 3 :]


class _DiffParser:
    """Line-based, fail-closed parser for git-style unified diffs."""

    def __init__(self, lines: list[str]) -> None:
        self._lines = lines
        self._index = 0

    def _peek(self) -> str | None:
        if self._index < len(self._lines):
            return self._lines[self._index]
        return None

    def _advance(self) -> str | None:
        line = self._peek()
        if line is not None:
            self._index += 1
        return line

    def _error(self, message: str) -> DiffParseError:
        return DiffParseError(f"{message} (line {self._index + 1})")

    def parse(self) -> tuple[FileChange, ...]:
        changes: list[FileChange] = []
        while True:
            line = self._peek()
            if line is None:
                break
            if not line.startswith(_DIFF_GIT_PREFIX):
                raise self._error("expected a 'diff --git' header")
            changes.append(self._parse_section())
        return tuple(changes)

    def _parse_section(self) -> FileChange:
        header = self._advance()
        if header is None:
            raise self._error("missing 'diff --git' header")
        git_old, git_new = _split_diff_git_header(header)

        added_marker = False
        deleted_marker = False
        rename_marker = False
        copy_marker = False
        binary = False
        ended_by_binary = False
        saw_paths = False
        minus_path: str | None = None
        minus_null = False
        plus_path: str | None = None
        plus_null = False
        rename_old: str | None = None
        rename_new: str | None = None
        hunk_count = 0
        additions = 0
        deletions = 0

        while True:
            line = self._peek()
            if line is None or line.startswith(_DIFF_GIT_PREFIX) or line.startswith("@@ "):
                break
            if line == "GIT binary patch":
                binary = True
                ended_by_binary = True
                self._advance()
                self._skip_binary_payload()
                break
            if line.startswith("Binary files ") and line.endswith(" differ"):
                binary = True
                ended_by_binary = True
                self._advance()
                break
            if line.startswith("--- "):
                if saw_paths:
                    raise self._error("duplicate '---' path line")
                minus_null = line == "--- /dev/null"
                minus_path = None if minus_null else _strip_ab_prefix(line[4:], "a")
                self._advance()
                plus_line = self._advance()
                if plus_line is None or not plus_line.startswith("+++ "):
                    raise self._error("expected a '+++' line after a '---' line")
                plus_null = plus_line == "+++ /dev/null"
                plus_path = None if plus_null else _strip_ab_prefix(plus_line[4:], "b")
                saw_paths = True
                continue
            if line.startswith("new file mode "):
                added_marker = True
            elif line.startswith("deleted file mode "):
                deleted_marker = True
            elif line.startswith("rename from "):
                rename_old = line[len("rename from ") :]
                rename_marker = True
            elif line.startswith("rename to "):
                rename_new = line[len("rename to ") :]
                rename_marker = True
            elif line.startswith("copy from "):
                rename_old = line[len("copy from ") :]
                copy_marker = True
            elif line.startswith("copy to "):
                rename_new = line[len("copy to ") :]
                copy_marker = True
            elif not (
                line.startswith("index ")
                or line.startswith("old mode ")
                or line.startswith("new mode ")
                or line.startswith("similarity index ")
                or line.startswith("dissimilarity index ")
            ):
                raise self._error(f"unexpected extended header line: {line[:60]!r}")
            self._advance()

        if not ended_by_binary:
            next_line = self._peek()
            if next_line is not None and next_line.startswith("@@ "):
                if not saw_paths:
                    raise self._error("hunk header without '---/+++' file paths")
                while True:
                    peeked = self._peek()
                    if peeked is None or not peeked.startswith("@@ "):
                        break
                    hunk_additions, hunk_deletions = self._parse_hunk()
                    additions += hunk_additions
                    deletions += hunk_deletions
                    hunk_count += 1
                after = self._peek()
                if after is not None and not after.startswith(_DIFF_GIT_PREFIX):
                    raise self._error("unexpected content after hunk")
            elif saw_paths:
                raise self._error("text file section without hunks")

        if minus_null and plus_null:
            raise self._error("both '---' and '+++' are /dev/null")
        devnull_type: ChangeType | None = None
        if minus_null:
            devnull_type = "added"
        elif plus_null:
            devnull_type = "deleted"
        marker_type: ChangeType | None = None
        if added_marker:
            marker_type = "added"
        elif deleted_marker:
            marker_type = "deleted"
        elif copy_marker:
            marker_type = "copied"
        elif rename_marker:
            marker_type = "renamed"
        if devnull_type is not None and marker_type is not None and devnull_type != marker_type:
            raise self._error("inconsistent change-type markers")
        if devnull_type is not None:
            change_type: ChangeType = devnull_type
        elif marker_type is not None:
            change_type = marker_type
        else:
            change_type = "modified"

        old_path = minus_path if minus_path is not None else rename_old
        if old_path is None:
            old_path = git_old
        new_path = plus_path if plus_path is not None else rename_new
        if new_path is None:
            new_path = git_new

        if change_type == "added" and minus_path is not None:
            raise self._error("'new file' section still declares an old path")
        if change_type == "deleted" and plus_path is not None:
            raise self._error("'deleted file' section still declares a new path")
        if change_type == "added":
            old_path = None
        if change_type == "deleted":
            new_path = None
        if (
            change_type == "modified"
            and saw_paths
            and minus_path is not None
            and plus_path is not None
            and minus_path != plus_path
        ):
            raise self._error("file paths differ without rename/copy markers")

        if old_path is not None:
            _validate_diff_path(old_path)
        if new_path is not None:
            _validate_diff_path(new_path)
        if rename_old is not None:
            _validate_diff_path(rename_old)
        if rename_new is not None:
            _validate_diff_path(rename_new)
        primary_path = new_path if new_path is not None else old_path
        if primary_path is None:
            raise self._error("diff section without any file path")

        return FileChange(
            old_path=old_path,
            new_path=new_path,
            change_type=change_type,
            file_class=classify_path(primary_path),
            is_binary=binary,
            additions=additions,
            deletions=deletions,
            hunk_count=hunk_count,
        )

    def _skip_binary_payload(self) -> None:
        while True:
            line = self._peek()
            if line is None or line.startswith(_DIFF_GIT_PREFIX):
                break
            self._advance()

    def _parse_hunk(self) -> tuple[int, int]:
        header = self._advance()
        if header is None:
            raise self._error("missing hunk header")
        match = _HUNK_HEADER.match(header)
        if match is None:
            raise self._error(f"malformed hunk header: {header[:60]!r}")
        old_count_raw = match.group(2)
        new_count_raw = match.group(4)
        remaining_old = int(old_count_raw) if old_count_raw is not None else 1
        remaining_new = int(new_count_raw) if new_count_raw is not None else 1
        additions = 0
        deletions = 0

        while remaining_old > 0 or remaining_new > 0:
            line = self._advance()
            if line is None:
                raise self._error("truncated hunk: missing lines")
            if line.startswith("\\"):
                continue
            if line.startswith(" "):
                if remaining_old < 1 or remaining_new < 1:
                    raise self._error("hunk exceeds the declared line counts")
                remaining_old -= 1
                remaining_new -= 1
            elif line.startswith("-"):
                if remaining_old < 1:
                    raise self._error("hunk exceeds the declared old-line count")
                remaining_old -= 1
                deletions += 1
            elif line.startswith("+"):
                if remaining_new < 1:
                    raise self._error("hunk exceeds the declared new-line count")
                remaining_new -= 1
                additions += 1
            else:
                raise self._error(f"unexpected line inside hunk: {line[:60]!r}")

        while True:
            peeked = self._peek()
            if peeked is None or not peeked.startswith("\\"):
                break
            self._advance()
        return additions, deletions


def parse_unified_diff(diff_text: str) -> tuple[FileChange, ...]:
    """Parse git-style unified diff text into per-file changes.

    Raises ``DiffParseError`` on any structural deviation (fail closed).
    """
    parser = _DiffParser(diff_text.splitlines())
    return parser.parse()


def _config_digest(config: DiffGuardConfig) -> str:
    payload = json.dumps(
        {
            "max_diff_bytes": config.max_diff_bytes,
            "max_file_changes": config.max_file_changes,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _finding(rule_id: str, severity: _SignalSeverity, path: str, message: str) -> Finding:
    return Finding(
        fingerprint=f"{rule_id}:{path}",
        severity=severity,
        status="new",
        rule_id=rule_id,
        path=path,
        line=1,
        message=message,
    )


def _event(rule_id: str, kind: str, path: str, detail: str) -> IntegrityEvent:
    payload = f"{rule_id}\n{path}\n{detail}"
    return IntegrityEvent(
        event_class="hard",
        kind=kind,
        evidence_hash=hashlib.sha256(payload.encode("utf-8")).hexdigest(),
    )


def run_diff_guard(
    diff_text: str,
    *,
    config: DiffGuardConfig | None = None,
    started: datetime | None = None,
    ended: datetime | None = None,
) -> DiffGuardResult:
    """Run the Diff Guard stage over one unified diff.

    Raises ``DiffParseError`` when the diff is malformed; converting that
    into an ``error`` StageResult is the future CLI's responsibility.
    """
    applied_config = config if config is not None else DiffGuardConfig()
    file_changes = parse_unified_diff(diff_text)

    findings: list[Finding] = []
    events: list[IntegrityEvent] = []
    for change in file_changes:
        path = change.primary_path
        class_signal = _CLASS_SIGNALS.get(change.file_class)
        if class_signal is not None:
            rule_id, kind, severity, message_prefix = class_signal
            findings.append(_finding(rule_id, severity, path, f"{message_prefix}{path}"))
            events.append(_event(rule_id, kind, path, f"class={change.file_class}"))
        if change.is_binary:
            findings.append(_finding("GATE-DG-005", "high", path, f"binary file changed: {path}"))
            events.append(_event("GATE-DG-005", "binary_change", path, "binary=true"))
        changed_lines = change.additions + change.deletions
        if changed_lines > applied_config.max_file_changes:
            message = (
                f"oversized change: {path} has {changed_lines} changed lines "
                f"(limit {applied_config.max_file_changes})"
            )
            detail = f"changes={changed_lines};limit={applied_config.max_file_changes}"
            findings.append(_finding("GATE-DG-006", "high", path, message))
            events.append(_event("GATE-DG-006", "oversized_file_change", path, detail))

    byte_length = len(diff_text.encode("utf-8"))
    if byte_length > applied_config.max_diff_bytes:
        message = (
            f"oversized diff: total {byte_length} bytes (limit {applied_config.max_diff_bytes})"
        )
        detail = f"bytes={byte_length};limit={applied_config.max_diff_bytes}"
        findings.append(_finding("GATE-DG-007", "high", OVERSIZED_DIFF_PATH, message))
        events.append(_event("GATE-DG-007", "oversized_diff", OVERSIZED_DIFF_PATH, detail))

    outcome: Literal["passed", "failed"] = "failed" if findings else "passed"
    stage_result = StageResult(
        stage=STAGE_NAME,
        required=True,
        outcome=outcome,
        tool_digest=None,
        stage_config_digest=_config_digest(DiffGuardConfig()),
        runtime_config_digest=_config_digest(applied_config),
        baseline_ref=None,
        evidence_hashes=(hashlib.sha256(diff_text.encode("utf-8")).hexdigest(),),
        started=started,
        ended=ended,
    )
    return DiffGuardResult(
        file_changes=file_changes,
        findings=tuple(findings),
        events=tuple(events),
        stage_result=stage_result,
    )
