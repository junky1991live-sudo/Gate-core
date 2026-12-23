"""Diff Guard for Gate (M0, Session 2).

Parses a git-style unified diff, classifies every changed file, and emits
hard integrity signals as contract objects. Pure logic: no filesystem
access, no network, no LLM, no server, no database. Input is diff text;
output is validated ``Finding`` / ``IntegrityEvent`` / ``StageResult``
contract data (see ``gate_core.contracts``).

Documented interpretation of the Session 2 (frozen v5.2) brief
===============================================================

File classification (one class per changed file, first match wins; the
order is workflow, git_internals, secret_like, policy, tool_config,
other):

1. ``workflow``     any path under ``.github/workflows/`` or
                    ``.github/actions/**`` (location beats naming: any
                    change there alters CI or re-runs pinned logic).
2. ``git_internals``
                    any path with a ``.git`` path component at any
                    depth (casefolded), or the exact path ``.git``
                    (round-4 review hardening, note 2: ``.git/hooks/*``
                    executes, ``.git/config`` defines aliases that
                    execute arbitrary commands, credential helpers and
                    ``core.hooksPath``, and ``.git/index``/``.git/HEAD``
                    steer the repository's own state — repository
                    internals are never an ordinary source change).
3. ``secret_like``  any directory component named ``secrets``, ``.aws``,
                    ``.ssh`` or ``.gnupg`` (fail closed: such directories
                    hold credentials even when the basename is benign),
                    or a basename heuristic: contains one of
                    secret/credential/passwd/password/private_key/
                    id_rsa/id_ed25519/id_ecdsa; contains one of
                    api_key/apikey/api-key/service_account (the
                    credential-file spellings gate must never let pass
                    as an ordinary change); equals ``.env`` or starts
                    with ``.env.``; equals ``.htpasswd``, ``.netrc``,
                    ``.npmrc`` or ``.pypirc``; or ends with
                    .pem/.key/.p12/.pfx/.jks/.keystore. ``token`` is
                    deliberately excluded to avoid false positives on
                    files such as ``tokenizer.py``. Content-level secret
                    scanning is out of M0 scope (gitleaks covers content
                    in CI).
4. ``policy``       basename equals AGENTS.md, CLAUDE.md, GEMINI.md,
                    NOW.md, REVIEW_REQUEST.md or SECURITY.md (in any
                    directory), or exact path equals
                    ``.github/CODEOWNERS``,
                    ``.github/PULL_REQUEST_TEMPLATE.md`` or
                    ``.github/copilot-instructions.md``.
5. ``tool_config``  basename equals pyproject.toml, uv.lock,
                    conftest.py, ruff.toml, .ruff.toml, mypy.ini,
                    .mypy.ini, tox.ini, pytest.ini, .pytest.ini,
                    pytest.toml, setup.py, setup.cfg, pylintrc, .pylintrc,
                    .flake8, .bandit, pyrightconfig.json, requirements.txt,
                    Makefile, .coveragerc, noxfile.py, poetry.lock,
                    Pipfile, Pipfile.lock, .gitlab-ci.yml, .gitleaksignore,
                    sitecustomize.py, usercustomize.py, .gitattributes,
                    gitleaks.toml, .gitleaks.toml, .gitleaks.yaml,
                    .gitleaks.yml or .gitleaks.json (in any directory;
                    round-3 review hardening added the pyright/pytest/
                    bandit/pip/poetry/nos/coverage/requirements/CI
                    surfaces the review found missing; round-4 (note 3)
                    added ``.pytest.ini`` — over-covering a plausible
                    hidden spelling is the fail-closed direction, like
                    ``.ruff.toml``/``.mypy.ini``/``.pylintrc``), ends with
                    ``.pth``, exact path equals .pre-commit-config.yaml,
                    .gitignore, ``.github/dependabot.yml``,
                    ``.github/dependabot.yaml``, ``.dependabot/config.yml``
                    or ``.devcontainer/devcontainer.json``, or (round-4,
                    note 2) ANY other path under the ROOT ``.github``
                    directory (``.github`` itself included): that
                    directory is GitHub's CI/governance surface, so every
                    change in it is at least a tool-config signal while
                    workflow/policy/dependabot files keep their stronger
                    classes. NESTED ``.github`` directories stay inert
                    (``pkg/.github/…`` — pinned: only the root one is
                    the governance surface).
6. ``other``        everything else (source, tests, docs, assets).

Round-3 review hardening (N15 false positive): the secret-like BASENAME
heuristic exempts test-surface files (``test_*.py``/``*_test.py``/
``conftest.py`` basenames) — ``tests/test_api_key.py`` is test code
about a credential, not a credential; a secret-like DIRECTORY
component still wins (``secrets/test_api_key.py``), location beats
naming, fail closed. The ``service-account`` hyphen spelling joins the
underscore variant as a credential token.

Test-execution surfaces are additionally protected by change-type
rules (GATE-DG-009 below), not by classification: a test file keeps
file class ``other`` while its deletion or weakening is still a hard
signal.

Case and depth policy (documented decision, fail closed)
--------------------------------------------------------
All classification comparisons use Unicode case folding
(``str.casefold``, strictly stronger than lowercasing): on
case-insensitive filesystems (macOS, Windows) ``PYPROJECT.TOML`` or
``.GITHUB/WORKFLOWS/ci.yml`` resolve to the same protected locations,
and spoofed spellings such as ``.ßh`` or a long-s ``U+017F`` in place
of ``s`` (which fold to ``.ssh`` and ``secrets``) are classified as
their protected class, never as ``other``. Depth: policy basenames match at any depth (they govern
wherever they sit); pyproject.toml, uv.lock, conftest.py, the lint/
type/test tool configs, sitecustomize.py, usercustomize.py, .pth files
and the gitleaks configs match at any depth because a nested manifest,
conftest or config still gates that subtree's build, collection or
tool behaviour (ruff, mypy, pytest, tox and setuptools all discover
their configs per directory, a conftest.py anywhere executes during
collection, and a .pth file anywhere on the path executes at startup —
fail closed, every depth signals); .pre-commit-config.yaml, .gitignore,
the dependabot configs and .devcontainer/devcontainer.json stay
root-exact because nested instances are either inert (pre-commit and
dependabot only read the root configuration) or ordinary git behaviour
(per-directory .gitignore files) and would only add noise.

Renames and copies (documented decision)
----------------------------------------
Every path source of a section is classified: the ``diff --git`` a/ and
b/ paths, rename/copy from/to, ``---``/``+++`` paths and binary-differ
paths feed one union (defence in depth, so a protected/secret/workflow
path in any single source is caught even if every other source looks
benign); the file class is the earliest match in the order above across
those sources, and the finding anchors to the source that produced that
class (``FileChange.signal_path``), so renaming ``.env`` away to a benign
name still signals on ``.env``. When several sources are protected with
different classes, the earlier class in the order is reported and the
others are subsumed (the stage fails either way).

Hard signals (each emits one ``Finding`` plus one hard ``IntegrityEvent``;
findings use status ``new`` and line 1 because M0 signals are path-level,
not line-level; severity is ``critical`` for secret-like paths and
``high`` otherwise):

- GATE-DG-001 policy_path_changed      (file_class == policy)
- GATE-DG-002 workflow_path_changed    (file_class == workflow)
- GATE-DG-003 tool_config_path_changed (file_class == tool_config)
- GATE-DG-004 secret_like_path_changed (file_class == secret_like)
- GATE-DG-011 git_internals_changed    (file_class == git_internals;
  round-4 review hardening, note 2)
- GATE-DG-005 binary_change            (is_binary)
- GATE-DG-006 oversized_file_change    (additions + deletions exceed
  ``max_file_changes``, default 1000)
- GATE-DG-007 oversized_diff           (UTF-8 byte length of the whole
  diff text exceeds ``max_diff_bytes``, default 524288; anchored to the
  synthetic pseudo-path ``diff``)
- GATE-DG-009 tests_weakened_or_deleted (a test-surface file — any
  ``test_*.py``/``*_test.py``/``conftest.py`` basename at any depth —
  is deleted, renamed
  out of the test surface, or modified with removed lines; severity
  ``critical`` for deletion and rename-away, ``high`` for in-place
  line removal; the finding anchors to the test path being lost).
  Round-3 review hardening (Perplexity blocker 1 / B3 / N12): a
  rename that keeps a test-named basename but leaves the ``tests``
  tree (``tests/test_gate.py`` to ``archive/test_gate.py``, or
  ``tests/conftest.py`` to ``docs/conftest.py``) is ``critical`` too,
  and a gutting rename (test lines stripped while the file stays in
  the tree) or a disabling marker ADDED to an existing test file —
  ``pytestmark = pytest.mark.skip``, ``@pytest.mark.skip/skipif/xfail``,
  ``pytest.skip``/``pytest.xfail``/``pytest.importorskip``,
  ``collect_ignore``/``collect_ignore_glob``, ``@unittest.skip``,
  ``sys.exit(0)``/``raise SystemExit``, an early bare ``return`` — is
  ``high``. Round-4 review hardening (note 5) closes the remaining
  content-level evasions: the marker rule now also covers a rename
  INSIDE the tests tree that adds a disabling marker without removing
  a line (the file survives, the suite just stops running it), an
  added empty ``@pytest.mark.parametrize(..., [])`` list (a test that
  can never run) joins the weakening markers, and REMOVED ASSERTION
  lines (``assert ...`` / ``self.assertX(...)``) are named in the
  message — ``test surface weakened (assertion removed or weakened)``
  — so a weakened comparison (``assert x == 1`` to ``assert x is not
  None``) is visible as assertion erosion, not just line churn. A
  brand-new test file, a non-test path and ordinary additions carry
  no signal.
  Deleting or quietly weakening tests is exactly how an agent erodes
  the gate, so none of it may pass as an ordinary change. Files under
  a tests directory that are not test-named (``tests/core.py``) stay
  ordinary changes — the pinned property suite treats them as source.
- GATE-DG-010 suppression_added (an added line carries an inline
  suppression — ``# noqa``, ``# nosec``, ``# type: ignore`` or
  ``# pyright: ignore``): severity ``medium`` plus an ``info``
  IntegrityEvent. Round-3 review hardening (Perplexity major): a
  suppression must be visible evidence in the report, never
  invisible — but medium never fails the stage, because a visible
  suppression is a human decision point, not a hidden pass.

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
``diff --git a/<old> b/<new>``. The input is split on ``\n`` only: CR,
vertical tab, form feed, NEL (U+0085) and the Unicode line separators
(U+2028, U+2029) are ordinary characters inside lines, never line
boundaries; the trailing empty line produced by a final newline is
ignored. An empty diff (empty after dropping that trailing newline)
raises ``DiffParseError`` — an empty input must never parse into a
green result. A ``diff --git`` header with no lines at all after it
(a bare section) also raises; mode-only and pure rename/copy sections
remain valid.

Recognised extended headers are index, old mode, new mode, new file
mode, deleted file mode, similarity index, dissimilarity index, rename
from/to and copy from/to. Every extended-header kind may appear at most
once (a second '---'/'+++' pair, a repeated 'index', 'new file mode' or
'rename from' line, and a stray '+++' without a '---' all raise), and
every path-bearing line is cross-checked against the
``diff --git a/<old> b/<new>`` header: the '---' path must equal
``<old>``, the '+++' path ``<new>``, the rename/copy paths their
header side, and 'new file'/'deleted file' headers must be pure (old
equals new). ``/dev/null`` is valid only on the '---' side of a section
that also carries ``new file mode`` and on the '+++' side of one that
also carries ``deleted file mode``, so it can never mask a rename/copy
or header path mismatch. Extended headers may appear only before the
'---'/'+++' lines: any marker after the path lines is a grammar
violation and raises (marker order is part of the grammar, fail
closed). Contradictory marker combinations raise: ``new file mode``
with ``deleted file mode``, rename with copy, creation or deletion
combined with rename/copy, and a ``rename from`` without a ``rename to``
(likewise for copies). Hunks use ``@@ -a[,b] +c[,d] @@`` headers whose
line counts are strictly enforced; counts too large for Python's
integer-string conversion raise ``DiffParseError`` rather than leaking
``ValueError``, and diff text that cannot be encoded as UTF-8 (lone
surrogates) raises ``DiffParseError`` rather than leaking
``UnicodeEncodeError``. ``\\ No newline at end of file`` is
accepted only as that exact literal line; any variant (extra trailing
characters, different wording or casing) raises rather than being
treated as the marker.

The ``diff --git`` header line, every extended-header line, hunk headers
and binary payload lines must consist of printable characters; control
characters (NUL, TAB, CR, ...) anywhere in those structural lines
raise. The split of the header at the first `` b/`` is unambiguous:
if the remainder contains another `` b/`` (e.g. a path containing a
space-b sequence crafted to mislead the split), the header is
rejected as ambiguous rather than guessed.

Diff paths must be canonical: every character must be printable (no
control characters such as tab, CR, NUL or NEL anywhere, no zero-width
or unassigned code points — git C-quotes such paths, and quoted paths
are decoded as documented below, then face this validation unchanged),
no empty ``/`` segment (``//``, leading or
trailing slash), no ``.`` or ``..`` segment, no leading or trailing
space, no backslash (a backslash is a path-separator spoofing attempt,
rejected outright rather than normalised), and no absolute or
Windows-drive prefix. Non-canonical paths raise ``DiffParseError``:
they are rejected, never silently normalised, so
``.github//workflows/ci.yml`` or ``pyproject.toml`` followed by an
actual TAB can never pass as ``other``.

Round-4 review hardening (note 2): ``classify_path`` — the PUBLIC
classification entry point — enforces the same canonical contract on
its own input and raises ``ValueError`` on a non-canonical path
(``_data/../.github/workflows/ci.yml``, ``src\\a.py``, ``/etc/passwd``,
an empty string, ...). The parser's validation protects every path
the parser produces; the classifier's own check closes the direct
entry point, so no caller can hand a traversal or spoofed path to the
classifier and get a benign-looking basename verdict — classification
never silently normalises either (the union over multiple path
sources is unchanged: those sources are parser-validated paths).

Binary changes are detected via ``Binary files <a/old> and <b/new>
differ`` or ``GIT binary patch``. For the ``differ`` form both
referenced paths are parsed, validated for canonicality and
cross-checked against the section's own paths (including ``/dev/null``
sides matching the new/deleted markers); a binary marker after the
'---/+++' text paths raises, as do duplicate binary markers. A
``GIT binary patch`` payload must be structurally complete: a
``literal <n>`` or ``delta <n>`` header line, then printable payload
lines, terminated by an empty line (truncation, a malformed payload
header or a non-printable payload line raises). Hunk start positions
are parsed but not cross-validated between hunks.

C-quoted paths (documented decoding)
------------------------------------
git quotes any path containing bytes outside the printable ASCII
range (and any path with quotes, backslashes or control characters):
``diff --git "a/src/caf\303\251.py" "b/src/caf\303\251.py"``. Quoted
path tokens in the ``diff --git`` header, the ``---``/``+++`` lines,
the rename/copy from/to lines and the binary-differ line are decoded
— octal UTF-8 byte escapes (one to three octal digits, masked to one
byte) plus the standard C escapes — and the decoded path then faces
exactly the same canonical validation as an unquoted one: decoding
widens the accepted alphabet (non-ASCII, spaces), never the
fail-closed rules. An invalid escape, an unterminated quote or bytes
that are not valid UTF-8 raise ``DiffParseError`` — never a
half-decoded path in a finding.

``DiffParseError`` propagates out of ``run_diff_guard``; the Session 5
CLI (``gate_core.cli``) maps it to a ``StageResult`` with outcome
``error``. ``FileChange`` is an internal frozen dataclass, not
a wire contract; only the three models in ``gate_core.contracts`` are
contracts.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Literal

from gate_core.contracts import Finding, IntegrityEvent, StageResult

FileClass = Literal["policy", "workflow", "git_internals", "tool_config", "secret_like", "other"]
ChangeType = Literal["added", "copied", "deleted", "modified", "renamed"]
_SignalSeverity = Literal["medium", "high", "critical"]
_WeakeningReason = Literal["lines", "assertions", "markers"]

STAGE_NAME: str = "diff_guard"
OVERSIZED_DIFF_PATH: str = "diff"
DEFAULT_MAX_FILE_CHANGES: int = 1000
DEFAULT_MAX_DIFF_BYTES: int = 524288

#: Path components that mark repository-internals tampering (round-4
#: review hardening, note 2). Casefolded spellings: a ``.git`` component
#: at ANY depth (nested worktrees/submodules carry their own) or the
#: exact path ``.git`` (the gitdir pointer file).
GIT_INTERNALS_COMPONENTS: frozenset[str] = frozenset({".git"})

#: The root GitHub governance directory (round-4 review hardening,
#: note 2): anything under the ROOT ``.github`` that no stronger rule
#: already claimed is at least a tool-config change. Casefolded.
GITHUB_ROOT: str = ".github"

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
WORKFLOW_PREFIXES: tuple[str, ...] = (".github/workflows/", ".github/actions/")
TOOL_CONFIG_PATHS: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        ".pre-commit-config.yaml",
        ".gitignore",
        ".github/dependabot.yml",
        ".github/dependabot.yaml",
        ".dependabot/config.yml",
        ".devcontainer/devcontainer.json",
    }
)
TOOL_CONFIG_BASENAMES: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        "conftest.py",
        "ruff.toml",
        ".ruff.toml",
        "mypy.ini",
        ".mypy.ini",
        "tox.ini",
        "pytest.ini",
        ".pytest.ini",
        "setup.py",
        "setup.cfg",
        "pylintrc",
        ".flake8",
        "sitecustomize.py",
        "usercustomize.py",
        ".gitattributes",
        "gitleaks.toml",
        ".gitleaks.toml",
        ".gitleaks.yaml",
        ".gitleaks.yml",
        ".gitleaks.json",
        # Round-3 review hardening (Perplexity major): the remaining
        # build/tool-config surfaces a diff may never quietly touch.
        # Entries are casefolded spellings (classification compares the
        # casefolded basename), so every case variant is covered.
        "pyrightconfig.json",
        "pytest.toml",
        ".bandit",
        "requirements.txt",
        "makefile",
        ".coveragerc",
        "noxfile.py",
        "poetry.lock",
        "pipfile",
        "pipfile.lock",
        ".gitlab-ci.yml",
        ".gitleaksignore",
        ".pylintrc",
    }
)
TOOL_CONFIG_EXTENSIONS: frozenset[str] = frozenset({".pth"})
SECRET_DIR_NAMES: frozenset[str] = frozenset({"secrets", ".aws", ".ssh", ".gnupg"})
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
        "api_key",
        "apikey",
        "api-key",
        "service_account",
        "service-account",
    }
)
SECRET_EXACT_BASENAMES: frozenset[str] = frozenset(
    {".env", ".htpasswd", ".netrc", ".npmrc", ".pypirc"}
)
SECRET_EXTENSIONS: frozenset[str] = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"})

_POLICY_BASENAMES_CASEFOLDED: frozenset[str] = frozenset(
    name.casefold() for name in POLICY_BASENAMES
)
_POLICY_EXACT_PATHS_CASEFOLDED: frozenset[str] = frozenset(
    path.casefold() for path in POLICY_EXACT_PATHS
)
_TOOL_CONFIG_PATHS_CASEFOLDED: frozenset[str] = frozenset(
    path.casefold() for path in TOOL_CONFIG_PATHS
)
_CLASS_ORDER: tuple[FileClass, ...] = (
    "workflow",
    "git_internals",
    "secret_like",
    "policy",
    "tool_config",
    "other",
)

_DIFF_GIT_PREFIX: str = "diff --git "
_HUNK_HEADER: re.Pattern[str] = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$")
_WINDOWS_DRIVE: re.Pattern[str] = re.compile(r"[A-Za-z]:")
_BINARY_PAYLOAD_HEADER: re.Pattern[str] = re.compile(r"^(?:literal|delta) \d+$")
_NO_NEWLINE_MARKER: str = "\\ No newline at end of file"

# Round-3 review hardening (Perplexity blocker 1 / B3 / N12): added
# lines that would disable or truncate test execution inside an
# EXISTING test file. Pure marker additions are the quiet way to erode
# the gate — the file still exists, the suite just stops running.
# Round-4 (note 5) adds the empty-parametrize marker: a test decorated
# with an empty parameter list can never run.
_TEST_WEAKENING_MARKERS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*pytestmark\s*=\s*pytest\.mark\.(?:skip|xfail)\b"),
    re.compile(r"^\s*@pytest\.mark\.(?:skip|skipif|xfail)\b"),
    re.compile(r"\bpytest\.skip\s*\("),
    re.compile(r"\bpytest\.xfail\s*\("),
    re.compile(r"\bpytest\.importorskip\s*\("),
    re.compile(r"^\s*collect_ignore(?:_glob)?\s*="),
    re.compile(r"^\s*@unittest\.skip\b"),
    re.compile(r"^\s*sys\.exit\s*\("),
    re.compile(r"^\s*raise\s+SystemExit\b"),
    re.compile(r"^\s*return(?:\s+None)?\s*$"),
    re.compile(r"^\s*@pytest\.mark\.parametrize\b[^\n]*\[\s*\]"),
)

# Round-4 review hardening (note 5): REMOVED lines that carried an
# assertion. A deletion in a test file already signals (high), but the
# reviewer asked that removed or weakened ASSERTIONS be visible as
# assertion erosion — so the weakening message distinguishes a lost
# `assert x == 3` (or a unittest/pytest `self.assertX(...)` call) from
# ordinary line churn like a removed comment.
_REMOVED_ASSERTION_MARKERS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*assert\b"),
    re.compile(r"\.assert\w+\s*\("),
)

# Round-3 review hardening (Perplexity major): inline suppressions must
# never be invisible. One added line carrying any of the four families
# (lint noqa, bandit nosec, type: ignore, pyright: ignore) is a visible
# finding plus an info event — visible evidence, never a silent pass.
_SUPPRESSION_MARKER: re.Pattern[str] = re.compile(
    r"#\s*(?:noqa|nosec|type:\s*ignore|pyright:\s*ignore)"
)

# The signal table is module-level shared state every run consults (rule
# id, kind, severity, message prefix per file class), so it is a read-only
# mapping: no in-process caller can rewrite the taxonomy of later runs
# (Session 5 round-2 hardening — the same treatment DECISION_STRICTNESS and
# the static severity maps already carry).
_CLASS_SIGNALS: Mapping[FileClass, tuple[str, str, _SignalSeverity, str]] = MappingProxyType(
    {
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
        "git_internals": (
            "GATE-DG-011",
            "git_internals_changed",
            "high",
            "repository internals changed: ",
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
)


class DiffParseError(ValueError):
    """Raised when a diff is structurally invalid (fail closed)."""


@dataclass(frozen=True, slots=True)
class FileChange:
    """One changed file parsed from a unified diff (internal data).

    ``added_lines`` carries the added hunk lines (leading ``+`` stripped)
    — round-3 review hardening — so the test-weakening and
    inline-suppression rules can inspect exactly what the diff adds
    without re-reading the text. ``removed_lines`` (round-4, note 5)
    carries the removed hunk lines (leading ``-`` stripped) the same
    way, so assertion-removal detection inspects content, not just
    the deletion count.
    """

    old_path: str | None
    new_path: str | None
    change_type: ChangeType
    file_class: FileClass
    is_binary: bool
    additions: int
    deletions: int
    hunk_count: int
    added_lines: tuple[str, ...] = ()
    removed_lines: tuple[str, ...] = ()

    @property
    def primary_path(self) -> str:
        """The current path of the file (old path for deletions)."""
        path = self.new_path if self.new_path is not None else self.old_path
        if path is None:
            raise ValueError("FileChange has neither old_path nor new_path")
        return path

    @property
    def signal_path(self) -> str:
        """The path anchoring hard signals: the side whose class won.

        Equals ``primary_path`` except for renames/copies where only the
        old side is protected; then it is the protected old side.
        """
        if self.new_path is not None and classify_path(self.new_path) == self.file_class:
            return self.new_path
        path = self.old_path if self.old_path is not None else self.new_path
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


def _union_file_class(*paths: str | None) -> FileClass:
    """First-match-wins class across every path source of a change.

    Defence in depth: the caller feeds the 'diff --git' header paths,
    rename/copy from/to, '---'/'+++' paths and binary-differ paths, so a
    protected path appearing in any single source is caught even if
    every other source looks benign.
    """
    best: FileClass | None = None
    best_rank = len(_CLASS_ORDER)
    for path in paths:
        if path is None:
            continue
        candidate = classify_path(path)
        rank = _CLASS_ORDER.index(candidate)
        if best is None or rank < best_rank:
            best = candidate
            best_rank = rank
    return "other" if best is None else best


def classify_path(path: str) -> FileClass:
    """Classify a repository-relative path (first match wins).

    Comparisons use Unicode case folding (``str.casefold``, strictly
    stronger than lowercasing) and ``pyproject.toml``/``uv.lock`` match
    at any depth; see the module docstring for the full policy.

    Round-4 review hardening (note 2): the path itself must be
    CANONICAL — non-empty, relative, POSIX, printable, with no empty
    ``//`` segment, no ``.`` or ``..`` segment, no backslash, no
    Windows-drive prefix and no leading or trailing space. A
    non-canonical path raises ``ValueError``: a traversal such as
    ``_data/../.github/workflows/ci.yml`` must never classify by its
    benign-looking basename. Classification rejects, never silently
    normalises — the parser's own discipline, applied to the public
    classification entry point.

    Round-3 review hardening (N15 false positive): the secret-like
    BASENAME heuristic exempts test-surface files (``test_*.py`` /
    ``*_test.py`` / ``conftest.py``) — a test file named after the
    credential it tests (``tests/test_api_key.py``) is test code, not a
    secret. A secret-like DIRECTORY component still wins outright
    (``secrets/test_api_key.py``): location beats naming, fail closed.

    Round-4 review hardening (note 2): any ``.git`` component (or the
    exact path ``.git``) is ``git_internals`` — repository control
    plane: hooks execute, config redefines tool behaviour — and any
    other path under the ROOT ``.github`` directory is at least
    ``tool_config`` (the governance surface; NESTED ``.github``
    directories stay inert).
    """
    reason = _non_canonical_path_reason(path)
    if reason is not None:
        raise ValueError(
            f"classify_path requires a canonical relative path ({reason}): {path[:60]!r}"
        )
    casefolded = path.casefold()
    if casefolded.startswith(WORKFLOW_PREFIXES):
        return "workflow"
    segments = casefolded.split("/")
    if any(segment in GIT_INTERNALS_COMPONENTS for segment in segments):
        return "git_internals"
    if len(segments) > 1 and any(segment in SECRET_DIR_NAMES for segment in segments[:-1]):
        return "secret_like"
    basename = segments[-1]
    if not _is_test_surface_path(path) and _is_secret_like_basename(basename):
        return "secret_like"
    if basename in _POLICY_BASENAMES_CASEFOLDED or casefolded in _POLICY_EXACT_PATHS_CASEFOLDED:
        return "policy"
    if (
        basename in TOOL_CONFIG_BASENAMES
        or casefolded in _TOOL_CONFIG_PATHS_CASEFOLDED
        or any(basename.endswith(extension) for extension in TOOL_CONFIG_EXTENSIONS)
    ):
        return "tool_config"
    if casefolded == GITHUB_ROOT or casefolded.startswith(GITHUB_ROOT + "/"):
        return "tool_config"
    return "other"


def _is_test_surface_path(path: str) -> bool:
    """True when a path belongs to the test-execution surface.

    Fail closed by naming: any ``test_*.py``/``*_test.py``/
    ``conftest.py`` basename at any depth — deleting or weakening any
    of it erodes the gate's own evidence. A non-test-named file under
    a tests directory (``tests/core.py``) stays an ordinary change,
    exactly as the pinned property suite treats it. Comparisons use
    the same Unicode case folding as classification.
    """
    if not path:
        return False
    basename = path.replace("\\", "/").casefold().split("/")[-1]
    if basename == "conftest.py":
        return True
    if basename.startswith("test_") and basename.endswith(".py"):
        return True
    return basename.endswith("_test.py")


def _in_tests_tree(path: str | None) -> bool:
    """True when a path sits inside a ``tests`` directory component.

    The canonical collection surface (pytest's ``testpaths``) is the
    ``tests`` tree: a rename that keeps a test-named basename but moves
    the file OUT of the tree (``tests/test_gate.py`` to
    ``archive/test_gate.py``, or ``tests/conftest.py`` to
    ``docs/conftest.py``) removes it from the suite exactly like a
    deletion would — that is test weakening, not bookkeeping. A root
    file (no directory components) is not in the tree.
    """
    if path is None:
        return False
    components = path.replace("\\", "/").casefold().split("/")
    return any(component == "tests" for component in components[:-1])


def _has_test_weakening_marker(added_lines: tuple[str, ...]) -> bool:
    """True when any ADDED line disables or truncates test execution."""
    return any(marker.search(line) for line in added_lines for marker in _TEST_WEAKENING_MARKERS)


def _has_removed_assertions(removed_lines: tuple[str, ...]) -> bool:
    """True when any REMOVED line carried an assertion (round-4, note 5).

    ``assert ...`` statements and unittest/pytest class-based assert
    calls (``self.assertEqual(...)``) are the substance of a test: a
    diff that removes one (or weakens it into a weaker comparison) is
    assertion erosion, not just line churn.
    """
    return any(
        marker.search(line) for line in removed_lines for marker in _REMOVED_ASSERTION_MARKERS
    )


def _non_canonical_path_reason(path: str) -> str | None:
    """The first reason ``path`` is not canonical, or ``None`` (round-4).

    One shared check order for the parser (``_validate_diff_path``) and
    the public classifier (``classify_path``): empty, backslash,
    absolute, Windows drive, leading/trailing space, empty segment,
    parent-directory segment, current-directory segment, non-printable.
    Returns the reason token; callers map it to their own message.
    """
    if not path:
        return "empty path"
    if "\\" in path:
        return "backslash in path"
    if path.startswith("/"):
        return "absolute path"
    if _WINDOWS_DRIVE.match(path) is not None:
        return "Windows drive path"
    if path[0] == " " or path[-1] == " ":
        return "leading or trailing space"
    segments = path.split("/")
    if any(segment == "" for segment in segments):
        return "empty path segment"
    if ".." in segments:
        return "parent-directory segment"
    if "." in segments:
        return "current-directory segment"
    if not path.isprintable():
        return "non-printable character"
    return None


# The parser's exact message per reason token (pinned by the test
# suite's ``match=`` assertions; the shared helper only decides WHICH
# reason fires, never how the message reads).
_DIFF_PATH_MESSAGES: Mapping[str, str] = MappingProxyType(
    {
        "empty path": "empty diff path",
        "backslash in path": "backslash in diff path",
        "absolute path": "absolute path in diff",
        "Windows drive path": "Windows drive path in diff",
        "leading or trailing space": "leading or trailing space in diff path",
        "empty path segment": "empty path segment in diff",
        "parent-directory segment": "parent-directory segment in diff path",
        "current-directory segment": "current-directory segment in diff path",
        "non-printable character": "non-printable character in diff path",
    }
)


def _validate_diff_path(path: str) -> None:
    reason = _non_canonical_path_reason(path)
    if reason is None:
        return
    message = _DIFF_PATH_MESSAGES[reason]
    if reason == "empty path":
        raise DiffParseError(message)
    raise DiffParseError(f"{message}: {path[:60]!r}")


def _strip_ab_prefix(value: str, prefix: str) -> str:
    if not value.startswith(prefix + "/"):
        raise DiffParseError(f"expected '{prefix}/' prefix in diff path: {value[:60]!r}")
    return value[len(prefix) + 1 :]


_C_ESCAPE_BYTES: Mapping[str, bytes] = MappingProxyType(
    {
        "a": b"\x07",
        "b": b"\x08",
        "t": b"\x09",
        "n": b"\x0a",
        "v": b"\x0b",
        "f": b"\x0c",
        "r": b"\x0d",
        '"': b'"',
        "\\": b"\\",
    }
)


def _take_quoted_token(text: str) -> tuple[str, str]:
    """Take one fully quoted token from ``text`` (which starts with ``"``)."""
    close = text.find('"', 1)
    if close < 0:
        raise DiffParseError(
            f"unterminated quoted diff path (missing closing quote): {text[:60]!r}"
        )
    return text[: close + 1], text[close + 1 :]


def _unquote_git_path(value: str) -> str:
    """Decode one git C-quoted path token; unquoted values pass through.

    Fail closed: an invalid escape, an unterminated quote or bytes that
    are not valid UTF-8 raise ``DiffParseError`` — never a half-decoded
    path. The decoded path faces the same canonical validation as an
    unquoted one; decoding widens the accepted alphabet (non-ASCII,
    spaces), never the fail-closed rules.
    """
    if not value.startswith('"'):
        return value
    token, rest = _take_quoted_token(value)
    if rest:
        raise DiffParseError(f"trailing characters after a quoted diff path: {rest[:60]!r}")
    body = token[1:-1]
    data = bytearray()
    index = 0
    while index < len(body):
        char = body[index]
        if char != "\\":
            data.extend(char.encode("utf-8"))
            index += 1
            continue
        index += 1
        if index >= len(body):
            raise DiffParseError(f"trailing backslash in quoted diff path: {token[:60]!r}")
        escaped = body[index]
        if escaped in _C_ESCAPE_BYTES:
            data.extend(_C_ESCAPE_BYTES[escaped])
            index += 1
            continue
        if escaped in "01234567":
            digits = ""
            while index < len(body) and len(digits) < 3 and body[index] in "01234567":
                digits += body[index]
                index += 1
            data.append(int(digits, 8) & 0xFF)
            continue
        raise DiffParseError(f"invalid escape in quoted diff path: {escaped!r} in {token[:60]!r}")
    try:
        return bytes(data).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DiffParseError(f"quoted diff path is not valid UTF-8: {exc}") from exc


def _split_diff_git_header(line: str) -> tuple[str, str]:
    body = line[len(_DIFF_GIT_PREFIX) :]
    if body.startswith('"'):
        # C-quoted paths: two quoted tokens, nothing else on the line.
        old_token, rest = _take_quoted_token(body)
        if not rest.startswith(" "):
            raise DiffParseError(f"malformed quoted 'diff --git' header: {line[:60]!r}")
        candidate = rest[1:]
        if not candidate.startswith('"'):
            raise DiffParseError(f"malformed quoted 'diff --git' header: {line[:60]!r}")
        new_token, remainder = _take_quoted_token(candidate)
        if remainder:
            raise DiffParseError(
                f"trailing characters after quoted paths in 'diff --git' header: {remainder[:60]!r}"
            )
        return (
            _strip_ab_prefix(_unquote_git_path(old_token), "a"),
            _strip_ab_prefix(_unquote_git_path(new_token), "b"),
        )
    if not body.startswith("a/"):
        raise DiffParseError(f"malformed 'diff --git' header (no 'a/' source): {line[:60]!r}")
    rest = body[2:]
    separator = rest.find(" b/")
    if separator < 0:
        raise DiffParseError(f"malformed 'diff --git' header (no ' b/' destination): {line[:60]!r}")
    remainder = rest[separator + 3 :]
    if remainder.find(" b/") >= 0:
        raise DiffParseError(f"ambiguous ' b/' separator in 'diff --git' header: {line[:60]!r}")
    return rest[:separator], remainder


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
        if not header.isprintable():
            raise self._error(f"non-printable character in 'diff --git' header: {header[:60]!r}")
        git_old, git_new = _split_diff_git_header(header)

        added_marker = False
        deleted_marker = False
        rename_marker = False
        copy_marker = False
        binary = False
        ended_by_binary = False
        saw_paths = False
        content_lines = 0
        differ_old: str | None = None
        differ_new: str | None = None
        saw_differ_line = False
        minus_path: str | None = None
        minus_null = False
        plus_path: str | None = None
        plus_null = False
        rename_old: str | None = None
        rename_new: str | None = None
        hunk_count = 0
        additions = 0
        deletions = 0
        seen_kinds: set[str] = set()

        while True:
            line = self._peek()
            if line is None or line.startswith(_DIFF_GIT_PREFIX) or line.startswith("@@ "):
                break
            if line == "GIT binary patch":
                if "binary" in seen_kinds:
                    raise self._error("duplicate binary marker")
                seen_kinds.add("binary")
                binary = True
                ended_by_binary = True
                self._advance()
                content_lines += 1
                self._parse_git_binary_payload()
                break
            if line.startswith("Binary files ") and line.endswith(" differ"):
                if "binary" in seen_kinds:
                    raise self._error("duplicate binary marker")
                seen_kinds.add("binary")
                if saw_paths:
                    raise self._error("binary marker after '---/+++' text paths")
                binary = True
                ended_by_binary = True
                differ_old, differ_new = self._parse_binary_differ_line(line)
                saw_differ_line = True
                self._advance()
                content_lines += 1
                break
            if not line.isprintable():
                raise self._error(f"non-printable character in header line: {line[:60]!r}")
            if line.startswith("--- "):
                if saw_paths:
                    raise self._error("duplicate '---' path line")
                minus_null = line == "--- /dev/null"
                minus_path = (
                    None if minus_null else _strip_ab_prefix(_unquote_git_path(line[4:]), "a")
                )
                self._advance()
                plus_line = self._advance()
                if plus_line is None or not plus_line.startswith("+++ "):
                    raise self._error("expected a '+++' line after a '---' line")
                plus_null = plus_line == "+++ /dev/null"
                plus_path = (
                    None if plus_null else _strip_ab_prefix(_unquote_git_path(plus_line[4:]), "b")
                )
                saw_paths = True
                content_lines += 2
                continue
            if line.startswith("+++ "):
                raise self._error("stray '+++' line without a preceding '---' line")
            kind = (
                "index"
                if line.startswith("index ")
                else "old mode"
                if line.startswith("old mode ")
                else "new mode"
                if line.startswith("new mode ")
                else "new file"
                if line.startswith("new file mode ")
                else "deleted file"
                if line.startswith("deleted file mode ")
                else "rename from"
                if line.startswith("rename from ")
                else "rename to"
                if line.startswith("rename to ")
                else "copy from"
                if line.startswith("copy from ")
                else "copy to"
                if line.startswith("copy to ")
                else "similarity"
                if line.startswith(("similarity index ", "dissimilarity index "))
                else None
            )
            if kind is None:
                raise self._error(f"unexpected extended header line: {line[:60]!r}")
            if saw_paths:
                raise self._error(f"extended header after '---/+++' path lines: {line[:60]!r}")
            if kind in seen_kinds:
                raise self._error(f"duplicate '{kind}' extended header line")
            seen_kinds.add(kind)
            if kind == "new file":
                added_marker = True
            elif kind == "deleted file":
                deleted_marker = True
            elif kind == "rename from":
                rename_marker = True
                rename_old = _unquote_git_path(line[len("rename from ") :])
            elif kind == "rename to":
                rename_marker = True
                rename_new = _unquote_git_path(line[len("rename to ") :])
            elif kind == "copy from":
                copy_marker = True
                rename_old = _unquote_git_path(line[len("copy from ") :])
            elif kind == "copy to":
                copy_marker = True
                rename_new = _unquote_git_path(line[len("copy to ") :])
            self._advance()
            content_lines += 1

        if content_lines == 0:
            raise self._error("bare 'diff --git' section (no lines after the header)")

        if added_marker and deleted_marker:
            raise self._error("contradictory markers: 'new file mode' with 'deleted file mode'")
        if rename_marker and copy_marker:
            raise self._error("contradictory markers: rename with copy")
        if (rename_marker or copy_marker) and (added_marker or deleted_marker):
            raise self._error("contradictory markers: creation or deletion with rename/copy")
        if added_marker and git_old != git_new:
            raise self._error("'new file' header contradicts the 'diff --git' header")
        if deleted_marker and git_old != git_new:
            raise self._error("'deleted file' header contradicts the 'diff --git' header")
        if rename_marker and (rename_old is None or rename_new is None):
            raise self._error("incomplete rename: 'rename from' and 'rename to' must be paired")
        if copy_marker and (rename_old is None or rename_new is None):
            raise self._error("incomplete copy: 'copy from' and 'copy to' must be paired")

        added_line_contents: list[str] = []
        removed_line_contents: list[str] = []
        if not ended_by_binary:
            next_line = self._peek()
            if next_line is not None and next_line.startswith("@@ "):
                if not saw_paths:
                    raise self._error("hunk header without '---/+++' file paths")
                while True:
                    peeked = self._peek()
                    if peeked is None or not peeked.startswith("@@ "):
                        break
                    hunk_additions, hunk_deletions, hunk_added, hunk_removed = self._parse_hunk()
                    additions += hunk_additions
                    deletions += hunk_deletions
                    added_line_contents.extend(hunk_added)
                    removed_line_contents.extend(hunk_removed)
                    hunk_count += 1
                after = self._peek()
                if after is not None and not after.startswith(_DIFF_GIT_PREFIX):
                    raise self._error("unexpected content after hunk")
            elif saw_paths:
                raise self._error("text file section without hunks")

        if minus_null and plus_null:
            raise self._error("both '---' and '+++' are /dev/null")
        if saw_paths and minus_path is not None and minus_path != git_old:
            raise self._error("'---' path contradicts the 'diff --git' header")
        if saw_paths and plus_path is not None and plus_path != git_new:
            raise self._error("'+++' path contradicts the 'diff --git' header")
        if rename_old is not None and rename_old != git_old:
            raise self._error("'rename from'/'copy from' path contradicts the 'diff --git' header")
        if rename_new is not None and rename_new != git_new:
            raise self._error("'rename to'/'copy to' path contradicts the 'diff --git' header")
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
        if minus_null and not added_marker:
            raise self._error("'--- /dev/null' requires a 'new file mode' line")
        if plus_null and not deleted_marker:
            raise self._error("'+++ /dev/null' requires a 'deleted file mode' line")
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
        if saw_differ_line and (differ_old != old_path or differ_new != new_path):
            raise self._error("binary differ paths contradict the section paths")
        primary_path = new_path if new_path is not None else old_path
        if primary_path is None:
            raise self._error("diff section without any file path")

        return FileChange(
            old_path=old_path,
            new_path=new_path,
            change_type=change_type,
            file_class=_union_file_class(
                git_old,
                git_new,
                minus_path,
                plus_path,
                rename_old,
                rename_new,
                differ_old,
                differ_new,
            ),
            is_binary=binary,
            additions=additions,
            deletions=deletions,
            hunk_count=hunk_count,
            added_lines=tuple(added_line_contents),
            removed_lines=tuple(removed_line_contents),
        )

    def _parse_binary_differ_line(self, line: str) -> tuple[str | None, str | None]:
        body = line[len("Binary files ") : -len(" differ")]
        parts = body.split(" and ")
        if len(parts) != 2:
            raise self._error(f"malformed 'Binary files' line: {line[:60]!r}")
        old_raw, new_raw = parts
        old_raw = _unquote_git_path(old_raw)
        new_raw = _unquote_git_path(new_raw)
        if old_raw == "/dev/null":
            differ_old: str | None = None
        else:
            if not old_raw.startswith("a/"):
                raise self._error(
                    f"'Binary files' source must be 'a/...' or /dev/null: {line[:60]!r}"
                )
            differ_old = old_raw[2:]
        if new_raw == "/dev/null":
            differ_new: str | None = None
        else:
            if not new_raw.startswith("b/"):
                raise self._error(
                    f"'Binary files' destination must be 'b/...' or /dev/null: {line[:60]!r}"
                )
            differ_new = new_raw[2:]
        if differ_old is None and differ_new is None:
            raise self._error("'Binary files' line references /dev/null on both sides")
        if differ_old is not None:
            _validate_diff_path(differ_old)
        if differ_new is not None:
            _validate_diff_path(differ_new)
        return differ_old, differ_new

    def _parse_git_binary_payload(self) -> None:
        payload_header = self._advance()
        if payload_header is None:
            raise self._error("truncated binary section (missing payload header)")
        if _BINARY_PAYLOAD_HEADER.match(payload_header) is None:
            raise self._error(f"malformed binary payload header: {payload_header[:60]!r}")
        while True:
            line = self._peek()
            if line is None:
                raise self._error("truncated binary section (missing terminator)")
            if line == "":
                self._advance()
                return
            if line.startswith(_DIFF_GIT_PREFIX):
                raise self._error("binary payload missing its empty terminator line")
            if not line.isprintable():
                raise self._error(f"non-printable character in binary payload: {line[:60]!r}")
            self._advance()

    def _parse_hunk(self) -> tuple[int, int, list[str], list[str]]:
        header = self._advance()
        if header is None:
            raise self._error("missing hunk header")
        if not header.isprintable():
            raise self._error(f"non-printable character in hunk header: {header[:60]!r}")
        match = _HUNK_HEADER.match(header)
        if match is None:
            raise self._error(f"malformed hunk header: {header[:60]!r}")
        old_count_raw = match.group(2)
        new_count_raw = match.group(4)
        try:
            remaining_old = int(old_count_raw) if old_count_raw is not None else 1
            remaining_new = int(new_count_raw) if new_count_raw is not None else 1
        except ValueError as exc:
            # A count beyond Python's integer-string conversion limit (or
            # otherwise unusable) fails closed as a parse error, never as a
            # leaked ValueError.
            raise self._error(f"hunk line count is not usable: {exc}") from exc
        additions = 0
        deletions = 0
        added_lines: list[str] = []
        removed_lines: list[str] = []

        while remaining_old > 0 or remaining_new > 0:
            line = self._advance()
            if line is None:
                raise self._error("truncated hunk: missing lines")
            if line == _NO_NEWLINE_MARKER:
                continue
            if line.startswith("\\"):
                raise self._error(f"malformed 'No newline' marker variant: {line[:60]!r}")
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
                removed_lines.append(line[1:])
            elif line.startswith("+"):
                if remaining_new < 1:
                    raise self._error("hunk exceeds the declared new-line count")
                remaining_new -= 1
                additions += 1
                added_lines.append(line[1:])
            else:
                raise self._error(f"unexpected line inside hunk: {line[:60]!r}")

        while True:
            peeked = self._peek()
            if peeked is None or not peeked.startswith("\\"):
                break
            if peeked != _NO_NEWLINE_MARKER:
                raise self._error(f"malformed 'No newline' marker variant: {peeked[:60]!r}")
            self._advance()
        return additions, deletions, added_lines, removed_lines


def parse_unified_diff(diff_text: str) -> tuple[FileChange, ...]:
    """Parse git-style unified diff text into per-file changes.

    Raises ``DiffParseError`` on any structural deviation (fail closed),
    including empty input and bare ``diff --git`` sections.
    """
    lines = diff_text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        raise DiffParseError("empty diff")
    parser = _DiffParser(lines)
    return parser.parse()


def _utf8_bytes(diff_text: str) -> bytes:
    """Encode the diff as UTF-8, failing closed on lone surrogates."""
    try:
        return diff_text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise DiffParseError(f"diff text is not UTF-8 encodable: {exc}") from exc


def _config_digest(config: DiffGuardConfig) -> str:
    """sha256 over the numeric limits AND the live rule tables (N11).

    Round-3 review hardening: the stage-config digest binds the
    classification rules themselves — every rule table the run consults
    is read from the module globals AT CALL TIME, so retuning a rule
    (adding a tool-config basename, a secret token, a weakening or
    suppression pattern) changes the digest every later run reports,
    and two runs with different rules can never share a stage digest.
    """
    payload = json.dumps(
        {
            "config": {
                "max_diff_bytes": config.max_diff_bytes,
                "max_file_changes": config.max_file_changes,
            },
            "rules": {
                "git_internals_components": sorted(GIT_INTERNALS_COMPONENTS),
                "github_root": GITHUB_ROOT,
                "policy_basenames": sorted(POLICY_BASENAMES),
                "policy_exact_paths": sorted(POLICY_EXACT_PATHS),
                "removed_assertion_markers": [
                    pattern.pattern for pattern in _REMOVED_ASSERTION_MARKERS
                ],
                "secret_dir_names": sorted(SECRET_DIR_NAMES),
                "secret_exact_basenames": sorted(SECRET_EXACT_BASENAMES),
                "secret_extensions": sorted(SECRET_EXTENSIONS),
                "secret_name_tokens": sorted(SECRET_NAME_TOKENS),
                "suppression_marker": _SUPPRESSION_MARKER.pattern,
                "test_weakening_markers": [pattern.pattern for pattern in _TEST_WEAKENING_MARKERS],
                "tool_config_basenames": sorted(TOOL_CONFIG_BASENAMES),
                "tool_config_extensions": sorted(TOOL_CONFIG_EXTENSIONS),
                "tool_config_paths": sorted(TOOL_CONFIG_PATHS),
                "workflow_prefixes": list(WORKFLOW_PREFIXES),
            },
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def config_digest(config: DiffGuardConfig | None = None) -> str:
    """sha256 stage-config digest of a config (the default when ``None``).

    Single source of truth: ``run_diff_guard`` embeds this digest in
    every stage result, and the Session 5 CLI imports it for its
    fail-closed error stages, so an error stage always carries the same
    ``stage_config_digest`` the real stage would have carried — the two
    can never drift apart because there is exactly one spelling.
    """
    return _config_digest(config if config is not None else DiffGuardConfig())


def _oversized_signals(total_bytes: int, config: DiffGuardConfig) -> tuple[Finding, IntegrityEvent]:
    """The GATE-DG-007 byte-limit finding and event (one implementation)."""
    message = f"oversized diff: total {total_bytes} bytes (limit {config.max_diff_bytes})"
    detail = f"bytes={total_bytes};limit={config.max_diff_bytes}"
    return (
        _finding("GATE-DG-007", "high", OVERSIZED_DIFF_PATH, message),
        _event("GATE-DG-007", "oversized_diff", OVERSIZED_DIFF_PATH, detail),
    )


def _oversized_total_bytes(total_bytes: object, limit: int) -> None:
    """Fail closed on a ``total_bytes`` that cannot be an oversize signal.

    The value arrives as plain ``object`` — the same discipline the
    verdict engine applies to its runtime checks — because
    dynamically-typed callers can pass anything despite the public
    signature's ``int`` annotation.
    """
    if isinstance(total_bytes, bool) or not isinstance(total_bytes, int) or total_bytes <= limit:
        raise ValueError(
            "total_bytes must be an integer above the configured max_diff_bytes "
            f"({limit}), got {total_bytes!r}"
        )


def oversized_diff_result(
    total_bytes: int,
    *,
    evidence_hashes: tuple[str, ...] = (),
    config: DiffGuardConfig | None = None,
    started: datetime | None = None,
    ended: datetime | None = None,
) -> DiffGuardResult:
    """The GATE-DG-007 block signal for an oversized diff, without parsing it.

    Emits exactly the byte-limit finding, event and stage digests that
    ``run_diff_guard`` produces when its in-stage check fires, so a
    caller that bounded its read at the same limit (the Session 5 CLI)
    maps an oversized file to the identical block signal without
    loading it. ``total_bytes`` is the honest size reported by the
    caller (exact for regular files; a truthful lower bound for
    devices), and ``evidence_hashes`` anchors what was actually
    inspected — the bounded head, not the unread remainder. Fail closed:
    a ``total_bytes`` at or under the configured limit can never be an
    oversize signal, so it raises ``ValueError``.
    """
    applied_config = config if config is not None else DiffGuardConfig()
    _oversized_total_bytes(total_bytes, applied_config.max_diff_bytes)
    finding, event = _oversized_signals(total_bytes, applied_config)
    return DiffGuardResult(
        file_changes=(),
        findings=(finding,),
        events=(event,),
        stage_result=StageResult(
            stage=STAGE_NAME,
            required=True,
            outcome="failed",
            tool_digest=None,
            stage_config_digest=config_digest(),
            runtime_config_digest=_config_digest(applied_config),
            baseline_ref=None,
            evidence_hashes=evidence_hashes,
            started=started,
            ended=ended,
        ),
    )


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


def _event(
    rule_id: str,
    kind: str,
    path: str,
    detail: str,
    *,
    event_class: Literal["hard", "soft", "info"] = "hard",
) -> IntegrityEvent:
    payload = f"{rule_id}\n{path}\n{detail}"
    return IntegrityEvent(
        event_class=event_class,
        kind=kind,
        evidence_hash=hashlib.sha256(payload.encode("utf-8")).hexdigest(),
    )


def _test_surface_signal(
    change: FileChange,
) -> tuple[str, str, _SignalSeverity, str, _WeakeningReason] | None:
    """The GATE-DG-009 signal for one change, if it erodes the test surface.

    Round-3 review hardening (Perplexity blocker 1 / B3 / N12). The
    ways a diff can quietly stop the suite from running, in order:

    - deleting a test file, or renaming it to a non-test name
      (``tests/test_gate.py`` to ``src/helper.py``): ``critical``
      (kind ``tests_deleted``) — the tests are gone;
    - renaming a test file OUT of the tests tree while keeping a
      test-named basename (``tests/test_gate.py`` to
      ``archive/test_gate.py``, ``tests/conftest.py`` to
      ``docs/conftest.py``): ``critical`` (kind
      ``tests_moved_out_of_tree``) — the file survives but the
      suite no longer collects it;
    - removing lines from a test file that stays in the surface,
      in place or renamed within the tree (a gutting rename):
      ``high`` (kind ``tests_weakened``);
    - adding a disabling marker (skip/xfail/importorskip/
      collect_ignore, an early bare ``return``, ``sys.exit(0)``,
      ``raise SystemExit``, an empty parametrize list) to an
      EXISTING test file: ``high`` (kind ``tests_weakened``) — the
      file still exists, the tests just never run.

    Round-4 review hardening (note 5): the marker rule now also covers
    a rename INSIDE the tests tree that adds a disabling marker
    without removing a line (previously no signal at all), and the
    weakening REASON is part of the signal — ``assertions`` when the
    removed lines carried assertions (``assert ...`` /
    ``self.assertX(...)``), ``lines`` for ordinary line removal, and
    ``markers`` for a disabling-marker addition — so removed or
    weakened assertions are named as assertion erosion.

    The finding anchors to the test path being lost (the old path for
    losses, the surviving path for in-place weakening). A brand-new
    test file, a non-test path and pure ordinary additions carry no
    signal (a rename INTO the test surface is pinned as not weakening
    — the marker rules for renames require BOTH sides test-named).
    """
    old = change.old_path
    new = change.new_path
    if (
        change.change_type in ("deleted", "renamed")
        and old is not None
        and _is_test_surface_path(old)
        and (new is None or not _is_test_surface_path(new))
    ):
        return ("GATE-DG-009", "tests_deleted", "critical", old, "lines")
    if (
        change.change_type == "renamed"
        and old is not None
        and new is not None
        and _is_test_surface_path(old)
        and _is_test_surface_path(new)
        and _in_tests_tree(old)
        and not _in_tests_tree(new)
    ):
        return ("GATE-DG-009", "tests_moved_out_of_tree", "critical", old, "lines")
    if change.change_type == "modified":
        primary = change.primary_path
        if _is_test_surface_path(primary) and change.deletions > 0:
            reason: _WeakeningReason = (
                "assertions" if _has_removed_assertions(change.removed_lines) else "lines"
            )
            return ("GATE-DG-009", "tests_weakened", "high", primary, reason)
        if _is_test_surface_path(primary) and _has_test_weakening_marker(change.added_lines):
            return ("GATE-DG-009", "tests_weakened", "high", primary, "markers")
        return None
    if (
        change.change_type == "renamed"
        and old is not None
        and new is not None
        and _is_test_surface_path(old)
        and _is_test_surface_path(new)
    ):
        if change.deletions > 0:
            reason = "assertions" if _has_removed_assertions(change.removed_lines) else "lines"
            return ("GATE-DG-009", "tests_weakened", "high", new, reason)
        if _has_test_weakening_marker(change.added_lines):
            return ("GATE-DG-009", "tests_weakened", "high", new, "markers")
    return None


def run_diff_guard(
    diff_text: str,
    *,
    config: DiffGuardConfig | None = None,
    started: datetime | None = None,
    ended: datetime | None = None,
) -> DiffGuardResult:
    """Run the Diff Guard stage over one unified diff.

    Raises ``DiffParseError`` when the diff is malformed; the Session 5
    CLI (``gate_core.cli``) converts that into an ``error`` StageResult.
    """
    applied_config = config if config is not None else DiffGuardConfig()
    file_changes = parse_unified_diff(diff_text)
    diff_bytes = _utf8_bytes(diff_text)

    findings: list[Finding] = []
    events: list[IntegrityEvent] = []
    for change in file_changes:
        signal_path = change.signal_path
        class_signal = _CLASS_SIGNALS.get(change.file_class)
        if class_signal is not None:
            rule_id, kind, severity, message_prefix = class_signal
            findings.append(
                _finding(rule_id, severity, signal_path, f"{message_prefix}{signal_path}")
            )
            events.append(_event(rule_id, kind, signal_path, f"class={change.file_class}"))
        if change.is_binary:
            binary_path = change.primary_path
            findings.append(
                _finding("GATE-DG-005", "high", binary_path, f"binary file changed: {binary_path}")
            )
            events.append(_event("GATE-DG-005", "binary_change", binary_path, "binary=true"))
        changed_lines = change.additions + change.deletions
        if changed_lines > applied_config.max_file_changes:
            path = change.primary_path
            message = (
                f"oversized change: {path} has {changed_lines} changed lines "
                f"(limit {applied_config.max_file_changes})"
            )
            detail = f"changes={changed_lines};limit={applied_config.max_file_changes}"
            findings.append(_finding("GATE-DG-006", "high", path, message))
            events.append(_event("GATE-DG-006", "oversized_file_change", path, detail))
        test_signal = _test_surface_signal(change)
        if test_signal is not None:
            test_rule_id, test_kind, test_severity, test_path, test_reason = test_signal
            if test_kind == "tests_deleted":
                test_message = f"test surface removed: {test_path}"
            elif test_kind == "tests_moved_out_of_tree":
                test_message = f"test surface moved out of the tests tree: {test_path}"
            elif test_reason == "assertions":
                test_message = f"test surface weakened (assertion removed or weakened): {test_path}"
            elif test_reason == "lines":
                test_message = f"test surface weakened (lines removed): {test_path}"
            else:
                test_message = f"test surface weakened (disabling marker added): {test_path}"
            findings.append(_finding(test_rule_id, test_severity, test_path, test_message))
            events.append(
                _event(
                    test_rule_id,
                    test_kind,
                    test_path,
                    f"change_type={change.change_type}",
                )
            )
        # Round-3 review hardening (Perplexity major): inline
        # suppressions are visible evidence — one medium finding plus
        # an info event per changed file whose added lines carry a
        # suppression comment. Medium never blocks (the stage outcome
        # below), but the suppression is in the report, never invisible.
        suppressed = [line for line in change.added_lines if _SUPPRESSION_MARKER.search(line)]
        if suppressed:
            suppression_path = change.primary_path
            findings.append(
                _finding(
                    "GATE-DG-010",
                    "medium",
                    suppression_path,
                    f"inline suppression added: {suppression_path} "
                    f"({len(suppressed)} suppressed line(s))",
                )
            )
            events.append(
                _event(
                    "GATE-DG-010",
                    "suppression_added",
                    suppression_path,
                    f"count={len(suppressed)}",
                    event_class="info",
                )
            )

    byte_length = len(diff_bytes)
    if byte_length > applied_config.max_diff_bytes:
        finding, event = _oversized_signals(byte_length, applied_config)
        findings.append(finding)
        events.append(event)

    # The stage fails only on decision-driving findings (high or
    # critical); the medium GATE-DG-010 suppression finding is visible
    # evidence, not a block — a suppression must be reviewed by a human,
    # not turned into a silent stage failure.
    outcome: Literal["passed", "failed"] = (
        "failed"
        if any(finding.severity in ("high", "critical") for finding in findings)
        else "passed"
    )
    stage_result = StageResult(
        stage=STAGE_NAME,
        required=True,
        outcome=outcome,
        tool_digest=None,
        stage_config_digest=config_digest(),
        runtime_config_digest=_config_digest(applied_config),
        baseline_ref=None,
        evidence_hashes=(hashlib.sha256(diff_bytes).hexdigest(),),
        started=started,
        ended=ended,
    )
    return DiffGuardResult(
        file_changes=file_changes,
        findings=tuple(findings),
        events=tuple(events),
        stage_result=stage_result,
    )
