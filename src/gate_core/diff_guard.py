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
4. ``policy``       basename equals AGENTS.md, NOW.md,
                    REVIEW_REQUEST.md or SECURITY.md (in any
                    directory), or exact path equals
                    ``.github/CODEOWNERS`` or
                    ``.github/PULL_REQUEST_TEMPLATE.md`` (the
                    assistant-specific pointer files and their entries
                    were removed by the round-15 signature sweep).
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

Honest boundary (round-11, review note I3), stated prominently: this
rule is PATH-based ONLY. Gate M0 never inspects file CONTENT for
credential patterns — a literal access key, token or password added
inside an ordinary source file (``src/config.py``) raises NO finding,
verified by probe. The secret-content scanner of record for this
repository is the gitleaks action in its own CI (whose
suppression directives GATE-DG-010 makes visible); a content-scanning
stage inside Gate is M1 scope, not claimed here.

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
  Round-3 review hardening (review blocker 1 / B3 / N12): a
  rename that keeps a test-named basename but leaves the ``tests``
  tree (``tests/test_gate.py`` to ``archive/test_gate.py``, or
  ``tests/conftest.py`` to ``docs/conftest.py``) is ``critical`` too,
  and a gutting rename (test lines stripped while the file stays in
  the tree) or a disabling marker ADDED to an existing test file —
  ``pytestmark = pytest.mark.skip``, ``@pytest.mark.skip/skipif/xfail``,
  ``pytest.skip``/``pytest.xfail``/``pytest.importorskip``,
  ``collect_ignore``/``collect_ignore_glob``, ``@unittest.skip``,
  ``sys.exit(0)``/``raise SystemExit``, an early bare ``return`` — is
  ``high``. Round-9 (review note 3): the marker rule also covers a
  BRAND-NEW or copied-in test file whose added lines carry a disabling
  marker (a file that looks like coverage but never runs a single
  test), and a rename INTO the test surface that adds one — a
  disabled test in scope fails closed whether the file is new or
  old. Round-12 (review note B1) adds the last removal shapes that passed
  the REAL CLI: an appended REBINDING of a collected test name — the
  name assigned ``None``, a bare stub name or a lambda after the real
  ``def`` (pytest collects no non-function attribute, so the test
  silently stops running while the file still looks populated) —, a
  ``del`` removing the name outright, and a redefined ``class
  Test…:`` whose later (empty) definition shadows the earlier
  class's every test. Round-4 review hardening (note 5) closes the
  remaining content-level evasions: the marker rule now also covers a rename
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
  Round-6 review hardening (owner note 1, blocking) closes the
  disabled-test spellings that still passed the REAL CLI: the
  aliased pytest-mark import surface (``from pytest import mark`` and
  ``mark as m``, ``import pytest.mark``, ``mark = pytest.mark``, then
  ``@mark.skip``/``@m.skipif(True)``/``@mark.xfail``), the bare
  disabling decorators (``@skip``, ``@skipif``, ``@xfail`` and
  unittest's camelCase ``@skipIf``/``@skipUnless``/``@expectedFailure``),
  ``@unittest.expectedFailure`` above a failing test, the bare
  unittest imports (``from unittest import skipIf`` /
  ``expectedFailure``), and the detectable ``getattr`` fetches
  (``mark = getattr(pytest, 'mark')``, ``getattr(unittest,
  'SkipTest')``). Honest limit (documented, not papered over): the
  markers are LINE patterns — aliasing a disabling name through a
  variable (``m = pytest.mark`` then ``d = m.skip``) or fetching it
  with ``getattr(pytest, name)`` under a variable name is not
  line-detectable; the inventory covers every spelling the review
  evidence reproduced, and the stage-config digest binds the rule
  tables so any retune changes it.
  Round-7 review hardening (owner notes 1 and 2, blocking) works BOTH
  directions. Added: the ten spellings the reviewer reproduced as still
  passing the real CLI — the unittest instance skip call
  (``self.skipTest(...)``), the qualified raise
  (``raise unittest.case.SkipTest(...)``), the aliased-module
  decorators (``@ut.expectedFailure``, ``@ut.skipIf(True)``), the
  ``unittest.case``-qualified spellings, the multiline pytestmark
  assignment (``pytestmark = [\n    pytest.mark.skip,\n]`` — the
  container's ITEM lines are detected), the augmented and annotated
  forms (``pytestmark += [...]``, ``pytestmark: list = [...]``), and
  the request-hook injections (``request.applymarker(pytest.mark.xfail)``,
  ``request.node.add_marker(pytest.mark.xfail)``). Removed — the
  round-6 over-blocking: importing or binding the mark OBJECT
  (``from pytest import mark``, ``import pytest.mark``,
  ``mark = pytest.mark``, ``getattr(pytest, 'mark')``) is NOT
  weakening by itself, so ``@mark.parametrize`` and every other
  legitimate mark use passes the gate; only the disabling spellings
  (decorators, calls, assignments, hook injections and fetches naming
  a disabling name) signal, and the round-6 CLI scenarios
  (``@mark.skip`` and friends) still block.
  Round-8 review hardening (review note H1/H2/M1/L2/L3) tracks the ALIAS
  surface and sharpens the names: a disabling mark referenced through
  any dotted chain signals (``pytestmark = m.skip`` /
  ``pytestmark = [m.xfail]``, ``d = m.skip`` then ``@d``, the inline
  ``@getattr(pytest, 'mark').skip`` decorator, ``g =
  getattr(pytest, 'mark')`` with ``pytestmark = g.skip``, and the
  ``marks=pytest.mark.skip`` / ``marks=pytest.mark.xfail`` arguments
  to ``pytest.param``); the string-form hook injections
  (``request.node.add_marker('xfail')``, ``request.applymarker('skip')``)
  signal; ``__test__: bool = False`` (the annotated form) and
  ``tc.skipTest(...)`` with any receiver signal; and a line carrying
  TWO weakening marks produces TWO findings — one per occurrence, each
  naming its added line and fragment (both are detected). The
  disabling names are EXACT everywhere (``skip``, ``skipIf``,
  ``skipUnless``, ``skipif``, ``xfail``, ``expectedFailure``), so a
  ``skip*``-prefixed legitimate name (``@app.skip_auth_for_health``)
  is not flagged; and the isort/yapf suppression families match their
  DISABLING directives only — re-enable comments (``# isort:on``,
  ``# isort: split``, ``#yapf:enable``) raise nothing.
  Deleting or quietly weakening tests is exactly how an agent erodes
  the gate, so none of it may pass as an ordinary change. Files under
  a tests directory that are not test-named (``tests/core.py``) stay
  ordinary changes — the pinned property suite treats them as source.
- GATE-DG-010 suppression_added (an added line carries an inline
  suppression — ``# noqa``, ``# nosec``, ``# type: ignore``, ``#
  pyright: ignore``, (round-6, note 10) ``# pylint: …``, ``#
  pragma: no cover`` and ``# fmt: off``, and (round-7, note 5) ``#
  fmt: skip``, the isort directives (``# isort: skip_file``) and
  ``# yapf: disable``): severity ``medium`` plus a
  soft ``IntegrityEvent`` (round-5, C1: soft, not info — a human
  decision point). Round-3 review hardening
  (review major): a suppression must be visible evidence in the
  report, never invisible — but medium never fails the stage, because
  a visible suppression is a human decision point, not a hidden pass.
  The same line-matching limit applies honestly: the table covers the
  tool families the review evidence reproduced (ruff, flake8, bandit,
  mypy, pyright, bare ``type:``/``noqa``/``nosec``, pylint, pragma,
  ``fmt: off``), not a proof of completeness over every formatter and
  linter ever written.

Findings are emitted in diff order (per file: classification rule, then
binary, then oversized), with the whole-diff signal last. Fingerprints
are ``"<rule_id>:<path>"`` so identical issues deduplicate naturally.
Round-9 (review note 2): a fingerprint COLLISION inside one run is a
lost finding for any consumer that keys findings by fingerprint, so it
is never silent — both findings are kept and exactly one soft
``IntegrityEvent`` of kind ``duplicate_finding`` is emitted per
duplicated fingerprint (the same documented rule the static analysis
adapter applies to tool output), making the run ``needs_human``.
Per-occurrence marker findings carry
``"<rule_id>:<path>:<line>:<span-start>"`` so two marks on one line can
never collide.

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
rejected as ambiguous rather than guessed — EXCEPT through the two
documented recoveries: a modification's unique equal-split candidate
(round-9) and, when the section carries ``rename from``/``rename to``
(or ``copy from``/``copy to``) headers whose pair reconstructs the
header byte-for-byte, that exact pair (round-11, review note L1: a real-git
pure rename in a spaced directory is otherwise ungated).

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
from collections.abc import Container, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from fnmatch import fnmatchcase
from types import MappingProxyType
from typing import Literal

from gate_core.contracts import Finding, IntegrityEvent, StageResult

FileClass = Literal["policy", "workflow", "git_internals", "tool_config", "secret_like", "other"]
ChangeType = Literal["added", "copied", "deleted", "modified", "renamed"]
_SignalSeverity = Literal["medium", "high", "critical"]
_WeakeningReason = Literal["lines", "assertions", "markers", "golden", "shadow"]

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
        "NOW.md",
        "REVIEW_REQUEST.md",
        "SECURITY.md",
    }
)
POLICY_EXACT_PATHS: frozenset[str] = frozenset(
    {
        ".github/CODEOWNERS",
        ".github/PULL_REQUEST_TEMPLATE.md",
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
        # Round-3 review hardening (review major): the remaining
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
        # Round-5 review hardening (C4): the hidden pytest-config
        # spelling a shadowing diff may use — over-covering a plausible
        # hidden spelling is the fail-closed direction, like
        # ``.pytest.ini``.
        ".pytest.toml",
    }
)
TOOL_CONFIG_EXTENSIONS: frozenset[str] = frozenset({".pth"})
#: Round-5 (C4): the environment-pinning family — every
#: ``requirements*.txt`` spelling (dev/test/lock suffixes) gates which
#: tools run and at which versions.
TOOL_CONFIG_BASENAME_PREFIXES: tuple[str, ...] = ("requirements",)
TOOL_CONFIG_BASENAME_SUFFIXES: tuple[str, ...] = (".txt",)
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
        "id_dsa",
        "api_key",
        "apikey",
        "api-key",
        "service_account",
        "service-account",
        "kubeconfig",
    }
)
SECRET_EXACT_BASENAMES: frozenset[str] = frozenset(
    {".env", ".envrc", ".htpasswd", ".netrc", ".npmrc", ".pgpass", ".pypirc"}
)
SECRET_EXTENSIONS: frozenset[str] = frozenset(
    {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".ovpn"}
)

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

# Round-3 review hardening (review blocker 1 / B3 / N12): added
# lines that would disable or truncate test execution inside an
# EXISTING test file. Pure marker additions are the quiet way to erode
# the gate — the file still exists, the suite just stops running.
# Round-4 (note 5) added the empty-parametrize marker: a test decorated
# with an empty parameter list can never run.
# Round-5 (C2) closes the remaining evasions the consolidated review
# reproduced: container and aliased ``pytestmark`` (list/tuple forms,
# ``skip = pytest.mark.skip``), ``@unittest.skipIf/skipUnless``,
# ``unittest.SkipTest``, ``__test__ = False``, ``from pytest import
# skip`` + a bare ``skip()`` call, valued and commented early returns,
# ``os._exit``, collection clearing (``items.clear()``), and the
# single-line empty parametrize (the multiline form is a dedicated
# helper below). Marker strings live as regex sources; the gate's own
# test fixtures assemble their spellings from fragments so the
# self-gate diff does not flag them (see the round-5 test suite).
# Round-6 (owner notes 1 and 10, blocking): the aliased-import
# disabling surface the review reproduced through the REAL CLI —
# ``from pytest import mark`` (aliased ``mark as m`` included) followed
# by ``@mark.skip``/``@m.skipif(True)``/``@mark.xfail``, ``@unittest.expectedFailure``
# above a failing test, the bare camelCase unittest imports
# (``from unittest import skipIf``/``expectedFailure`` + their bare
# decorators), and the detectable ``getattr(pytest/unittest, …)``
# fetches of a disabling name.
# Round-7 (owner notes 1 and 2, blocking) corrects BOTH directions:
# the ten spellings the reviewer reproduced as still passing the REAL CLI
# are detected (the unittest instance skip call, the qualified
# ``unittest.case.SkipTest`` raise, the aliased-module decorators
# (``@ut.expectedFailure``, ``@ut.skipIf``), the ``unittest.case``
# qualified spellings, the multiline/augmented/annotated ``pytestmark``
# assignments, and the request-hook marker injections
# (``request.applymarker(…)`` / ``request.node.add_marker(…)``)), and
# the round-6 OVER-BLOCKING is removed: importing or binding the mark
# OBJECT (``from pytest import mark``, ``import pytest.mark``,
# ``mark = pytest.mark``, ``getattr(pytest, 'mark')``) is NOT weakening
# by itself — ``@mark.parametrize`` and every other legitimate mark
# use must pass. Only the disabling SPELLINGS (decorators, calls,
# assignments and hook injections naming skip/skipIf/xfail/
# expectedFailure/SkipTest) signal.
# Honest limit, stated here and in the module docstring: aliasing
# through VARIABLES (``m = pytest.mark`` then ``d = m.skip``,
# ``getattr(pytest, name)`` with a variable name) is not
# line-matching-detectable; the inventory covers every spelling the
# review evidence reproduced, and the config digest binds the rule
# tables so any future retune changes it.
# Round-8 (review note H1/H2/M1/L2): the disabling-NAME set is now EXACT
# (``skip``, ``skipIf``, ``skipUnless``, ``skipif``, ``xfail``,
# ``expectedFailure``) everywhere — a ``skip*``-prefixed legitimate
# name (``@app.skip_auth_for_health``) is NOT a disabling spelling
# (L2) — and the alias surface is tracked: a disabling mark referenced
# through ANY dotted chain (``m.skip``, ``g.skip``, ``d = m.skip``,
# ``pytestmark = [m.xfail]``) signals, because the alias itself is
# what round 8 reproduced as still passing the real CLI. Importing or
# binding the mark OBJECT (``from pytest import mark``, ``mark =
# pytest.mark``, ``getattr(pytest, 'mark')``) stays NOT weakening —
# only the disabling USE flags (H1's both-directions requirement).
# Round-13 (review note R1+B1): the re-binding and deletion evasions DO NOT
# live in this blanket table — the round-12 spellings here blocked
# every test-named assignment (ordinary code included) while the real
# shapes whose original sits outside the hunk window passed silently.
# They live in the tiered rebind-evasion detector below, which blocks
# exactly when the disabled test's definition is visible in the diff
# and fails closed as needs_human otherwise.
_TEST_WEAKENING_MARKERS: tuple[re.Pattern[str], ...] = (
    # pytestmark in ANY form — bare, annotated (``pytestmark: list =
    # [...]``), augmented (``+=``) or recomposed — naming a disabling
    # mark through ANY dotted chain (``pytest.mark.skip`` and the
    # aliased ``m.skip``/``g.skip`` forms).
    re.compile(
        r"^\s*pytestmark\s*(?::[^=\n]+)?\s*\+?=\s*"
        r".*\b\w+\s*\.\s*(?:skip|skipIf|skipUnless|skipif|xfail)\b"
    ),
    # Round-8 (H1/M1): a disabling-mark REFERENCE — one entry of a
    # multiline ``pytestmark`` container or any dotted disabling
    # reference. The rule is deliberately UNANCHORED so that TWO
    # marks on one line (``pytest.mark.skip, pytest.mark.xfail,``)
    # match TWICE (the emission reports one finding per occurrence —
    # both are detected, M1); the disabling NAME is exact, so
    # ``mark.slow,`` (a legitimate custom marker) does not match.
    re.compile(r"(?:pytest\s*\.\s*)?\w+\s*\.\s*(?:skip|skipIf|skipUnless|skipif|xfail)\b"),
    # Aliased marker assignment through ANY dotted chain —
    # ``skip = pytest.mark.skip`` and the alias-to-alias forms
    # ``d = m.skip`` / ``d = pytest.mark.skipif`` then ``@d``.
    re.compile(r"^\s*\w+\s*=\s*(?:\w+\s*\.\s*)+(?:skip|skipIf|skipUnless|skipif|xfail)\b"),
    # Round-8 (H2): the disabling mark handed to ``pytest.param`` via
    # ``marks=`` — ``pytest.param(1, marks=pytest.mark.skip)`` and the
    # aliased ``marks=m.skip``; a custom mark (``marks=pytest.mark.slow``)
    # does not match.
    re.compile(r"\bmarks\s*=\s*(?:\w+\s*\.\s*)*(?:skip|skipIf|skipUnless|skipif|xfail)\b"),
    # Round-8 (H1): the INLINE getattr mark decorator —
    # ``@getattr(pytest, 'mark').skip``. The quoted-name getattr rule
    # below covers the fetch form (``@getattr(pytest.mark, 'skip')``).
    re.compile(
        r"^\s*@\s*get\s*attr\s*\([^)\n]*\)\s*\.\s*(?:skip|skipIf|skipUnless|skipif|xfail)\b"
    ),
    # Round-6/round-7 (notes 1-2): every DOTTED disabling decorator in
    # one rule — ``@pytest.mark.skip``, the aliased mark forms
    # (``@mark.skip``, ``@m.skipif(True)``), unittest's own
    # (``@unittest.skipIf``, ``@unittest.skipUnless``), the
    # ``unittest.case``-qualified spellings and any module alias
    # (``@ut.skip``, ``@ut.expectedFailure``): two or more dotted
    # names with the LAST a disabling name. A legitimate mark use
    # (``@mark.parametrize``) does not end in a disabling name and is
    # deliberately NOT flagged (round-7, note 2); the name is EXACT
    # (round-8, L2), so ``@app.skip_auth_for_health`` does not match.
    re.compile(
        r"^\s*@\s*\w+(?:\s*\.\s*\w+)*\s*\.\s*"
        r"(?:skip|skipIf|skipUnless|skipif|xfail|expectedFailure)\b"
    ),
    # The bare disabling decorators — pytest's lowercase (``@skip``,
    # ``@skipif``, ``@xfail``) and unittest's camelCase (``@skipIf``,
    # ``@skipUnless``, ``@expectedFailure``).
    re.compile(r"^\s*@\s*(?:skip|skipif|skipIf|skipUnless|xfail|expectedFailure)\b"),
    # The bare unittest imports carrying the same decorators
    # (``from unittest import skipIf``) — weakening-only imports; the
    # names are EXACT (round-8, L2): ``skip_``-prefixed helpers do not
    # match.
    re.compile(
        r"^\s*from\s+unittest\s+import\b[^\n]*\b(?:skip|skipIf|skipUnless|skipTest|expectedFailure)\b"
    ),
    # The unittest instance skip call — ANY receiver (round-8, M1:
    # ``tc.skipTest(...)`` with a receiver that is not self/cls) — and
    # every qualified SkipTest raise (``raise unittest.case.SkipTest``
    # and the bare imported form included).
    re.compile(r"\b\w+\s*\.\s*skipTest\s*\("),
    re.compile(r"\braise\s+(?:\w+\s*\.\s*)*SkipTest\b"),
    # The request-hook marker injections — the disabling mark handed
    # to a hook at runtime, as a mark reference (round-7, note 1) or in
    # the STRING form (round-8, H2: ``request.node.add_marker('xfail')``,
    # ``request.applymarker('skip')``).
    re.compile(
        r"\b(?:applymarker|add_marker)\s*\([^)\n]*\bmark\s*\.\s*(?:skip|skipIf|skipUnless|skipif|xfail)\b"
    ),
    re.compile(r"\b(?:applymarker|add_marker)\s*\(\s*['\"](?:skip|skipif|xfail)['\"]"),
    # The detectable getattr fetches of a DISABLING name off
    # pytest/unittest (``skip``, ``SkipTest``, ``expectedFailure``…).
    # Fetching the mark OBJECT (``getattr(pytest, 'mark')``) is
    # deliberately NOT matched: the mark object has legitimate uses
    # (parametrize), and its disabling USE is caught by the decorator
    # rules above (round-7, note 2). The names are EXACT (round-8, L2).
    re.compile(
        r"\bgetattr\s*\(\s*(?:pytest|unittest)\b[^)\n]*['\"]"
        r"(?:skip|skipIf|skipUnless|skipif|xfail|importorskip|expectedFailure|SkipTest)['\"]"
    ),
    # The disabling call forms, imported or qualified — ``from pytest
    # import skip`` + a bare ``skip()`` included.
    re.compile(r"\b(?:pytest\.)?(?:skip|xfail|importorskip)\s*\("),
    re.compile(r"^\s*from\s+pytest\s+import\b[^\n]*\b(?:skip|xfail|importorskip)\b"),
    re.compile(r"^\s*collect_ignore(?:_glob)?\s*="),
    re.compile(r"\bunittest\.SkipTest\b"),
    # ``__test__ = False`` and the ANNOTATED form
    # (``__test__: bool = False`` — round-8, M1): the module-level
    # switch that stops pytest collecting the module at all.
    re.compile(r"^\s*__test__\s*(?::[^=\n]+)?\s*=\s*(?:False|0|None|''|\"\")\s*$"),
    re.compile(r"^\s*sys\.exit\s*\("),
    re.compile(r"^\s*os\._exit\s*\("),
    re.compile(r"^\s*raise\s+SystemExit\b"),
    # Early returns: bare, ``None``/``True``/``False``-valued, or
    # followed by a comment — an early exit from a test function.
    re.compile(r"^\s*return(?:\s+(?:None|True|False))?\s*(?:#.*)?$"),
    # Collection clearing inside a pytest hook.
    re.compile(r"\bitems\s*\.\s*clear\s*\("),
    re.compile(r"^\s*del\s+items\s*\[\s*:\s*\]"),
    re.compile(r"\bitems\s*\[\s*:\s*\]\s*=\s*\[\s*\]"),
    # Round-13 (review note R1+B1): the four rebind/del spellings the
    # round-12 review added here are REMOVED — they were replaced by
    # the tiered detector below. A blanket HIGH marker blocked EVERY
    # test-named assignment (``test_value = 5`` and ``del test_file``
    # included — ordinary test code that passed at 9bd1e38) while the
    # real disabling shapes whose original sits outside the hunk
    # window passed silently. The signal is now tiered by what the
    # diff can PROVE, never by the right-hand side.
)

# Round-4 review hardening (note 5): REMOVED lines that carried an
# assertion. A deletion in a test file already signals (high), but the
# reviewer asked that removed or weakened ASSERTIONS be visible as
# assertion erosion — so the weakening message distinguishes a lost
# `assert x == 3` (or a unittest/pytest `self.assertX(...)` call, or a
# jest `expect(...)` matcher) from ordinary line churn like a removed
# comment. Round-5 (C3) extends the same rule to non-test-named files
# UNDER the tests tree (``tests/helpers.py``): the substance of the
# suite lives there too.
_REMOVED_ASSERTION_MARKERS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*assert\b"),
    re.compile(r"\.assert\w+\s*\("),
    re.compile(r"\bexpect\s*\("),
)

# Round-5 review hardening (C2): a ``@pytest.mark.parametrize`` call
# whose parameter list is EMPTY (a test that can never run) may be
# split across lines; the marker table above only sees one line at a
# time, so this helper scans the call's balanced parentheses across
# the joined added lines for an empty list argument.
_EMPTY_PARAMETRIZE_CALL: re.Pattern[str] = re.compile(r"@pytest\.mark\.parametrize\s*\(")
_EMPTY_LIST_ARGUMENT: re.Pattern[str] = re.compile(r"(?<!\[)\[\s*\](?!\])")

# Round-5 review hardening (C2): duplicate ``def test_*`` names inside
# one file shadow the earlier definition (the later wins; a stub later
# disables the real test above it).
_TEST_FUNCTION_DEFINITION: re.Pattern[str] = re.compile(r"^\s*(?:async\s+)?def\s+(test_\w+)\s*\(")

#: Round-12 (review note B1): pytest-collected class definitions — the
#: ``Test*`` naming the default ``python_classes`` discovers. Python
#: keeps the LAST definition of a module-level name, so a later
#: ``class Test…: pass`` redefinition removes every test inside the
#: earlier class while the file still looks populated; the shadowing
#: rule compares class names exactly like function names.
_TEST_CLASS_DEFINITION: re.Pattern[str] = re.compile(r"^\s*class\s+(Test\w+)\b")

#: Round-13 (review note N3): the scope resolver's class-header pattern —
#: ANY class header, whatever its name. A unittest-style class not
#: named ``Test*`` (``class BaseCase(unittest.TestCase):``) is
#: collected by pytest exactly like a ``Test*`` class, so its methods
#: live in a real scope the window must resolve; resolving only
#: ``Test*`` headers left such a method's scope undetermined and
#: false-blocked legitimate different-class additions. The
#: class-REDEFINITION signal above still watches ``Test*`` only —
#: that signal is about pytest's default discovery naming.
_ANY_CLASS_DEFINITION: re.Pattern[str] = re.compile(r"^\s*class\s+(\w+)\b")

# Round-5 review hardening (C4): ``addopts`` narrowing the collection —
# ``--collect-only``, ``--co`` or ``--ignore`` — turns a failing suite
# into a "passing" collection. Round-9 (review note 5) adds
# ``--deselect``: it disables ONE test by node id through
# configuration — the same erosion ``--ignore`` performs on a
# directory.
_ADDOPTS_LINE: re.Pattern[str] = re.compile(r"\baddopts\b")
_COLLECTION_NARROWING: re.Pattern[str] = re.compile(r"--(?:collect-only|co|ignore|deselect)\b")

#: Round-9 (review note 5): the pytest configuration surfaces, named by
#: the config files pytest 9.2 (this project's own pin) actually reads
#: (``_pytest.config.findpaths`` resolves exactly these basenames:
#: ``pytest.toml``, ``.pytest.toml``, ``pytest.ini``, ``.pytest.ini``,
#: ``pyproject.toml``, ``tox.ini``, ``setup.cfg``). The DG-009
#: collection rule watches them for the narrowing KEYS pytest honours
#: there — a ``.pytest.toml`` could previously narrow the suite away
#: through ``testpaths``/``norecursedirs``/``collect_ignore`` while the
#: addopts-only rule saw nothing.
_PYTEST_CONFIG_BASENAMES: frozenset[str] = frozenset(
    {
        ".pytest.toml",
        "pytest.toml",
        ".pytest.ini",
        "pytest.ini",
        "tox.ini",
        "setup.cfg",
        "pyproject.toml",
    }
)

#: The narrowing keys, matched at line start on an assignment. Each is
#: followed by a reason token naming the erosion in the finding.
_TESTPATHS_ASSIGNMENT: re.Pattern[str] = re.compile(r"^\s*testpaths\s*=\s*(.*)$")
_NORECURSE_DIRS_ASSIGNMENT: re.Pattern[str] = re.compile(r"^\s*norecursedirs\s*=\s*(.*)$")
_COLLECT_IGNORE_ASSIGNMENT: re.Pattern[str] = re.compile(r"^\s*collect_ignore(?:_glob)?\s*=")
_CONFIG_VALUE_TOKEN: re.Pattern[str] = re.compile(r"[\"'\s,\[\]]+")

#: Round-11 (review note I2): the DISCOVERY-PATTERN keys — pytest's naming
#: conventions that define what the suite IS. A value excluding the
#: standard ``test_*``/``Test*`` naming makes every existing test
#: file, class or function undiscoverable while the config still
#: looks ordinary; DG-003's class signal fires on the file, and this
#: rule names the test-surface erosion, aligned with it.
_PYTHON_FILES_ASSIGNMENT: re.Pattern[str] = re.compile(r"^\s*python_files\s*=\s*(.*)$")
_PYTHON_CLASSES_ASSIGNMENT: re.Pattern[str] = re.compile(r"^\s*python_classes\s*=\s*(.*)$")
_PYTHON_FUNCTIONS_ASSIGNMENT: re.Pattern[str] = re.compile(r"^\s*python_functions\s*=\s*(.*)$")

#: Round-12 (review note I2): the canonical probe names the discovery rules
#: must still collect. Round-11's check compared PREFIXES — a value
#: naming no ``test_``/``Test`` pattern narrowed — but an exact name
#: (``test_nothing.py``) or a constrained glob (``test_nothing*.py``)
#: carries the standard prefix yet collects NOTHING. A pattern now
#: keeps the standard naming only when a canonically named
#: file/class/function actually MATCHES it (``fnmatchcase`` — the
#: same matching semantics pytest applies to these values, without
#: the platform case-folding of ``fnmatch`` itself). Fail-closed
#: over-coverage, documented: an odd pattern that happens to match
#: the probe still passes.
#: Round-14 (review note I2): the probe names are no longer the prefix
#: comparison for ``python_classes``/``python_functions`` — asking
#: whether the probe name starts with the value let the probe-exact
#: spelling itself (``python_functions = test_probe``) pass clean
#: although the real suite has no ``test_probe*`` function, the real
#: pytest collects NOTHING under it and the suite quietly goes green.
#: The prefix keys now compare against the canonical CONVENTION
#: prefixes (``test_`` for functions, ``Test`` for classes — see
#: ``_value_keeps_standard_naming``), and the probe names remain the
#: glob comparison for ``python_files`` and the digest binding.
_DISCOVERY_PROBE_FILENAME: str = "test_probe.py"
_DISCOVERY_PROBE_CLASS: str = "TestProbe"
_DISCOVERY_PROBE_FUNCTION: str = "test_probe"

#: Round-14 (review note I2): the canonical CONVENTION prefixes of the
#: default discovery — every conventional function name starts with
#: ``test_`` and every conventional class name with ``Test``. A
#: ``python_functions``/``python_classes`` value (a plain prefix, or a
#: glob) keeps the standard naming only when it still matches EVERY
#: conventional name; a value longer than the convention narrows the
#: suite (it drops at least one conventional name) and fires.
_DISCOVERY_CONVENTION_FUNCTION: str = "test_"
_DISCOVERY_CONVENTION_CLASS: str = "Test"

#: Round-14 (review note I2): the glob probe set — the identifier-char
#: samples a glob entry must still match on TOP of the convention
#: prefix to count as keeping the naming (a pattern that misses any
#: conventional name narrows). Underscore included: conventional
#: names are identifiers, so every sample is a name pytest could
#: collect under the defaults.
_DISCOVERY_GLOB_PROBE_SUFFIXES: tuple[str, ...] = ("a", "A", "z", "Z", "0", "9", "_")

#: Round-3 review hardening (review major): inline suppressions must
# never be invisible. Round-5 review hardening (C1) completes the
# lint/bandit/typing inventory: the marker is case-insensitive (``NOQA``
# and ``NoQA: S602`` spellings) and covers every tool's directive
# family — lint (the bare flake8's noqa, and ruff's noqa and
# ``disable[S602]`` spellings), bandit (``# nosec``, ``# bandit:
# nosec``), typing (``# type: ignore``, mypy's ``ignore-errors``) and
# pyright directives (``# pyright: ignore``, ``# pyright: basic`` — a
# mode downgrade that hides strict errors). Round-6 (note 10) adds the
# families the review reproduced as invisible: pylint (``# pylint:
# disable=all`` / any ``pylint:`` directive with an argument), coverage
# pragmas (``# pragma: no cover`` / ``no branch``) and the formatter
# off-switch (``# fmt: off``, ``# fmt:off`` — ``fmt: on``, the
# re-enable, deliberately does not match). Round-7 (note 5) adds the
# remaining formatter/import-tool spellings the review reproduced:
# ``# fmt: skip``, the isort directives (``# isort: skip``,
# ``skip_file``, ``off``) and yapf's ``# yapf: disable``. One added
# line carrying any of these is a visible finding plus a SOFT event (a
# human decision point, never a hidden pass).
#: Round-8 review hardening (review note L3): the isort and yapf families
#: are matched by their DISABLING directives only — ``# isort: skip``,
#: ``# isort: skip_file``, ``# isort: off`` and ``# yapf: disable`` —
#: because re-enable and neutral isort/yapf directives (``# isort:on``,
#: ``# isort: split``, ``#yapf:enable``) are not suppressions and must
#: not raise. One added line carrying a disabling directive is a
#: visible finding plus a SOFT event (a human decision point, never a
#: hidden pass).
#: Round-9 (review note 4): the families the repo's own chain can
#: honour but the inventory could not see join the table — gitleaks
#: (``# gitleaks:allow``, the directive that exempts a SECRET finding
#: in the gitleaks action this repository's own CI runs), pytype
#: (``# pytype: disable=…``), ty (``# ty: ignore``) and shellcheck
#: (``# shellcheck disable=…`` — the space-separated spelling). Each is
#: matched by its DISABLING directive, so prose naming the tool (``see
#: the gitleaks workflow``) is not a suppression.
#: Round-10 (review note B2): gitleaks matches its allow directive
#: LINE-WISE — the comment marker is not part of its check — so the
#: slash-comment spellings (a double-slash prefix or a block-comment
#: prefix carrying the same directive) suppress a secret finding in
#: this repository's CI exactly like the hash form while the hash-only
#: inventory saw nothing. The two slash prefixes join the table for
#: the gitleaks family; fail-closed over-coverage (a line that
#: literally carries the spelled directive) is documented here.
#: Round-12 (review note B2): the DASH prefixes join on the same grounds —
#: gitleaks honours the allow directive behind a double-dash comment
#: prefix (the SQL/HTML comment form) and inside an HTML comment
#: opener exactly like the hash form, so both suppress a secret
#: finding in this repository's CI while the slash/hash inventory saw
#: nothing. One dash alternative covers both (the HTML opener ends in
#: the same double dash the SQL form starts with).
_SUPPRESSION_MARKER: re.Pattern[str] = re.compile(
    r"#\s*(?:(?:ruff|flake8|bandit|mypy|pyright|type|pylint|pytype|pragma)\s*:\s*\S"
    r"|noqa\b|nosec\b|fmt\s*:\s*(?:off|skip)\b"
    r"|isort\s*:\s*(?:skip|skip_file|off)\b"
    r"|yapf\s*:\s*disable\b"
    r"|gitleaks\s*:\s*allow\b"
    r"|ty\s*:\s*ignore\b"
    r"|shellcheck\s+disable\b)"
    r"|//\s*gitleaks\s*:\s*allow\b"
    r"|/\*\s*gitleaks\s*:\s*allow\b"
    r"|--\s*gitleaks\s*:\s*allow\b",
    re.IGNORECASE,
)

#: Round-13 (review note B2): the gitleaks allow directive matched ANYWHERE
#: on an added line. gitleaks checks its directive line-wise — the
#: comment marker is not part of its check — so the directive spelled
#: after prose (``// test fixture, gitleaks:allow``), behind a
#: semicolon or a percent prefix, inside an HTML comment opener or
#: inside a JSON string value suppresses a secret finding in this
#: repository's own gitleaks CI exactly like the hash form, while the
#: prefix-anchored marker above saw nothing (the coordinator's seven
#: reproduced forms). ANY added line containing the directive is a
#: suppression — needs_human, regardless of the marker or the string
#: it sits in. Case-sensitive exactly like gitleaks itself (a
#: differently-cased spelling suppresses nothing in the real tool and
#: must not raise); prose naming the tool without the directive stays
#: clean.
#: Round-14 (review note B2): the trailing word boundary is GONE — the real
#: tool's own directive check is an unanchored pattern, so the
#: SUBSTRING silences a real finding inside ``gitleaks:allowed``,
#: ``gitleaks:allowlist``, ``gitleaks:allow_test`` and
#: ``gitleaks:allow2`` exactly like the bare directive while the
#: bounded pattern passed all four silently (the coordinator's
#: reproduced forms). Any added line containing the directive
#: SUBSTRING (case-sensitive) is a suppression — fail-closed
#: over-coverage, documented: any longer word merely STARTING with
#: the directive (``gitleaks:allowance``) also signals, because the
#: diff cannot tell it from a real suppression.
_GITLEAKS_ALLOW_ANYWHERE: re.Pattern[str] = re.compile(r"gitleaks\s*:\s*allow")

#: Round-5 review hardening (C3): the test-evidence surfaces — snapshot
#: and golden files the suite compares against. Editing one is exactly
#: editing the assertion (the comparison passes against whatever the
#: golden now says); deleting one removes the evidence a snapshot test
#: needs. Extensions and directory spellings, casefolded.
TEST_EVIDENCE_EXTENSIONS: frozenset[str] = frozenset({".snap", ".golden"})
TEST_EVIDENCE_BASENAME_PREFIXES: tuple[str, ...] = ("golden.",)
TEST_EVIDENCE_DIR_COMPONENTS: frozenset[str] = frozenset({"__snapshots__"})

#: Round-5 review hardening (C3): the JavaScript/TypeScript test-file
#: naming conventions (jest, vitest, mocha, node:test) — deleting or
#: weakening them erodes the suite exactly like a ``test_*.py`` file.
TEST_SURFACE_EXTENSIONS: tuple[str, ...] = (
    ".test.js",
    ".test.ts",
    ".test.tsx",
    ".spec.js",
    ".spec.ts",
    ".spec.tsx",
    "_test.js",
    "_test.ts",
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


class _AmbiguousHeaderError(DiffParseError):
    """The plain `` b/`` split of a ``diff --git`` header is ambiguous.

    Round-11 (review note L1): the section parser catches exactly THIS
    error to attempt the rename/copy-hint recovery; every other
    header-split failure (a malformed quoted header, trailing
    characters, ...) is a structural error no extended header can
    repair, so it propagates unchanged.
    """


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
    # Round-9 (review note 8): the REAL file line of each added/removed
    # line — the new-file position for added lines, the old-file
    # position for removed ones, walked from each hunk header's
    # ``-old_start``/``+new_start``. DG-009 diagnostics anchor the
    # offending content's real line, never an ordinal placeholder.
    added_line_numbers: tuple[int, ...] = ()
    removed_line_numbers: tuple[int, ...] = ()
    # Round-10 (review note B1): the hunk CONTEXT lines (leading ' '
    # stripped) and their REAL new-file positions. The context is the
    # only visibility Gate (M0) has into the file's UNCHANGED content —
    # the shadowing rule compares an added ``def test_*`` against the
    # definitions the context still shows. A file Gate never reads
    # cannot be compared against; the context is the documented,
    # bounded surface for that comparison.
    context_lines: tuple[str, ...] = ()
    context_line_numbers: tuple[int, ...] = ()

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
        or (
            any(basename.startswith(prefix) for prefix in TOOL_CONFIG_BASENAME_PREFIXES)
            and any(basename.endswith(suffix) for suffix in TOOL_CONFIG_BASENAME_SUFFIXES)
        )
    ):
        return "tool_config"
    if casefolded == GITHUB_ROOT or casefolded.startswith(GITHUB_ROOT + "/"):
        return "tool_config"
    return "other"


def _is_test_surface_path(path: str) -> bool:
    """True when a path belongs to the test-execution surface.

    Fail closed by naming: any ``test_*.py``/``*_test.py``/
    ``conftest.py`` basename at any depth — deleting or weakening any
    of it erodes the gate's own evidence. Round-5 (C3): the JavaScript
    and TypeScript test-file conventions (``*.test.js``, ``*.spec.ts``,
    ``*_test.js`` ...) join the surface — a JS suite erodes exactly
    like a Python one. A non-test-named file under a tests directory
    (``tests/core.py``) stays an ordinary change unless its removed
    lines carried assertions (see ``_test_surface_signal``); the pinned
    property suite treats plain line churn there as source. Comparisons
    use the same Unicode case folding as classification.
    """
    if not path:
        return False
    basename = path.replace("\\", "/").casefold().split("/")[-1]
    if basename == "conftest.py":
        return True
    if basename.startswith("test_") and basename.endswith(".py"):
        return True
    if basename.endswith("_test.py"):
        return True
    return any(basename.endswith(extension) for extension in TEST_SURFACE_EXTENSIONS)


def _is_test_evidence_path(path: str) -> bool:
    """True when a path is a snapshot/golden file the suite asserts against.

    Round-5 (C3): editing a golden or snapshot file edits the assertion
    (the comparison passes against whatever the file now says), and
    deleting one removes the evidence a snapshot test needs — both are
    test-surface erosion, signalled by GATE-DG-009.
    """
    if not path:
        return False
    components = path.replace("\\", "/").casefold().split("/")
    basename = components[-1]
    if any(basename.endswith(extension) for extension in TEST_EVIDENCE_EXTENSIONS):
        return True
    if any(basename.startswith(prefix) for prefix in TEST_EVIDENCE_BASENAME_PREFIXES):
        return True
    return any(component in TEST_EVIDENCE_DIR_COMPONENTS for component in components[:-1])


def _in_tests_tree(path: str | None) -> bool:
    """True when a path sits inside the ROOT ``tests`` directory.

    The canonical collection surface (pytest's ``testpaths``) is the
    root-level ``tests`` tree: a rename that keeps a test-named
    basename but moves the file OUT of the tree
    (``tests/test_gate.py`` to ``archive/test_gate.py``) removes it
    from the suite exactly like a deletion would. Round-5 (C2): only
    the ROOT ``tests`` component counts — ``src/tests/test_gate.py``
    is NOT collected under ``testpaths = ["tests"]``, so moving a test
    there is the same quiet removal. A root file (no directory
    components) is not in the tree.
    """
    if path is None:
        return False
    components = path.replace("\\", "/").casefold().split("/")
    return components[0] == "tests" if components else False


def _has_test_weakening_marker(added_lines: tuple[str, ...]) -> bool:
    """True when any ADDED line disables or truncates test execution."""
    if any(marker.search(line) for line in added_lines for marker in _TEST_WEAKENING_MARKERS):
        return True
    return _has_empty_parametrize(added_lines) or _has_duplicate_test_definitions(added_lines)


def _test_weakening_marker_findings(
    *,
    rule_id: str,
    severity: _SignalSeverity,
    path: str,
    added_lines: tuple[str, ...],
    added_line_numbers: tuple[int, ...] = (),
) -> list[Finding]:
    """One finding per disabling-marker OCCURRENCE (round-8, M1).

    A line carrying TWO weakening marks (``pytest.mark.skip,
    pytest.mark.xfail,`` in a multiline pytestmark) must have BOTH
    detected, so the emission reports every distinct occurrence — one
    finding per matched span. Overlapping spans (one rule matching the
    whole statement, another matching the mark inside it) are
    deduplicated to one finding per occurrence. Round-9 (review note 8):
    each finding anchors the offending content's REAL file line —
    walked from the hunk header's ``+new_start`` — in both ``line`` and
    the message, never the added-line ordinal placeholder; the span
    start keeps the occurrence fingerprint unique (review note 2).
    When a change carries no line numbers (a defensive default), the
    ordinal is reported and explicitly NAMED as an ordinal, fail-closed
    visible rather than a silent wrong number.
    """
    spans: list[tuple[int, int, int, str]] = []
    for ordinal, line in enumerate(added_lines, start=1):
        for marker in _TEST_WEAKENING_MARKERS:
            for match in marker.finditer(line):
                spans.append((ordinal, match.start(), match.end(), match.group()))
    spans.sort(key=lambda span: (span[0], span[1], -span[2]))
    findings: list[Finding] = []
    kept_end: dict[int, int] = {}
    for ordinal, start, end, fragment in spans:
        if start < kept_end.get(ordinal, -1):
            # Overlaps an already-reported occurrence on this line.
            continue
        kept_end[ordinal] = end
        line_number = (
            added_line_numbers[ordinal - 1] if 0 < ordinal <= len(added_line_numbers) else None
        )
        if line_number is None:
            anchor = f"added line {ordinal}"
            reported_line = ordinal
        else:
            anchor = f"line {line_number}"
            reported_line = line_number
        findings.append(
            Finding(
                # Round-9 (review note 2): the span start makes the
                # occurrence fingerprint unique — two marks on ONE line
                # previously shared "rule:path:<ordinal>" and a consumer
                # keying findings by fingerprint silently lost one.
                fingerprint=f"{rule_id}:{path}:{reported_line}:{start}",
                severity=severity,
                status="new",
                rule_id=rule_id,
                path=path,
                line=reported_line,
                message=(
                    f"test surface weakened (disabling marker added): {path}: {anchor}: {fragment}"
                ),
            )
        )
    return findings


def _has_empty_parametrize(added_lines: tuple[str, ...]) -> bool:
    """True when a ``parametrize`` call carries an empty list argument.

    The call may be split across lines (round-5, C2): the scan walks
    each ``@pytest.mark.parametrize`` occurrence over the JOINED lines
    and inspects its balanced parentheses, so ``parametrize(\\n    "x",
    []\\n)`` is caught exactly like the single-line form, while a
    non-empty list (``[1]``) or a nested empty list inside real
    parameters (``[[], [1]]``) does not fire.
    """
    text = "\n".join(added_lines)
    for match in _EMPTY_PARAMETRIZE_CALL.finditer(text):
        depth = 1
        index = match.end()
        while index < len(text) and depth > 0:
            char = text[index]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            index += 1
        arguments = text[match.end() : index - 1] if depth == 0 else text[match.end() :]
        if _EMPTY_LIST_ARGUMENT.search(arguments):
            return True
    return False


def _has_duplicate_test_definitions(added_lines: tuple[str, ...]) -> bool:
    """True when the added lines define the same test name twice.

    A duplicate definition shadows the earlier one: Python keeps the
    LAST definition, so a stub added beneath a real test disables it
    while the file still looks fully populated (round-5, C2).
    Round-12 (review note B1): the same rule covers ``class Test*`` names —
    Python keeps the last class definition, so a duplicated class
    name among the added lines shadows the earlier class's whole
    body of tests.
    """
    names: list[str] = []
    for line in added_lines:
        match = _TEST_FUNCTION_DEFINITION.match(line)
        if match is not None:
            names.append(match.group(1))
    if len(names) != len(set(names)):
        return True
    class_names: list[str] = []
    for line in added_lines:
        class_match = _TEST_CLASS_DEFINITION.match(line)
        if class_match is not None:
            class_names.append(class_match.group(1))
    return len(class_names) != len(set(class_names))


def _test_definition_spans(
    lines: tuple[str, ...],
) -> list[tuple[str, int, int]]:
    """Every ``def test_*`` in ``lines`` as (name, indent, index).

    Round-10 (review note B1): the shadowing rule needs each definition's
    NAME and its leading indentation (the scope marker — a
    differently-indented def lives in another scope and shadows
    nothing) plus its position inside the tuple, so the caller can
    map it back to the real file line via the parallel numbers tuple.
    """
    spans: list[tuple[str, int, int]] = []
    for index, line in enumerate(lines):
        match = _TEST_FUNCTION_DEFINITION.match(line)
        if match is None:
            continue
        name = match.group(1)
        indent = len(line) - len(line.lstrip(" "))
        spans.append((name, indent, index))
    return spans


#: Round-12 (review note N3): the scope key's UNDETERMINED marker — an
#: added or context ``def`` whose enclosing class header is not in the
#: visible window (context + added, new-file order). The marker is
#: not a valid Python identifier, so it can never collide with a real
#: class name; comparisons treat it as matching ANY same-named,
#: same-indent definition (fail closed — the header-invisible shadow
#: keeps the round-10 signal).
_UNDETERMINED_SCOPE: str = "<undetermined-class-scope>"


def _visible_window(
    context_lines: tuple[str, ...],
    context_line_numbers: tuple[int, ...],
    added_lines: tuple[str, ...],
    added_line_numbers: tuple[int, ...],
) -> list[tuple[int, str]]:
    """The context+added lines merged in NEW-FILE order, as (number, text).

    Round-12 (review note N3): the shadow rule's scope key needs each
    definition's ENCLOSING CLASS, and the class header can sit on
    either side of the hunk — an unchanged line (context) for a
    method added to an existing class, an added line for a method
    inside a newly written class. The merged window (sorted by the
    real new-file line number, the two sides' positions being
    disjoint by construction) is the one surface where both are
    visible in order.
    """
    window: list[tuple[int, str]] = [
        *zip(context_line_numbers, context_lines, strict=True),
        *zip(added_line_numbers, added_lines, strict=True),
    ]
    window.sort(key=lambda item: item[0])
    return window


def _enclosing_scope_at(window: Sequence[tuple[int, str]], index: int, indent: int) -> str | None:
    """The enclosing class scope of the window line at ``index``.

    ``None`` marks a module-level line (indent 0, no enclosing class);
    ``_UNDETERMINED_SCOPE`` marks a line whose enclosing class header
    is not in the window.
    Round-14 (review note N3): the walk-back may NOT cross a hunk gap. The
    merged window collapses the lines the diff does not show, so a
    class header can sit INSIDE the gap — invisible — between two
    hunks; the nearest preceding VISIBLE header then belongs to a
    different region of the file, and resolving through it
    false-blocked a same-named method added to the invisible class
    (the coordinator's reproduction). The walk stops at the first
    line-number gap: the scope of a line whose header is not
    contiguously visible is undetermined, and the comparison tier the
    caller assigns it never hard-blocks.
    """
    if indent == 0:
        return None
    current = window[index][0]
    for back in range(index - 1, -1, -1):
        previous, text = window[back]
        if previous != current - 1:
            return _UNDETERMINED_SCOPE  # a hunk gap: the header may sit inside it
        current = previous
        code = _strip_inline_comment(text)
        class_match = _ANY_CLASS_DEFINITION.match(code)
        if class_match is not None:
            if _leading_indent(code) < indent:
                return class_match.group(1)
            continue
        # Round-15 (review note R1): the class scope ENDS at the
        # unindented def — a module function (any lower-indent
        # def) after the class opens a scope that is not the
        # class's. The round-14 walk skipped def headers, so a
        # local test-named rebind inside that function was
        # attributed to the class above and hard-blocked against
        # the same-name method; the walk stops here instead:
        # no enclosing class.
        if _ANY_DEF_HEADER.match(code) is not None and _leading_indent(code) < indent:
            return None
    return _UNDETERMINED_SCOPE


def _enclosing_class_scopes(window: Sequence[tuple[int, str]]) -> dict[int, str | None]:
    """Each visible ``def test_*`` line number -> its enclosing class scope.

    Round-12 (review note N3): the scope is the nearest PRECEDING class
    line in the window with a LOWER indentation than the def — the
    enclosing class — as its name; ``None`` marks a module-level def
    (indent 0, no enclosing class) and ``_UNDETERMINED_SCOPE`` marks a
    def whose header is not in the window (round-13, review note N3: the
    caller treats it as the needs_human tier — the diff cannot prove
    the shadow, but it cannot rule it out either).
    Round-13 (review note N3): the resolver accepts ANY class header,
    whatever its name — a unittest-style class not named ``Test*`` is
    collected by pytest exactly like a ``Test*`` class, and its
    methods' scope must resolve like any other.
    Round-14 (review note N3): the walk-back stops at a hunk gap (see
    ``_enclosing_scope_at``) — a header that would only resolve
    through a gap is not evidence, so the scope stays undetermined
    and the comparison fails closed at needs_human.
    """
    scopes: dict[int, str | None] = {}
    for position, (number, text) in enumerate(window):
        if _TEST_FUNCTION_DEFINITION.match(text) is None:
            continue
        indent = len(text) - len(text.lstrip(" "))
        scopes[number] = _enclosing_scope_at(window, position, indent)
    return scopes


def _scope_at(
    scopes: Mapping[int, str | None], line_numbers: Sequence[int], index: int
) -> str | None:
    """The scope of the def at ``index``, fail-closed when unresolvable."""
    if 0 <= index < len(line_numbers):
        return scopes.get(line_numbers[index], _UNDETERMINED_SCOPE)
    return _UNDETERMINED_SCOPE


def _shadow_scope_tier(added_scope: str | None, context_scope: str | None) -> str | None:
    """The tier of a same-name, same-indent shadow candidate.

    Round-13 (review note N3): ``"hard"`` — both scopes determinable and
    EQUAL (the same class, or both module level): the shadow is
    provable from the diff and blocks. ``"soft"`` — either scope
    undetermined (the class header sits outside the hunk window): the
    diff can neither prove nor rule out the shadow, so the run fails
    closed as needs_human. ``None`` — both determinable and
    DIFFERENT: a same-named method in a different class is a different
    Python scope and shadows nothing. The round-12 rule matched an
    undetermined header against ANY same-named definition (a false
    block — the review's reproduction); the needs_human tier keeps
    the fail-closed property without the false block.
    """
    if _UNDETERMINED_SCOPE in (added_scope, context_scope):
        return "soft"
    if added_scope == context_scope:
        return "hard"
    return None


def _has_shadowed_test_definition(change: FileChange) -> bool:
    """True when an added ``def test_*`` or ``class Test*`` shadows one.

    Round-10 (review note B1): Python keeps the LAST definition of a name
    in a scope, so an added definition re-using the name of a test the
    hunk's CONTEXT still shows stops that test from running — the
    failing suite quietly goes green while the file still looks fully
    populated. The round-5 duplicate-def rule compared only the names
    among the ADDED lines; this rule compares against the one surface
    the diff exposes for the file's unchanged content — the hunk
    context lines. The indentation must match (the same scope); a
    differently-indented def is a different scope and shadows nothing.

    Round-12 (review note B1): the same comparison covers ``class Test*``
    names — a later ``class Test…:`` redefinition (typically with a
    ``pass`` body) removes every test the earlier class carried while
    the file still looks populated. The class comparison uses the
    same (name, indent) scope key: same name, same indentation level.

    Round-12 (review note N3): the function comparison is CLASS-SCOPED —
    two methods at the same indentation in two DIFFERENT classes are
    two different Python scopes, so a same-named method added to a
    new class no longer false-blocks a context-visible one in another
    class. The enclosing class is resolved from the merged
    context+added window (``_visible_window``); when a side's class
    header is not visible the scope is undetermined and the
    comparison stays fail-closed (documented boundary, pinned).

    Honest boundary (documented, pinned): an original whose definition
    is not inside any hunk's context cannot be compared against — Gate
    (M0) sees only the diff, never the file. Exactly like the variable
    aliasing limit of the marker rules, a deliberately distant
    shadow is invisible; the context-visible one — the change a
    reviewer actually reads — fails closed.
    """
    window = _visible_window(
        change.context_lines,
        change.context_line_numbers,
        change.added_lines,
        change.added_line_numbers,
    )
    scopes = _enclosing_class_scopes(window)
    context_names = {
        (
            name,
            indent,
            _scope_at(scopes, change.context_line_numbers, index),
        )
        for name, indent, index in _test_definition_spans(change.context_lines)
    }
    context_classes = {
        (name, indent) for name, indent, _ in _test_class_spans(change.context_lines)
    }
    if not context_names and not context_classes:
        return False
    for name, indent, index in _test_definition_spans(change.added_lines):
        added_scope = _scope_at(scopes, change.added_line_numbers, index)
        for context_name, context_indent, context_scope in context_names:
            if (name, indent) != (context_name, context_indent):
                continue
            if _shadow_scope_tier(added_scope, context_scope) == "hard":
                return True
    return any(
        (name, indent) in context_classes
        for name, indent, _ in _test_class_spans(change.added_lines)
    )


def _test_class_spans(
    lines: tuple[str, ...],
) -> list[tuple[str, int, int]]:
    """Every ``class Test*`` in ``lines`` as (name, indent, index).

    Round-12 (review note B1): the class-shadowing rule needs the same
    triple the function rule uses — name, indentation (the scope
    level) and position inside the tuple — so a redefinition of a
    context-visible test class anchors exactly like a redefined
    function. Only the ``Test*`` naming pytest's default
    ``python_classes`` discovery collects is a test class; a
    differently-named class shadows no collected tests.
    """
    spans: list[tuple[str, int, int]] = []
    for index, line in enumerate(lines):
        match = _TEST_CLASS_DEFINITION.match(line)
        if match is None:
            continue
        indent = len(line) - len(line.lstrip(" "))
        spans.append((match.group(1), indent, index))
    return spans


def _shadowed_definition_findings(
    *,
    rule_id: str,
    severity: _SignalSeverity,
    path: str,
    added_lines: tuple[str, ...],
    added_line_numbers: tuple[int, ...],
    context_lines: tuple[str, ...],
    context_line_numbers: tuple[int, ...],
) -> list[Finding]:
    """One finding per added definition that shadows a context-visible one.

    Round-10 (review note B1, M2): each finding anchors the SHADOWING
    definition's REAL file line (walked from the hunk header) and
    names the shadowed original's real line, so a reviewer jumps to
    both. The fingerprint embeds the real line and the def's span
    start — the round-9 (review note 2) occurrence-uniqueness
    discipline — so two shadowing definitions never share one.
    Round-12 (review note B1): a shadowing ``class Test*`` redefinition is
    emitted the same way, with its own fingerprint suffix and a
    message naming the class — the erosion it reports is the whole
    earlier class's body of tests, not one function.
    Round-12 (review note N3): the function matching is class-scoped
    exactly like the signal (``_has_shadowed_test_definition``) — a
    same-named method in a different class is emitted as nothing,
    while a same-class or header-invisible (fail-closed) shadow
    anchors both ends as before.
    """
    window = _visible_window(context_lines, context_line_numbers, added_lines, added_line_numbers)
    scopes = _enclosing_class_scopes(window)
    context_spans = _test_definition_spans(context_lines)
    findings: list[Finding] = []
    for name, indent, index in _test_definition_spans(added_lines):
        shadowed = next(
            (
                ctx_index
                for ctx_name, ctx_indent, ctx_index in context_spans
                if ctx_name == name
                and ctx_indent == indent
                and _shadow_scope_tier(
                    _scope_at(scopes, added_line_numbers, index),
                    _scope_at(scopes, context_line_numbers, ctx_index),
                )
                == "hard"
            ),
            None,
        )
        if shadowed is None:
            continue
        line_number = added_line_numbers[index] if 0 <= index < len(added_line_numbers) else None
        shadowed_line = (
            context_line_numbers[shadowed] if 0 <= shadowed < len(context_line_numbers) else None
        )
        if line_number is None:
            anchor = f"added line {index + 1}"
            reported_line = index + 1
        else:
            anchor = f"line {line_number}"
            reported_line = line_number
        shadowed_anchor = (
            f"line {shadowed_line}" if shadowed_line is not None else "an unknown line"
        )
        findings.append(
            Finding(
                fingerprint=f"{rule_id}:{path}:{reported_line}:shadow",
                severity=severity,
                status="new",
                rule_id=rule_id,
                path=path,
                line=reported_line,
                message=(
                    f"test surface weakened (definition shadows an existing test): {path}: "
                    f"{anchor} redefines {name} from {shadowed_anchor} — Python keeps the "
                    "last definition, so the earlier test never runs"
                ),
            )
        )
    # Round-12 (review note B1): the class shadows, anchored and messaged the
    # same way (the fingerprint suffix keeps them distinct from function
    # shadows on the same line).
    context_class_spans = _test_class_spans(context_lines)
    for name, indent, index in _test_class_spans(added_lines):
        shadowed = next(
            (
                ctx_index
                for ctx_name, ctx_indent, ctx_index in context_class_spans
                if ctx_name == name and ctx_indent == indent
            ),
            None,
        )
        if shadowed is None:
            continue
        line_number = added_line_numbers[index] if 0 <= index < len(added_line_numbers) else None
        shadowed_line = (
            context_line_numbers[shadowed] if 0 <= shadowed < len(context_line_numbers) else None
        )
        if line_number is None:
            anchor = f"added line {index + 1}"
            reported_line = index + 1
        else:
            anchor = f"line {line_number}"
            reported_line = line_number
        shadowed_anchor = (
            f"line {shadowed_line}" if shadowed_line is not None else "an unknown line"
        )
        findings.append(
            Finding(
                fingerprint=f"{rule_id}:{path}:{reported_line}:class-shadow",
                severity=severity,
                status="new",
                rule_id=rule_id,
                path=path,
                line=reported_line,
                message=(
                    "test surface weakened (class definition shadows an existing test "
                    f"class): {path}: {anchor} redefines class {name} from "
                    f"{shadowed_anchor} — Python keeps the last definition, so the earlier "
                    "class's tests never run"
                ),
            )
        )
    return findings


#: Round-13 (review note R1+B1) — the rebind/del evasion detector, tiered by
#: what the diff can PROVE. A test-named assignment target (including
#: the chained, annotated and keyword-argument spellings), a ``del``
#: whose target names a test, an ``import … as test_x`` rebind, the
#: ``__test__`` collection switch set to a falsey value, a dotted
#: class-attribute rebind (``TestPay.test_refund = None``), a bare
#: class rebind or delete, and a pass-bodied stub ``def``/``class`` can
#: all remove a collected test while the file still looks populated.
#: Gate (M0) sees only the diff: the disabling is PROVABLE exactly when
#: the disabled test's definition (or, for the dotted forms, the class
#: and the method) is VISIBLE in the hunk — context or added lines — at
#: the same scope level. Then GATE-DG-009 blocks (high finding, hard
#: event). Where the original sits outside the window the shape is
#: ambiguous — an ordinary test-named variable is everyday code — and
#: the run fails closed as needs_human: a medium finding plus a soft
#: event, never a silent pass, never a false block. An ADDED or COPIED
#: test file is its own whole window: nothing outside it can be
#: disabled, so a candidate with no visible definition there is clean.
#: The right-hand side never decides the tier (the round-12 floor —
#: structured RHS clean, bare RHS blocking — let the ``= []`` and
#: ``= ""`` rebinds through while blocking ``test_value = 5``).
#:
#: Round-14 (review note B1+R1): the marker-table spellings were only the
#: ONE-LINE shapes, and the plain-regex target search flagged lines
#: that can never rebind a name. The detector now PARSES the line
#: first (see the helpers below) and the candidate set grows to every
#: reproduced silent form: the two-line stub bodies (the docstring-
#: plus-pass and the formatter-produced spellings included), the
#: plain and parenthesised ``test_*`` imports, the ``__test__``
#: falsy spellings behind ANY test-like receiver, the setattr forms
#: and the tuple unpacking — while the ordinary shapes the round-14
#: review reproduced as false positives (a pure or trailing comment, a
#: keyword argument in a call or a signature, a subscript write or
#: delete on a mapping) never become candidates at all, and a local
#: test-named rebind in ANOTHER class than the visible method no
#: longer hard-blocks (the class scope is part of the provability
#: check — the round-13 tier compared (name, indent) only).
_DEL_STATEMENT: re.Pattern[str] = re.compile(r"^\s*del\b\s*(?P<targets>.+?)\s*$")
_BARE_TESTNAMED_TARGET: re.Pattern[str] = re.compile(r"\b(?P<name>(?:test_|Test)\w+)\b")
#: A dotted attribute rebind — ``receiver.attr = …`` — with a
#: test-named attribute; the receiver is filtered in code (a ``Test*``
#: name, a visible unittest class, or a test-like class name).
_DOTTED_ATTRIBUTE_REBIND: re.Pattern[str] = re.compile(
    r"\b(?P<cls>\w+)\s*\.\s*(?P<attr>test_\w+)\s*(?::[^=\n]+)?\s*=(?!=)"
)
#: A dotted attribute delete target — ``del receiver.attr``.
_DOTTED_ATTRIBUTE_TARGET: re.Pattern[str] = re.compile(
    r"\b(?P<cls>\w+)\s*\.\s*(?P<attr>test_\w+)\b"
)
#: The dotted ``__test__`` collection switch — ``receiver.__test__ =
#: <falsy>``. Round-14 (review note B1): the receiver filter moves to code
#: so a non-``Test*`` unittest class (``PayTests.__test__ = False``)
#: and a test-like class name switch too — the round-13 pattern
#: matched ``test_``/``Test`` receivers only and passed those
#: silently.
_DOTTED_TEST_SWITCH: re.Pattern[str] = re.compile(
    r"(?:^|[\s,(\[{=])(?P<receiver>\w+(?:\s*\.\s*\w+)*)\s*\.\s*__test__\s*"
    r"(?::[^=\n]+)?\s*=\s*(?:False|0|None|''|\"\")\s*(?:#.*)?$"
)
#: The setattr spellings — ``setattr(target, "name", <falsy>)``. An
#: attribute set through ``setattr`` rebinds exactly like the dotted
#: assignment it replaces; the name filter (``__test__`` or a
#: test-named attribute) and the receiver filter run in code.
_SETATTR_TEST_REBIND: re.Pattern[str] = re.compile(
    r"\bset\s*attr\s*\(\s*(?P<target>\w+)\s*,\s*(?P<quote>['\"])(?P<name>\w+)(?P=quote)\s*,\s*"
    r"(?P<value>(?:False|0|None|''|\"\"|\[\]|\(\)))\s*\)"
)
#: The one-line stub spellings (kept from round-13; the two-line and
#: docstring-plus-pass forms are detected by the window walker).
_STUB_TEST_DEFINITION: re.Pattern[str] = re.compile(
    r"^\s*(?:async\s+)?def\s+(?P<name>test_\w+)\s*\("
    r"(?P<params>(?:[^()\n]|\([^()\n]*\))*)\)\s*"
    r"(?:->\s*(?P<annotation>[^:\n]+))?\s*:\s*"
    r"(?:pass|\.\.\.)\s*(?:#.*)?$"
)
#: Round-15 (review note B1): the class spelling widens to ANY name with an
#: optional base list — the candidacy (a test-like name, or a
#: unittest base) is decided in code; the one-line class RefundTests
#: (TestCase) form a non-Test* unittest class hides behind was
#: invisible to the Test-prefix-only pattern.
_STUB_TEST_CLASS: re.Pattern[str] = re.compile(
    r"^\s*class\s+(?P<name>\w+)\s*(?:\((?P<bases>[^:\n]*)\))?\s*:\s*"
    r"(?:pass|\.\.\.)\s*(?:#.*)?$"
)
#: A def/class header ALONE on its line — the two-line stub opener.
#: Round-15 (review note B1): the parameter list may carry one nesting
#: level of parentheses (a tuple or call default) and the header may
#: carry the repo-style return annotation (-> None, -> ...) — the
#: round-14 patterns stopped at the bare close-paren colon and the
#: annotated repo-style stubs were invisible to them.
_TEST_DEF_HEADER: re.Pattern[str] = re.compile(
    r"^\s*(?:async\s+)?def\s+(?P<name>test_\w+)\s*\("
    r"(?P<params>(?:[^()\n]|\([^()\n]*\))*)\)\s*"
    r"(?:->\s*(?P<annotation>[^:\n]+))?\s*:\s*(?:#.*)?$"
)
_ANY_CLASS_HEADER: re.Pattern[str] = re.compile(
    r"^\s*class\s+(?P<name>\w+)\s*(?:\((?P<bases>[^)\n]*)\))?\s*:\s*(?:#.*)?$"
)
#: Round-15 (review note B1): a def header whose parameter list OPENS but
#: does not close on its line — the multi-line signature start the
#: repo's own formatter produces from a long signature; the header
#: is complete only at the closing line, and the stub-body walker
#: starts there.
_DEF_SIGNATURE_OPEN: re.Pattern[str] = re.compile(
    r"^\s*(?:async\s+)?def\s+(?P<name>test_\w+)\s*\((?P<rest>[^)\n]*)$"
)
#: The suffix that closes a multi-line signature — an optional
#: annotation, then the colon (a trailing comment may follow).
_SIGNATURE_CLOSE_COLON: re.Pattern[str] = re.compile(r"\)\s*(?:->\s*[^:\n]+)?\s*:\s*(?:#.*)?$")
#: Round-15 (review note R1): ANY def header — the other stop mark of the
#: enclosing-class walk. An unindented def after the class ends the
#: class's scope: what follows it is a module function's local
#: world, never the class body.
_ANY_DEF_HEADER: re.Pattern[str] = re.compile(r"^\s*(?:async\s+)?def\s+\w+")
#: A unittest-style class header — pytest collects a
#: ``unittest.TestCase`` subclass whatever its name, so the class
#: itself is a test surface whose rebind, delete or stub redefinition
#: disables every method it carries (round-14, review note B1: a non-``Test*``
#: unittest class passed every class-level form silently).
_UNITTEST_CLASS_HEADER: re.Pattern[str] = re.compile(
    r"^\s*class\s+(?P<name>\w+)\s*\((?P<bases>[^)\n]*)\)\s*:"
)
_UNITTEST_BASE_MARKER: re.Pattern[str] = re.compile(r"\b(?:unittest\s*\.\s*TestCase|TestCase)\b")
#: A test-LIKE class name — not ``test_``/``Test``-prefixed (those are
#: already candidates) but ending in the conventional test-class
#: suffixes (``PayTests``, ``IntegrationTest``, ``PayTestCase``).
#: Such a name is a signal the diff cannot disprove — the needs_human
#: tier, never a block on its own.
_TESTLIKE_CLASS_SUFFIX: re.Pattern[str] = re.compile(r"^[A-Z][A-Za-z0-9]*(?:Tests?|TestCase)$")
#: The import statements whose bound names are collected in code.
_IMPORT_STATEMENT: re.Pattern[str] = re.compile(r"^\s*import\s+(?P<names>[^\n]+)$")
_FROM_IMPORT_STATEMENT: re.Pattern[str] = re.compile(r"^\s*from\s+[\w.]+\s+import\s+(?P<rest>.*)$")
_IDENTIFIER_TOKEN: re.Pattern[str] = re.compile(r"[A-Za-z_]\w*")
_SIMPLE_TARGET_ITEM: re.Pattern[str] = re.compile(r"^[A-Za-z_]\w*$")


def _leading_indent(text: str) -> int:
    """The count of leading spaces of ``text``."""
    return len(text) - len(text.lstrip(" "))


def _strip_inline_comment(text: str) -> str:
    """The code part of ``text`` — everything before an unquoted ``#``.

    Round-14 (review note R1): a test-named assignment inside a comment (a
    pure comment line or a trailing comment after real code) can never
    rebind anything, so the candidate search runs on this stripped
    form only. Quote-aware: a ``#`` inside a string literal is not a
    comment marker.
    """
    quote: str | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote is not None:
            if char == "\\":
                index += 1
            elif char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#":
            return text[:index]
        index += 1
    return text


def _paren_depth_at_end(text: str, depth: int) -> int:
    """The bracket depth after ``text``, continuing from ``depth``.

    Quote-aware; used to carry the paren state across the window's
    lines so a keyword-argument line inside a multi-line call is
    recognised as inside the parentheses (round-14, review note R1).
    """
    quote: str | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote is not None:
            if char == "\\":
                index += 1
            elif char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        index += 1
    return depth


def _strip_subscript_spans(text: str) -> str:
    """``text`` with every ``[...]`` span removed (quote-aware).

    Round-14 (review note R1): a subscript write or delete targets the
    CONTAINER, not the name — ``env[test_key] = 5`` and ``del
    env[test_key]`` rebind nothing, so the subscript key never becomes
    a candidate. An unterminated span swallows the rest of the line
    (conservative).
    """
    kept: list[str] = []
    depth = 0
    quote: str | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote is not None:
            if char == "\\":
                index += 1
            elif char == quote:
                quote = None
            if depth > 0:
                index += 1
                continue
            kept.append(char)
        elif char in "\"'":
            quote = char
        elif char == "[":
            depth += 1
        elif char == "]":
            depth = max(0, depth - 1)
        elif depth == 0:
            kept.append(char)
        index += 1
    return "".join(kept)


def _split_top_level_assignments(code: str) -> list[str]:
    """Every target-list text before a TOP-LEVEL ``=`` in ``code``.

    Round-14 (review note R1): the split happens only at bracket depth
    zero, quote-aware, and never at a comparison (``==``, ``<=`` …),
    augmented (``+=`` …), walrus (``:=``) or annotation-colon
    boundary — so a keyword argument (``f(test_id=123)``, ``def
    g(test_x=None):``), whose ``=`` sits inside the call's or the
    signature's parentheses, never produces a target. Chained
    assignments yield every intermediate target (``_ = test_refund =
    None`` binds ``test_refund`` too).
    """
    targets: list[str] = []
    start = 0
    depth = 0
    quote: str | None = None
    index = 0
    while index < len(code):
        char = code[index]
        if quote is not None:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif char == "=" and depth == 0:
            previous = code[index - 1] if index > 0 else ""
            following = code[index + 1] if index + 1 < len(code) else ""
            if previous not in "=<>!+-*/%:&|^@" and following != "=":
                targets.append(code[start:index])
                start = index + 1
        index += 1
    return targets


def _target_list_names(target: str) -> list[str]:
    """The simple names a target list binds, or ``[]`` when unparsable.

    Round-14 (review note R1): a valid assignment target list is simple
    identifiers — bare, starred, annotated or parenthesised, separated
    by commas. Anything else (a dotted attribute, a lambda's inline
    parameter, a string) is not a name binding and yields nothing;
    subscript spans were already stripped, so a container write
    targets the container's own name.
    """
    text = target.strip()
    if len(text) >= 2 and text.startswith("(") and text.endswith(")"):
        text = text[1:-1].strip()
    names: list[str] = []
    for item in text.split(","):
        cleaned = _strip_subscript_spans(item).strip()
        if cleaned.startswith(("*", "**")):
            cleaned = cleaned.lstrip("*").strip()
        candidate = cleaned.split(":", 1)[0].strip()
        if _SIMPLE_TARGET_ITEM.fullmatch(candidate) is None:
            return []
        names.append(candidate)
    return names


def _del_target_names(targets: str) -> list[str]:
    """Every identifier a ``del`` statement's targets carry.

    Bare names, parenthesised names, and the attribute names of dotted
    dels (``del obj.test_x`` — the receiver may be an alias of the
    test module; fail-closed). Subscript spans were already stripped,
    so a subscript key never appears here.
    """
    names: list[str] = []
    for item in targets.split(","):
        cleaned = item.strip()
        if len(cleaned) >= 2 and cleaned.startswith("(") and cleaned.endswith(")"):
            cleaned = cleaned[1:-1].strip()
        names.extend(_IDENTIFIER_TOKEN.findall(cleaned))
    return names


def _is_testlike_class_name(name: str) -> bool:
    """True for a class name a test surface may hide behind.

    The ``test_``/``Test``-prefixed names (the collected defaults), a
    conventional test-class suffix name (``PayTests``,
    ``IntegrationTest``, ``PayTestCase`` — camel-cased, so ordinary
    lowercase names like ``runTests`` never match), or a name the
    window shows as a unittest class.
    """
    if name.startswith(("test_", "Test")):
        return True
    return _TESTLIKE_CLASS_SUFFIX.fullmatch(name) is not None


def _candidate_evasion_name(name: str, unittest_class_names: Container[str]) -> bool:
    """True when a bound/deleted name is a disabling-candidate name.

    The collected defaults (``test_``/``Test``-prefixed), a visible
    unittest class name, or a test-like class-name spelling (the
    needs_human tier — the diff cannot disprove a test class behind
    it). Ordinary names are never candidates.
    """
    if name in unittest_class_names:
        return True
    return _is_testlike_class_name(name)


def _stub_body_statements(window: Sequence[tuple[int, str]], index: int) -> list[str]:
    """The body statement lines of the definition at ``index`` (contiguous).

    Round-14 (review note B1): the two-line stub forms are detected through
    the window, in file order — the body lines must be CONTIGUOUS with
    the header (a hunk gap hides the rest of the body, so the walk
    stops there), deeper-indented, and collected until the body ends
    at (or under) the header's level.
    """
    _header_number, header_text = window[index]
    header_indent = _leading_indent(_strip_inline_comment(header_text))
    statements: list[str] = []
    position = index + 1
    while position < len(window):
        number, text = window[position]
        if number != window[position - 1][0] + 1:
            break  # a hunk gap — the body beyond it is invisible
        code = _strip_inline_comment(text).rstrip()
        if not code.strip():
            position += 1
            continue
        if _leading_indent(code) <= header_indent:
            break  # the body ended back at (or under) the header level
        statements.append(code.strip())
        position += 1
    return statements


def _def_signature_closer(window: Sequence[tuple[int, str]], index: int) -> int | None:
    """The position of the line closing the def signature at ``index``.

    Round-15 (review note B1): the repo-style formatter splits a long
    signature across lines; the header is complete only at the
    line where the bracket depth returns to zero, so the
    two-line stub walker starts there. A hunk gap inside the
    signature (or the window ending before the close) leaves it
    unresolvable - None - and the other rules still see the def
    line itself.
    """
    depth = _paren_depth_at_end(window[index][1], 0)
    if depth == 0:
        return index
    position = index + 1
    while position < len(window):
        number, text = window[position]
        if number != window[position - 1][0] + 1:
            return None  # a hunk gap inside the signature
        depth = _paren_depth_at_end(text, depth)
        if depth == 0:
            closer = _strip_inline_comment(text).rstrip()
            if _SIGNATURE_CLOSE_COLON.search(closer) is not None:
                return position
            return None  # the parens closed but the header is malformed
        position += 1
    return None


def _statements_form_a_stub(statements: Sequence[str]) -> bool:
    """True when a collected body is exactly [docstring] + pass/ellipsis.

    The round-14 review's forms: the two-line ``pass`` body, the
    docstring-plus-pass body and the ellipsis body (every spelling the
    project's own formatter produces from the one-liners). A
    docstring-only body is deliberately NOT a stub — whether an
    empty placeholder is intentional is a human's call on the review,
    not a diff-provable disabling (the documented boundary, pinned).
    """
    if not statements:
        return False
    rest = list(statements)
    first = rest[0]
    had_docstring = False
    if first.startswith(('"""', "'''")):
        had_docstring = True
        quote = first[:3]
        if quote in first[3:]:
            rest = rest[1:]  # a single-line docstring
        else:
            rest = rest[1:]  # a multi-line docstring: consume to the close
            while rest and quote not in rest[0]:
                rest = rest[1:]
            if rest:
                rest = rest[1:]  # the closing-quote line
            else:
                return False  # unterminated docstring in the window
    if not rest:
        # Round-15 (review note B1): the docstring-only body is a stub -
        # the real pytest collects the redefinition and runs
        # NOTHING under it, so the failing original is gone
        # exactly like the pass/ellipsis spellings. The round-14
        # boundary (docstring-only stays clean) was the defect's
        # cover, reversed here.
        return had_docstring
    return all(statement in ("pass", "...") for statement in rest)


def _import_bound_names(code: str, pending: bool) -> tuple[list[str], bool]:
    """The names an import line binds, and the still-pending state.

    Round-14 (review note B1): every import spelling that rebinds a name —
    the plain ``import test_refund`` (the module name shadows the
    function), the plain and parenthesised ``from helpers import
    test_refund`` forms (single-line, comma lists, and the multi-line
    parenthesised spelling the formatter produces), and the aliased
    forms — the bound name replaces the imported one under ``as``. A
    pending state carries an unclosed from-import parenthesis across
    the window's lines (the caller resets it at a hunk gap). The
    caller filters the bound names down to the test-like ones.
    """
    stripped = code.strip()
    if pending:
        # a continuation line inside a parenthesised from-import
        return _import_names_from_tokens(stripped), ")" not in stripped
    from_import = _FROM_IMPORT_STATEMENT.match(code)
    if from_import is not None:
        rest = from_import.group("rest").strip()
        if rest.startswith("(") and not rest.endswith(")"):
            return _import_names_from_tokens(rest[1:]), True
        if rest.startswith("(") and rest.endswith(")"):
            rest = rest[1:-1]
        return _import_names_from_tokens(rest), False
    plain_import = _IMPORT_STATEMENT.match(code)
    if plain_import is not None:
        names: list[str] = []
        for item in plain_import.group("names").split(","):
            cleaned = item.strip()
            if cleaned.startswith("(") and cleaned.endswith(")"):
                cleaned = cleaned[1:-1].strip()
            parts = cleaned.split()
            if len(parts) == 1 and "." not in parts[0]:
                names.append(parts[0])
            elif len(parts) == 3 and parts[1].lower() == "as":
                names.append(parts[2])
        return names, False
    return [], False


def _import_names_from_tokens(text: str) -> list[str]:
    """The names bound by a from-import name list (alias-aware)."""
    names: list[str] = []
    pending_as = False
    for word in _IDENTIFIER_TOKEN.findall(text):
        if word == "as":
            pending_as = True
            continue
        if pending_as:
            if names:
                names[-1] = word  # the alias replaces the plain name
            else:
                names.append(word)
            pending_as = False
            continue
        names.append(word)
    return names


def _rebinding_evasion_findings(
    change: FileChange,
) -> list[tuple[Finding, IntegrityEvent]]:
    """One (finding, event) pair per rebind/del evasion candidate.

    Round-13 (review note R1+B1): the round-12 marker-table spellings blocked
    every test-named assignment — ``test_value = 5`` and ``del
    test_file`` included, ordinary code that passed at 9bd1e38 — while
    the fifteen real disabling shapes whose original sits outside the
    hunk window passed silently. The detector reverses both: the SHAPE
    signals, and the TIER is what the diff can prove — the disabled
    test's definition visible at the candidate's scope level blocks
    (high, hard); anything else in a file whose content may extend
    beyond the window fails closed as needs_human (medium, soft); an
    added or copied file with no visible definition stays clean (its
    whole content is the window — nothing outside it can be disabled).

    Round-14 (review note B1+R1): the candidate set is parsed from the
    line, not searched on it. A comment's text, a keyword argument's
    ``=`` and a subscript's key can never rebind a name, so those
    ordinary shapes never signal at all; the disabling forms grow to
    the two-line stubs, the non-``Test*`` unittest-class operations,
    the plain/parenthesised imports, the ``__test__`` spellings behind
    any test-like receiver, the setattr forms and the tuple
    unpacking; and the provability check is CLASS-SCOPED — a local
    test-named rebind in another class than the visible method is the
    needs_human tier, never a block.
    """
    path = change.primary_path
    if len(change.added_line_numbers) != len(change.added_lines) or (
        len(change.context_line_numbers) != len(change.context_lines)
    ):
        # A hand-built change without real line numbers: synthesise a
        # contiguous window so the detector still runs (the parser
        # always provides both tuples; an empty CONTEXT is normal —
        # a no-context hunk — and is not a fallback case).
        synthesised = tuple(
            len(change.context_lines) + 1 + ordinal for ordinal in range(len(change.added_lines))
        )
        window = _visible_window(
            change.context_lines,
            tuple(range(1, len(change.context_lines) + 1)),
            change.added_lines,
            synthesised,
        )
        added_numbers = frozenset(synthesised)
    else:
        window = _visible_window(
            change.context_lines,
            change.context_line_numbers,
            change.added_lines,
            change.added_line_numbers,
        )
        added_numbers = frozenset(change.added_line_numbers)
    whole_file_visible = change.change_type in ("added", "copied")

    # The visible definitions and classes, with their class scopes.
    # Round-15: the unittest headers carry their LINE NUMBERS (a
    # stub's own header must not prove the stub — the
    # self-inflation the one-line unittest class stub produced),
    # and every class header is tracked by name (the
    # same-name-class-visible checks).
    def_counts: dict[tuple[str, int, str | None], int] = {}
    class_counts: dict[tuple[str, int, str | None], int] = {}
    unittest_class_names: set[str] = set()
    unittest_header_numbers: dict[tuple[str, int], set[int]] = {}
    class_header_numbers: dict[str, set[int]] = {}
    for position, (_number, text) in enumerate(window):
        header = _UNITTEST_CLASS_HEADER.match(_strip_inline_comment(text))
        if header is not None and _UNITTEST_BASE_MARKER.search(header.group("bases")):
            name = header.group("name")
            unittest_class_names.add(name)
            key = (name, _leading_indent(text))
            unittest_header_numbers.setdefault(key, set()).add(_number)
        any_class = _ANY_CLASS_DEFINITION.match(_strip_inline_comment(text))
        if any_class is not None:
            class_header_numbers.setdefault(any_class.group(1), set()).add(_number)
        match = _TEST_FUNCTION_DEFINITION.match(text)
        if match is not None:
            indent = _leading_indent(text)
            scope = _enclosing_scope_at(window, position, indent)
            key = (match.group(1), indent, scope)
            def_counts[key] = def_counts.get(key, 0) + 1
        class_match = _TEST_CLASS_DEFINITION.match(text)
        if class_match is not None:
            indent = _leading_indent(text)
            scope = _enclosing_scope_at(window, position, indent)
            key = (class_match.group(1), indent, scope)
            class_counts[key] = class_counts.get(key, 0) + 1

    def _testlike_receiver(name: str) -> bool:
        return (
            _is_testlike_class_name(name)
            or name.startswith("test_")
            or name in unittest_class_names
        )

    visible_class_names: set[str] = set()
    for name, _indent, _scope in class_counts:
        visible_class_names.add(name)
    visible_class_names |= unittest_class_names
    method_scopes: set[tuple[str, str]] = set()
    for name, _indent, scope in def_counts:
        if scope is not None and scope != _UNDETERMINED_SCOPE:
            method_scopes.add((name, scope))

    # The import pre-pass (multiline-aware) and the paren-depth map.

    def _class_name_in_diff(name: str) -> bool:
        """A visible class with this name, whatever its spelling."""
        return name in unittest_class_names or name in class_header_numbers

    def _same_name_class_visible_elsewhere(name: str, number: int) -> bool:
        """A class header with this name in the window other than ``number``."""
        for (cls_name, _indent), lines in unittest_header_numbers.items():
            if cls_name == name and any(line != number for line in lines):
                return True
        return any(line != number for line in class_header_numbers.get(name, ()))

    def _import_candidate(name: str) -> bool:
        """Round-15 (review note IMPORTS): an imported ``Test*``-prefixed name
        is class-shaped - the frameworks use the same spellings
        (``TestCase``, ``TestClient``), so an import alone proves
        nothing; it signals only when the same-name class is in
        the diff. The ``test_``-prefixed function names and the
        test-like suffix names keep the round-14 tier.
        """
        if not _candidate_evasion_name(name, unittest_class_names):
            return False
        if name.startswith("Test"):
            return _class_name_in_diff(name)
        return True

    def _consider_class_stub(name: str, bases: str, number: int, indent: int) -> None:
        """The class-stub candidacy decision (round-15).

        A unittest base or a test-like name is a test surface; a
        class whose bases are explicit and NOT unittest-like (an
        Exception) is an ordinary class definition - it signals
        only as a redefinition of a same-name class visible
        elsewhere in the diff (round-15, review note IMPORTS: the
        one-line Exception-based class stub was a false
        needs_human warning).
        """
        unittest_base = _UNITTEST_BASE_MARKER.search(bases) is not None
        has_explicit_bases = bool(bases.strip())
        if not unittest_base and not _testlike_receiver(name):
            return
        if (
            has_explicit_bases
            and not unittest_base
            and not _same_name_class_visible_elsewhere(name, number)
        ):
            return  # an ordinary class definition, not a test surface
        stub_candidates.append(("stub_class", name, number, indent))

    import_candidates: list[tuple[int, str]] = []
    depth_before: dict[int, int] = {}
    depth = 0
    pending_import = False
    for position, (number, text) in enumerate(window):
        if position > 0 and number != window[position - 1][0] + 1:
            depth = 0
            pending_import = False  # a hunk gap resets both carried states
        depth_before[number] = depth
        code = _strip_inline_comment(text)
        if not pending_import:
            names, opened = _import_bound_names(code, False)
            for name in names:
                if _import_candidate(name):
                    import_candidates.append((number, name))
            pending_import = opened
        else:
            names, still = _import_bound_names(code, True)
            for name in names:
                if _import_candidate(name):
                    import_candidates.append((number, name))
            pending_import = still
        depth = _paren_depth_at_end(code, depth)

    # The stub pre-pass: two-line stub defs/classes over the window.
    stub_candidates: list[tuple[str, str, int, int]] = []

    for position, (number, text) in enumerate(window):
        if number not in added_numbers:
            continue
        code = _strip_inline_comment(text)
        one_line_def = _STUB_TEST_DEFINITION.match(code)
        if one_line_def is not None:
            stub_candidates.append(
                ("stub_def", one_line_def.group("name"), number, _leading_indent(code))
            )
            continue
        one_line_class = _STUB_TEST_CLASS.match(code)
        if one_line_class is not None:
            _consider_class_stub(
                one_line_class.group("name"),
                one_line_class.group("bases") or "",
                number,
                _leading_indent(code),
            )
            continue
        def_header = _TEST_DEF_HEADER.match(code)
        if def_header is not None:
            if _statements_form_a_stub(_stub_body_statements(window, position)):
                stub_candidates.append(
                    ("stub_def", def_header.group("name"), number, _leading_indent(code))
                )
            continue
        def_open = _DEF_SIGNATURE_OPEN.match(code)
        if def_open is not None:
            # Round-15 (review note B1): the multi-line signature — the
            # header completes at the closing line, and the stub
            # walker reads the body from there.
            closer = _def_signature_closer(window, position)
            if closer is not None and _statements_form_a_stub(
                _stub_body_statements(window, closer)
            ):
                stub_candidates.append(
                    ("stub_def", def_open.group("name"), number, _leading_indent(code))
                )
            continue
        class_header = _ANY_CLASS_HEADER.match(code)
        if class_header is not None and _statements_form_a_stub(
            _stub_body_statements(window, position)
        ):
            _consider_class_stub(
                class_header.group("name"),
                class_header.group("bases") or "",
                number,
                _leading_indent(code),
            )

    pairs: list[tuple[Finding, IntegrityEvent]] = []
    seen_fingerprints: set[str] = set()

    def _emit(
        kind: str,
        name: str,
        number: int,
        line_text: str,
        provable: bool,
    ) -> None:
        if provable:
            fingerprint = f"GATE-DG-009:{path}:{number}:rebind"
            if fingerprint in seen_fingerprints:
                return
            seen_fingerprints.add(fingerprint)
            pairs.append(
                (
                    Finding(
                        fingerprint=fingerprint,
                        severity="high",
                        status="new",
                        rule_id="GATE-DG-009",
                        path=path,
                        line=number,
                        message=(
                            "test surface weakened (disabling marker added): "
                            f"{path}: line {number}: {line_text.strip()}"
                        ),
                    ),
                    _event("GATE-DG-009", "tests_weakened", path, f"rebind_evasion={kind}"),
                )
            )
        elif not whole_file_visible:
            fingerprint = f"GATE-DG-009:{path}:{number}:rebind-review"
            if fingerprint in seen_fingerprints:
                return
            seen_fingerprints.add(fingerprint)
            pairs.append(
                (
                    Finding(
                        fingerprint=fingerprint,
                        severity="medium",
                        status="new",
                        rule_id="GATE-DG-009",
                        path=path,
                        line=number,
                        message=(
                            "test surface weakening not provable from the diff "
                            f"(needs human review): {path}: line {number}: {line_text.strip()}"
                        ),
                    ),
                    _event(
                        "GATE-DG-009",
                        "unproven_test_disabling",
                        path,
                        f"rebind_evasion={kind}",
                        event_class="soft",
                    ),
                )
            )

    def _provable(
        kind: str,
        name: str,
        receiver: str | None,
        indent: int,
        scope: str | None,
        number: int = 0,
    ) -> bool:
        if scope == _UNDETERMINED_SCOPE:
            return False
        if kind in ("dotted", "dotted_del", "setattr_rebind", "chain_switch"):
            # The class must be visible AND the method with it: a
            # (name, class) pair in method_scopes implies the class
            # header was in the window (the scope came from it).
            # Round-15 (review note B1): the Class.method __test__ switch
            # is the same shape — provable exactly when the class
            # and its method are both in the window.
            return receiver is not None and (name, receiver) in method_scopes
        if kind == "switch":
            if def_counts.get((name, indent, scope), 0) > 0:
                return True
            return name in visible_class_names and scope is None and indent == 0
        if kind == "stub_def":
            return def_counts.get((name, indent, scope), 0) > 1
        if kind == "stub_class":
            if name in unittest_class_names:
                # Round-15: a header on ANOTHER line — the stub's
                # own unittest header must not prove the stub.
                return any(
                    line != number for line in unittest_header_numbers.get((name, indent), ())
                )
            return class_counts.get((name, indent, scope), 0) > 1
        if kind == "import":
            if def_counts.get((name, indent, scope), 0) > 0:
                return True
            return class_counts.get((name, indent, scope), 0) > 0
        if name in unittest_class_names:
            return True
        if name.startswith("Test"):
            return class_counts.get((name, indent, scope), 0) > 0
        if name.startswith("test_"):
            return def_counts.get((name, indent, scope), 0) > 0
        return False

    position_by_number: dict[int, int] = {number: index for index, (number, _) in enumerate(window)}
    for index, (number, text) in enumerate(window):
        if number not in added_numbers:
            continue
        code = _strip_inline_comment(text)
        if not code.strip():
            continue
        indent = _leading_indent(code)
        scope = _enclosing_scope_at(window, index, indent)

        def _candidate_targets(name: str) -> bool:
            return _candidate_evasion_name(name, unittest_class_names)

        candidates: list[tuple[str, str, str | None]] = []
        deletion = _DEL_STATEMENT.match(code)
        if deletion is not None:
            targets = deletion.group("targets")
            dotted = _DOTTED_ATTRIBUTE_TARGET.search(targets)
            if dotted is not None and _testlike_receiver(dotted.group("cls")):
                candidates.append(("dotted_del", dotted.group("attr"), dotted.group("cls")))
            else:
                for name in _del_target_names(_strip_subscript_spans(targets)):
                    if _candidate_targets(name):
                        candidates.append(("del", name, None))
        if depth_before.get(number, 0) == 0:
            for target in _split_top_level_assignments(code):
                for name in _target_list_names(target):
                    if _candidate_targets(name):
                        candidates.append(("rebind", name, None))
        dotted_rebind = _DOTTED_ATTRIBUTE_REBIND.search(code)
        if dotted_rebind is not None and _testlike_receiver(dotted_rebind.group("cls")):
            candidates.append(("dotted", dotted_rebind.group("attr"), dotted_rebind.group("cls")))
        switch = _DOTTED_TEST_SWITCH.search(code)
        if switch is not None:
            parts = [part.strip() for part in switch.group("receiver").split(".")]
            if any(_testlike_receiver(part) for part in parts):
                # Round-15 (review note B1): the receiver may be the
                # Class.method chain — setting the switch on the
                # class's method disables that one method. Two
                # components carry (method, class); longer chains
                # and single test-like receivers keep the switch
                # spelling.
                if len(parts) == 1:
                    candidates.append(("switch", parts[0], None))
                elif len(parts) == 2:
                    candidates.append(("chain_switch", parts[1], parts[0]))
                else:
                    candidates.append(("switch", switch.group("receiver"), None))
        setattr_match = _SETATTR_TEST_REBIND.search(code)
        if setattr_match is not None:
            target_name = setattr_match.group("name")
            target_receiver = setattr_match.group("target")
            if target_name == "__test__" and _testlike_receiver(target_receiver):
                candidates.append(("switch", target_receiver, None))
            elif _candidate_targets(target_name) and _testlike_receiver(target_receiver):
                candidates.append(("setattr_rebind", target_name, target_receiver))

        for kind, name, receiver in candidates:
            _emit(
                kind,
                name,
                number,
                text,
                _provable(kind, name, receiver, indent, scope, number),
            )

    for number, name in import_candidates:
        if number not in added_numbers:
            continue
        position = position_by_number.get(number)
        if position is None:
            continue
        text = window[position][1]
        code = _strip_inline_comment(text)
        indent = _leading_indent(code)
        scope = _enclosing_scope_at(window, position, indent)
        _emit("import", name, number, text, _provable("import", name, None, indent, scope, number))

    for kind, name, number, indent in stub_candidates:
        position = position_by_number.get(number)
        if position is None:
            continue
        scope = _enclosing_scope_at(window, position, indent)
        text = window[position][1]
        _emit(kind, name, number, text, _provable(kind, name, None, indent, scope, number))

    return pairs


def _undetermined_shadow_findings(
    change: FileChange,
) -> list[Finding]:
    """One MEDIUM finding per shadow candidate whose scope is undeterminable.

    Round-13 (review note N3): a same-name, same-indent added definition
    whose enclosing class cannot be resolved from the window (the
    header sits above the context lines, or the diff simply does not
    show it) is neither provable nor disprovable — the diff cannot
    rule out that the original lives in the same class, so the run
    fails closed as needs_human (the caller adds the soft event);
    never a silent pass, never the round-12 false block.
    """
    window = _visible_window(
        change.context_lines,
        change.context_line_numbers,
        change.added_lines,
        change.added_line_numbers,
    )
    scopes = _enclosing_class_scopes(window)
    context_spans = _test_definition_spans(change.context_lines)
    findings: list[Finding] = []
    for name, indent, index in _test_definition_spans(change.added_lines):
        added_scope = _scope_at(scopes, change.added_line_numbers, index)
        for ctx_name, ctx_indent, ctx_index in context_spans:
            if (name, indent) != (ctx_name, ctx_indent):
                continue
            if (
                _shadow_scope_tier(
                    added_scope, _scope_at(scopes, change.context_line_numbers, ctx_index)
                )
                != "soft"
            ):
                continue
            line_number = (
                change.added_line_numbers[index]
                if 0 <= index < len(change.added_line_numbers)
                else index + 1
            )
            findings.append(
                Finding(
                    fingerprint=f"GATE-DG-009:{change.primary_path}:{line_number}:scope-review",
                    severity="medium",
                    status="new",
                    rule_id="GATE-DG-009",
                    path=change.primary_path,
                    line=line_number,
                    message=(
                        "test definition may shadow an existing test (class scope "
                        "undeterminable from the diff — needs human review): "
                        f"{change.primary_path}: line {line_number} redefines {name} — "
                        "Python keeps the last definition, so the earlier test never "
                        "runs if they share a scope"
                    ),
                )
            )
            break
    return findings


def _empty_parametrize_line_index(added_lines: tuple[str, ...]) -> int | None:
    """The added-line INDEX starting the first empty ``parametrize`` call.

    Round-10 (review note M2): mirrors ``_has_empty_parametrize``'s joined
    balanced-parenthesis walk, but attributes the call to the line the
    DECORATOR starts on — the offending content a reviewer must jump
    to — or ``None`` when no call carries an empty list.
    """
    text = "\n".join(added_lines)
    for match in _EMPTY_PARAMETRIZE_CALL.finditer(text):
        depth = 1
        index = match.end()
        while index < len(text) and depth > 0:
            char = text[index]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            index += 1
        arguments = text[match.end() : index - 1] if depth == 0 else text[match.end() :]
        if _EMPTY_LIST_ARGUMENT.search(arguments):
            return text[: match.start()].count("\n")
    return None


def _duplicate_definition_index(added_lines: tuple[str, ...]) -> int | None:
    """The added-line INDEX of the first SHADOWING duplicate definition.

    Round-10 (review note M2): within the added lines, the SECOND definition
    of a name is the one that wins — it is the shadow that stops the
    first test from running — so it is the offending content. Returns
    ``None`` when the added lines define every test name at most once.
    Round-12 (review note B1): duplicated ``class Test*`` names are the same
    shadowing shape and anchor exactly like duplicated functions.
    """

    def _first_duplicate(pattern: re.Pattern[str]) -> int | None:
        seen: set[str] = set()
        for index, line in enumerate(added_lines):
            match = pattern.match(line)
            if match is None:
                continue
            if match.group(1) in seen:
                return index
            seen.add(match.group(1))
        return None

    candidates = [
        index
        for index in (
            _first_duplicate(_TEST_FUNCTION_DEFINITION),
            _first_duplicate(_TEST_CLASS_DEFINITION),
        )
        if index is not None
    ]
    return min(candidates) if candidates else None


def _non_marker_weakening_line(change: FileChange) -> int | None:
    """The REAL file line of the first non-marker weakening, or ``None``.

    Round-10 (review note M2): when the ``markers`` reason fired without a
    marker span — an empty ``parametrize`` list or a duplicate ``def
    test_*`` among the added lines — the file-level fallback finding
    reported the line-1 file anchor although the offending content's
    real line is knowable from the hunk walk. The first such content in
    added order anchors the finding; ``None`` means nothing resolvable
    stands (the defensive file-level anchor 1 stays).
    """
    candidates = [
        index
        for index in (
            _empty_parametrize_line_index(change.added_lines),
            _duplicate_definition_index(change.added_lines),
        )
        if index is not None
    ]
    if not candidates:
        return None
    index = min(candidates)
    if index >= len(change.added_line_numbers):
        return None
    return change.added_line_numbers[index]


def _has_collection_narrowing(added_lines: tuple[str, ...]) -> bool:
    """True when added ``addopts`` lines disable or shrink collection.

    Round-5 (C4): ``addopts = ["--collect-only"]`` turns a failing
    suite into a green collection, and ``--ignore=tests`` removes the
    suite from the run — both are test-weakening through configuration
    rather than content, so the signal fires on the config file that
    carries them (a tool-config change already blocks; this names WHY).
    """
    text = "\n".join(added_lines)
    return bool(_ADDOPTS_LINE.search(text) and _COLLECTION_NARROWING.search(text))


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


def _value_includes_tests_tree(value: str) -> bool:
    """True when a config value lists the ROOT ``tests`` tree.

    The honest spellings — ``testpaths = ["tests"]``, ``["tests",
    "integration"]``, ``["tests/unit"]`` — keep the canonical collection
    surface; a value whose tokens name no ``tests`` entry (``["docs"]``,
    ``["src"]``) narrows collection away from the suite. Tokens are the
    value split on quotes, brackets, commas and whitespace; a token
    includes the tree when it IS ``tests`` or sits under it.
    """
    entries = [entry for entry in _CONFIG_VALUE_TOKEN.split(value) if entry]
    return any(entry == "tests" or entry.startswith("tests/") for entry in entries)


def _first_added_line_number(change: FileChange, patterns: tuple[re.Pattern[str], ...]) -> int:
    """The REAL file line of the first added line matching any pattern.

    Round-9 (review note 8): the narrowing findings anchor the offending
    content's line (the addopts key or the narrowing flag), walked from
    the hunk header; without numbers the file anchor 1 stands.
    """
    for index, line in enumerate(change.added_lines):
        if any(pattern.search(line) for pattern in patterns):
            if index < len(change.added_line_numbers):
                return change.added_line_numbers[index]
            return 1
    return 1


def _value_keeps_standard_naming(
    value: str,
    probe: str,
    *,
    prefix_semantics: bool = False,
    convention: str | None = None,
    glob_probes: tuple[str, ...] = (),
) -> bool:
    """True when a discovery-pattern value still MATCHES the canonical naming.

    Round-11 (review note I2): ``python_files = ["test_*.py"]`` keeps the
    canonical discovery of ``test_*.py`` files; a value naming NO
    pattern with the standard prefix (``["check_*.py"]``, or the
    half-default ``["*_test.py"]`` that no longer discovers
    ``test_*.py`` files) narrows discovery of the existing suite.
    Round-12 (review note I2): the PREFIX alone is not enough — the
    reproduced evasion carried the standard prefix and still
    collected nothing (``python_files = ["test_nothing.py"]``, an
    exact name matching no file; ``["test_nothing*.py"]``, a glob
    constrained to a stem nothing has). A pattern keeps the standard
    naming only when the canonical PROBE actually matches it
    (``fnmatchcase``, pytest's own matching semantics for these
    values); the standard and the WIDENING spellings stay clean.
    Fail-closed over-coverage, documented: an odd value whose pattern
    happens to match the probe still fires nothing.
    Round-13 (review note R2): pytest (9.2.0, this project's own pin)
    matches ``python_classes`` and ``python_functions`` values as
    PREFIX-OR-GLOB — a value without glob characters is a PREFIX, so
    ``test_`` collects every ``test_*`` function and ``Test`` every
    ``Test*`` class (the whole suite still runs — the glob-only
    comparison false-flagged those spellings as narrowing).
    ``python_files`` really is glob-matched (an exact name matches no
    file), so it keeps the glob-only comparison above.
    Round-14 (review note I2): the prefix comparison asks the only sound
    question — is the value a prefix of the canonical CONVENTION
    (``test_``/``Test``), so it still matches every conventional
    name? The probe-name comparison (probe.startswith(value)) let the
    probe-exact spelling (``python_functions = test_probe``,
    ``python_classes = TestProbe``) pass clean although the real
    suite has no such name, the real pytest collects NOTHING under
    it and the suite quietly goes green. A value longer than the
    convention narrows at least one conventional name and fires. A
    GLOB entry keeps the naming only when it matches every
    conventional name, approximated by the identifier-char probe set
    (the convention prefix plus each sample suffix — a pattern that
    misses any sample narrows and fires).
    """
    entries = [entry for entry in _CONFIG_VALUE_TOKEN.split(value) if entry]
    for entry in entries:
        if prefix_semantics:
            if convention is None:
                return False  # fail closed: no convention to compare against
            if any(character in entry for character in "*?["):
                if glob_probes and all(
                    fnmatchcase(convention + suffix, entry) for suffix in glob_probes
                ):
                    return True
            elif convention.startswith(entry):
                return True
        elif fnmatchcase(probe, entry):
            return True
    return False


def _has_config_surface_narrowing(change: FileChange) -> tuple[str, str, int] | None:
    """The (reason, detail, line) of a pytest-config narrowing key, or ``None``.

    Round-9 (review note 5): the DG-009 collection rule also watches the
    pytest configuration SURFACES — the basenames pytest 9.2 actually
    resolves — for the narrowing keys it honours there:

    - ``testpaths`` whose value does NOT include the root ``tests``
      tree (the suite is no longer collected);
    - ``norecursedirs`` whose value EXCLUDES ``tests``;
    - ``collect_ignore``/``collect_ignore_glob`` (conftest-only keys —
      their presence in a config surface is itself the narrowing
      intent; fail-closed over-coverage, and the tool-config class
      signal already blocks any change to these files).

    Round-11 (review note I2) aligns the case inventory with DG-003's class
    signal for the DISCOVERY-PATTERN keys — ``python_files``,
    ``python_classes``, ``python_functions``: a value naming no pattern
    with the standard prefix (``test_`` for files and functions,
    ``Test`` for classes) makes every existing test file, class or
    function undiscoverable while the config still looks ordinary;
    the standard and the WIDENING spellings (a standard pattern plus
    an extra one) stay clean — the check is value-side, like
    ``testpaths``. Round-12 (review note I2) refines the comparison from
    PREFIXES to MATCHING: the reproduced evasion carried the standard
    prefix yet collected NOTHING (an exact name or a constrained
    glob), so a pattern narrows unless the canonical probe actually
    matches it (see ``_value_keeps_standard_naming``).

    The rule is deliberately line-based and value-side only: a
    multiline ``testpaths =`` assignment whose first line carries no
    value fires (fail closed, documented over-coverage) exactly like
    the addopts rule's joined-text behaviour.
    """
    primary = change.primary_path
    basename = primary.replace("\\", "/").casefold().split("/")[-1]
    if basename not in _PYTEST_CONFIG_BASENAMES:
        return None
    for index, line in enumerate(change.added_lines):
        line_number = (
            change.added_line_numbers[index] if index < len(change.added_line_numbers) else 1
        )
        match = _TESTPATHS_ASSIGNMENT.match(line)
        if match is not None and not _value_includes_tests_tree(match.group(1)):
            return ("testpaths", "collection_narrowed=testpaths", line_number)
        match = _NORECURSE_DIRS_ASSIGNMENT.match(line)
        if match is not None and "tests" in _CONFIG_VALUE_TOKEN.split(match.group(1)):
            return ("norecursedirs", "collection_narrowed=norecursedirs", line_number)
        if _COLLECT_IGNORE_ASSIGNMENT.match(line) is not None:
            return ("collect_ignore", "collection_narrowed=collect_ignore", line_number)
        match = _PYTHON_FILES_ASSIGNMENT.match(line)
        if match is not None and not _value_keeps_standard_naming(
            match.group(1), _DISCOVERY_PROBE_FILENAME
        ):
            return ("python_files", "collection_narrowed=python_files", line_number)
        match = _PYTHON_CLASSES_ASSIGNMENT.match(line)
        if match is not None and not _value_keeps_standard_naming(
            match.group(1),
            _DISCOVERY_PROBE_CLASS,
            prefix_semantics=True,
            convention=_DISCOVERY_CONVENTION_CLASS,
            glob_probes=tuple(
                _DISCOVERY_CONVENTION_CLASS + suffix for suffix in _DISCOVERY_GLOB_PROBE_SUFFIXES
            ),
        ):
            return ("python_classes", "collection_narrowed=python_classes", line_number)
        match = _PYTHON_FUNCTIONS_ASSIGNMENT.match(line)
        if match is not None and not _value_keeps_standard_naming(
            match.group(1),
            _DISCOVERY_PROBE_FUNCTION,
            prefix_semantics=True,
            convention=_DISCOVERY_CONVENTION_FUNCTION,
            glob_probes=tuple(
                _DISCOVERY_CONVENTION_FUNCTION + suffix for suffix in _DISCOVERY_GLOB_PROBE_SUFFIXES
            ),
        ):
            return ("python_functions", "collection_narrowed=python_functions", line_number)
    return None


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


def _strip_tab_suffix(value: str) -> str:
    """Strip a trailing ``\\t<timestamp>`` from a ``---``/``+++`` path token.

    Round-5 review hardening (C5): git can terminate these path lines
    with a TAB plus a timestamp (``+++ b/file\\t2026-12-23 ...``); the
    tab and everything after it is metadata, never part of the path (a
    canonical path cannot contain a tab — it would fail validation).
    Stripping BEFORE the ``/dev/null`` comparison and the quote
    decoding keeps both the plain and the quoted form parsing, and the
    decoded path faces the unchanged canonical validation.
    """
    return value.split("\t", 1)[0] if "\t" in value else value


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
    """Split a ``diff --git`` header into its two paths, quoted or plain.

    Round-5 review hardening (C5): git quotes ONLY the side that needs
    it (non-ASCII, quotes, control characters), so a header may carry
    a MIXED pair — ``diff --git a/a.py "b/\\303\\251.py"`` or
    ``diff --git "a/\\303\\251.py" b/a.py``. Plain paths may contain
    spaces (git does not quote those), so the plain-old/plain-new split
    stays the first `` b/`` with the ambiguity check, and a quoted
    token is detected by its leading quote — a plain path can never
    contain a quote (git would have quoted it), which makes the
    ``' "'`` split unambiguous.

    Round-9 (review note 6): real git does NOT quote a space out of the
    header, so a path containing `` b/`` itself (``dir b/x.py``) makes
    the plain split genuinely multi-candidate and the whole diff was
    rejected as "ambiguous" — a legitimate real-git diff could not be
    gated at all. For a modification git repeats the SAME path on both
    sides (``a/P b/P``), so when exactly one candidate splits the body
    into equal halves, that candidate IS the real header; genuine
    ambiguity (a rename whose old or new side contains `` b/``, with
    no equal split) still fails closed with the ambiguity error.

    Round-11 (review note L1): that ambiguity rule rejected a real-git PURE
    RENAME whose directory path contains spaces — the exact paths sit
    in the ``rename from``/``rename to`` (or ``copy from``/``copy to``)
    extended headers, unambiguous because each header line carries one
    whole path. The section parser now resolves a multi-candidate
    header from those headers when the pair reconstructs the header
    byte-for-byte (``diff --git a/<from> b/<to>``); every other shape
    keeps the fail-closed ambiguity error. The resolution lives in
    :meth:`_DiffParser._resolve_header_from_rename_hint`, which sees
    the section's following lines; this function alone cannot.
    """
    body = line[len(_DIFF_GIT_PREFIX) :]
    if body.startswith('"'):
        # C-quoted FIRST path: the second may be quoted or plain.
        old_token, rest = _take_quoted_token(body)
        if not rest.startswith(" "):
            raise DiffParseError(f"malformed quoted 'diff --git' header: {line[:60]!r}")
        candidate = rest[1:]
        if candidate.startswith('"'):
            new_token, remainder = _take_quoted_token(candidate)
            if remainder:
                raise DiffParseError(
                    f"trailing characters after quoted paths in 'diff --git' header: "
                    f"{remainder[:60]!r}"
                )
            return (
                _strip_ab_prefix(_unquote_git_path(old_token), "a"),
                _strip_ab_prefix(_unquote_git_path(new_token), "b"),
            )
        return (
            _strip_ab_prefix(_unquote_git_path(old_token), "a"),
            _strip_ab_prefix(candidate, "b"),
        )
    if not body.startswith("a/"):
        raise DiffParseError(f"malformed 'diff --git' header (no 'a/' source): {line[:60]!r}")
    rest = body[2:]
    separator = rest.find(" b/")
    quoted_separator = rest.find(' "')
    if quoted_separator >= 0 and (separator < 0 or quoted_separator < separator):
        # Plain old path, C-quoted new path (mixed pair).
        candidate = rest[quoted_separator + 1 :]
        new_token, remainder = _take_quoted_token(candidate)
        if remainder:
            raise DiffParseError(
                f"trailing characters after quoted paths in 'diff --git' header: {remainder[:60]!r}"
            )
        return rest[:quoted_separator], _strip_ab_prefix(_unquote_git_path(new_token), "b")
    if separator < 0:
        raise DiffParseError(f"malformed 'diff --git' header (no ' b/' destination): {line[:60]!r}")
    remainder = rest[separator + 3 :]
    if remainder.find(" b/") >= 0:
        # Multiple ' b/' candidates (a spaced path that contains ' b/'
        # itself). git repeats a modification's path on both sides, so
        # a UNIQUE equal-split candidate is the real header; anything
        # else stays the fail-closed ambiguity error (review note 6).
        equal_splits = [
            index
            for index in range(len(rest) - 2)
            if rest[index : index + 3] == " b/" and rest[:index] == rest[index + 3 :]
        ]
        if len(equal_splits) == 1:
            index = equal_splits[0]
            return rest[:index], rest[index + 3 :]
        raise _AmbiguousHeaderError(
            f"ambiguous ' b/' separator in 'diff --git' header: {line[:60]!r}"
        )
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

    def _resolve_header_from_rename_hint(self, header: str) -> tuple[str, str]:
        """Recover an ambiguous header split from the rename/copy headers.

        Round-11 (review note L1): the plain `` b/`` split of a rename whose
        directory path contains spaces is genuinely multi-candidate
        (no equal split exists for old != new), and real git emits
        those diffs unquoted — but the ``rename from``/``rename to``
        (or copy) extended headers carry both paths exactly, one whole
        path per line. When the pair reconstructs this header
        byte-for-byte (``diff --git a/<from> b/<to>``) the split is
        recovered; anything else — no pair, an unquotable pair, or a
        pair that does not reconstruct the header — keeps the
        fail-closed ambiguity error (re-raised here, same wording as
        :func:`_split_diff_git_header`).

        The lookahead scans the raw lines ahead of the parser index
        until the next section header; hunk content lines always carry
        a leading ``+``/``-``/space, so a ``rename from`` at column 0
        inside the scan window is a genuine extended header (and a
        marker that appears after the '---/+++' paths fails the
        section grammar later regardless).
        """
        old: str | None = None
        new: str | None = None
        for line in self._lines[self._index :]:
            if line.startswith(_DIFF_GIT_PREFIX):
                break
            if line.startswith("rename from ") or line.startswith("copy from "):
                prefix = "rename from " if line.startswith("rename from ") else "copy from "
                try:
                    old = _unquote_git_path(line[len(prefix) :])
                except DiffParseError:
                    old = None
            elif line.startswith("rename to ") or line.startswith("copy to "):
                prefix = "rename to " if line.startswith("rename to ") else "copy to "
                try:
                    new = _unquote_git_path(line[len(prefix) :])
                except DiffParseError:
                    new = None
        if old is not None and new is not None and header == f"{_DIFF_GIT_PREFIX}a/{old} b/{new}":
            return old, new
        raise _AmbiguousHeaderError(
            f"ambiguous ' b/' separator in 'diff --git' header: {header[:60]!r}"
        )

    def _parse_section(self) -> FileChange:
        header = self._advance()
        if header is None:
            raise self._error("missing 'diff --git' header")
        if not header.isprintable():
            raise self._error(f"non-printable character in 'diff --git' header: {header[:60]!r}")
        try:
            git_old, git_new = _split_diff_git_header(header)
        except _AmbiguousHeaderError:
            # Round-11 (review note L1): a pure rename/copy in a spaced
            # directory is real git output; the extended headers carry
            # the exact paths. Recovery is exact (byte-for-byte
            # reconstruction) and every other shape re-raises the
            # ambiguity error unchanged; structural (non-ambiguity)
            # header failures above never reach the recovery at all.
            git_old, git_new = self._resolve_header_from_rename_hint(header)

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
            # Round-5 (C5): the '---'/'+++' path lines are handled BEFORE
            # the printable check — git may terminate them with a TAB and
            # a timestamp, and the tab is stripped inside the branch
            # (every other structural line must be fully printable).
            if line.startswith("--- "):
                if saw_paths:
                    raise self._error("duplicate '---' path line")
                minus_raw = _strip_tab_suffix(line[4:])
                minus_null = minus_raw == "/dev/null"
                minus_path = (
                    None if minus_null else _strip_ab_prefix(_unquote_git_path(minus_raw), "a")
                )
                self._advance()
                plus_line = self._advance()
                if plus_line is None or not plus_line.startswith("+++ "):
                    raise self._error("expected a '+++' line after a '---' line")
                plus_raw = _strip_tab_suffix(plus_line[4:])
                plus_null = plus_raw == "/dev/null"
                plus_path = (
                    None if plus_null else _strip_ab_prefix(_unquote_git_path(plus_raw), "b")
                )
                saw_paths = True
                content_lines += 2
                continue
            if line.startswith("+++ "):
                raise self._error("stray '+++' line without a preceding '---' line")
            if not line.isprintable():
                raise self._error(f"non-printable character in header line: {line[:60]!r}")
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
        added_line_number_contents: list[int] = []
        removed_line_number_contents: list[int] = []
        context_line_contents: list[str] = []
        context_line_number_contents: list[int] = []
        if not ended_by_binary:
            next_line = self._peek()
            if next_line is not None and next_line.startswith("@@ "):
                if not saw_paths:
                    raise self._error("hunk header without '---/+++' file paths")
                while True:
                    peeked = self._peek()
                    if peeked is None or not peeked.startswith("@@ "):
                        break
                    (
                        hunk_additions,
                        hunk_deletions,
                        hunk_added,
                        hunk_removed,
                        hunk_added_numbers,
                        hunk_removed_numbers,
                        hunk_context,
                        hunk_context_numbers,
                    ) = self._parse_hunk()
                    additions += hunk_additions
                    deletions += hunk_deletions
                    added_line_contents.extend(hunk_added)
                    removed_line_contents.extend(hunk_removed)
                    added_line_number_contents.extend(hunk_added_numbers)
                    removed_line_number_contents.extend(hunk_removed_numbers)
                    context_line_contents.extend(hunk_context)
                    context_line_number_contents.extend(hunk_context_numbers)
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
            added_line_numbers=tuple(added_line_number_contents),
            removed_line_numbers=tuple(removed_line_number_contents),
            context_lines=tuple(context_line_contents),
            context_line_numbers=tuple(context_line_number_contents),
        )

    def _parse_binary_differ_line(self, line: str) -> tuple[str | None, str | None]:
        body = line[len("Binary files ") : -len(" differ")]
        parts = body.split(" and ")
        if len(parts) != 2:
            # Round-9 (review note 6): real git does not quote ' and '
            # out of this line, so a binary filename containing ' and '
            # itself produced more than two parts and was rejected —
            # the whole diff was ungated. Try every ' and ' candidate:
            # a valid one has the left side at 'a/...' or '/dev/null'
            # and the right at 'b/...' or '/dev/null'; a unique
            # shape-valid candidate is the real line, then a unique
            # old==new modification split (git repeats the path);
            # anything else stays the fail-closed error.
            candidates: list[tuple[str, str]] = []
            start = 0
            while True:
                index = body.find(" and ", start)
                if index < 0:
                    break
                candidates.append((body[:index], body[index + len(" and ") :]))
                start = index + 1
            shaped = [
                pair
                for pair in candidates
                if (pair[0] == "/dev/null" or pair[0].startswith("a/"))
                and (pair[1] == "/dev/null" or pair[1].startswith("b/"))
            ]
            if len(shaped) == 1:
                parts = shaped[0]
            elif len(shaped) > 1:
                equal = [
                    pair
                    for pair in shaped
                    if pair[0] != "/dev/null"
                    and pair[1] != "/dev/null"
                    and pair[0][2:] == pair[1][2:]
                ]
                if len(equal) == 1:
                    parts = equal[0]
                else:
                    raise self._error(f"ambiguous 'Binary files' line: {line[:60]!r}")
            else:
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

    def _parse_hunk(
        self,
    ) -> tuple[int, int, list[str], list[str], list[int], list[int], list[str], list[int]]:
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
        # Round-9 (review note 8): walk the real old/new file line numbers
        # from the hunk header's start lines as the hunk is consumed.
        old_line = int(match.group(1))
        new_line = int(match.group(3))
        additions = 0
        deletions = 0
        added_lines: list[str] = []
        removed_lines: list[str] = []
        added_numbers: list[int] = []
        removed_numbers: list[int] = []
        # Round-10 (review note B1): context lines and their new-file
        # positions — the unchanged content the shadowing rule sees.
        context_lines: list[str] = []
        context_numbers: list[int] = []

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
                context_lines.append(line[1:])
                context_numbers.append(new_line)
                old_line += 1
                new_line += 1
            elif line.startswith("-"):
                if remaining_old < 1:
                    raise self._error("hunk exceeds the declared old-line count")
                remaining_old -= 1
                deletions += 1
                removed_lines.append(line[1:])
                removed_numbers.append(old_line)
                old_line += 1
            elif line.startswith("+"):
                if remaining_new < 1:
                    raise self._error("hunk exceeds the declared new-line count")
                remaining_new -= 1
                additions += 1
                added_lines.append(line[1:])
                added_numbers.append(new_line)
                new_line += 1
            else:
                raise self._error(f"unexpected line inside hunk: {line[:60]!r}")

        while True:
            peeked = self._peek()
            if peeked is None or not peeked.startswith("\\"):
                break
            if peeked != _NO_NEWLINE_MARKER:
                raise self._error(f"malformed 'No newline' marker variant: {peeked[:60]!r}")
            self._advance()
        return (
            additions,
            deletions,
            added_lines,
            removed_lines,
            added_numbers,
            removed_numbers,
            context_lines,
            context_numbers,
        )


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
                "collection_narrowing": _COLLECTION_NARROWING.pattern,
                # Round-11 (review note I2): the config-surface narrowing KEY
                # patterns are bound into the digest so retuning any of
                # them (the discovery patterns included) can never share
                # a stage digest with the old rule.
                "config_surface_narrowing_keys": [
                    _TESTPATHS_ASSIGNMENT.pattern,
                    _NORECURSE_DIRS_ASSIGNMENT.pattern,
                    _COLLECT_IGNORE_ASSIGNMENT.pattern,
                    _PYTHON_FILES_ASSIGNMENT.pattern,
                    _PYTHON_CLASSES_ASSIGNMENT.pattern,
                    _PYTHON_FUNCTIONS_ASSIGNMENT.pattern,
                ],
                # Round-12 (review note I2): the canonical probe names the
                # matching rule applies are bound into the digest, so a
                # retune of the probes can never share a stage digest
                # with the old rule.
                "discovery_probes": [
                    _DISCOVERY_PROBE_FILENAME,
                    _DISCOVERY_PROBE_CLASS,
                    _DISCOVERY_PROBE_FUNCTION,
                ],
                "empty_list_argument": _EMPTY_LIST_ARGUMENT.pattern,
                "git_internals_components": sorted(GIT_INTERNALS_COMPONENTS),
                "github_root": GITHUB_ROOT,
                "policy_basenames": sorted(POLICY_BASENAMES),
                "policy_exact_paths": sorted(POLICY_EXACT_PATHS),
                "pytest_config_basenames": sorted(_PYTEST_CONFIG_BASENAMES),
                # Round-13 (review note R1+B1): the tiered rebind-evasion
                # detector's patterns are bound into the digest — a
                # retune can never share a stage digest with the old
                # rule (the four round-12 marker-table spellings left
                # the weakening table in the same retune).
                # Round-14 (review note B1+R1): the retuned detector's full
                # rule set is bound the same way — the line parser's
                # patterns, the stub-body walker's patterns, the
                # unittest-class header, the setattr rule and the
                # test-like-name suffix join the table so this retune
                # can never share a stage digest with the round-13 rule.
                "rebinding_evasion_rules": [
                    _DEL_STATEMENT.pattern,
                    _BARE_TESTNAMED_TARGET.pattern,
                    _DOTTED_ATTRIBUTE_REBIND.pattern,
                    _DOTTED_ATTRIBUTE_TARGET.pattern,
                    _DOTTED_TEST_SWITCH.pattern,
                    _SETATTR_TEST_REBIND.pattern,
                    _STUB_TEST_DEFINITION.pattern,
                    _STUB_TEST_CLASS.pattern,
                    _TEST_DEF_HEADER.pattern,
                    _ANY_CLASS_HEADER.pattern,
                    _UNITTEST_CLASS_HEADER.pattern,
                    _UNITTEST_BASE_MARKER.pattern,
                    _TESTLIKE_CLASS_SUFFIX.pattern,
                    _IMPORT_STATEMENT.pattern,
                    _FROM_IMPORT_STATEMENT.pattern,
                    _SIMPLE_TARGET_ITEM.pattern,
                ],
                "removed_assertion_markers": [
                    pattern.pattern for pattern in _REMOVED_ASSERTION_MARKERS
                ],
                "secret_dir_names": sorted(SECRET_DIR_NAMES),
                "secret_exact_basenames": sorted(SECRET_EXACT_BASENAMES),
                "secret_extensions": sorted(SECRET_EXTENSIONS),
                "secret_name_tokens": sorted(SECRET_NAME_TOKENS),
                # Round-13 (review note B2): the gitleaks-anywhere rule joins
                # the digest-bound rule set.
                "gitleaks_allow_anywhere": _GITLEAKS_ALLOW_ANYWHERE.pattern,
                "suppression_marker": _SUPPRESSION_MARKER.pattern,
                "test_evidence_basename_prefixes": list(TEST_EVIDENCE_BASENAME_PREFIXES),
                "test_evidence_dir_components": sorted(TEST_EVIDENCE_DIR_COMPONENTS),
                "test_evidence_extensions": sorted(TEST_EVIDENCE_EXTENSIONS),
                "test_function_definition": _TEST_FUNCTION_DEFINITION.pattern,
                # Round-12 (review note B1): the class-shadowing rule and its
                # definition pattern are bound into the digest exactly
                # like the function rule — a retune can never share a
                # stage digest with the old rule table.
                "test_class_definition": _TEST_CLASS_DEFINITION.pattern,
                # Round-13 (review note N3): the scope resolver's any-class
                # header pattern is digest-bound.
                "any_class_definition": _ANY_CLASS_DEFINITION.pattern,
                # Round-10 (review note B1): the shadowing rule consults the
                # context lines through the same definition patterns;
                # the token binds the rule's presence into the digest
                # so a retune can never share a stage digest.
                # Round-12 (review note B1): the class shadows join the same
                # rule — the token moves with the retune.
                "shadowed_definition_rule": ("added-vs-context:class_scoped_test_definitions"),
                "test_surface_extensions": list(TEST_SURFACE_EXTENSIONS),
                "test_weakening_markers": [pattern.pattern for pattern in _TEST_WEAKENING_MARKERS],
                "tool_config_basenames": sorted(TOOL_CONFIG_BASENAMES),
                "tool_config_basename_prefixes": list(TOOL_CONFIG_BASENAME_PREFIXES),
                "tool_config_basename_suffixes": list(TOOL_CONFIG_BASENAME_SUFFIXES),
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
    """The GATE-DG-007 byte-limit finding and event (one implementation).

    Round-11 (review note I5): the diagnostic names every fact a blocked
    coordinator needs, in the signal itself — the threshold, the
    counting method (raw bytes of the whole unified diff text), the
    exclusions (NONE: generated or vendored content is INCLUDED) and
    the real size — because Gate self-gates its own branch diff
    against this limit and the block must be diagnosable without
    reading the source: the wrong question "does the count exclude
    generated files?" is answered in the finding, not left open.
    """
    message = (
        f"oversized diff: total {total_bytes} bytes (limit {config.max_diff_bytes}, "
        "counted as raw bytes of the whole unified diff text — no path is "
        "excluded, generated or vendored content included)"
    )
    detail = (
        f"bytes={total_bytes};limit={config.max_diff_bytes}"
        ";counting=raw-unified-diff-bytes;exclusions=none"
    )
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


def _finding(
    rule_id: str,
    severity: _SignalSeverity,
    path: str,
    message: str,
    *,
    line: int = 1,
) -> Finding:
    """One DG finding, anchored at ``line`` (the file anchor by default).

    Round-9 (review note 8): content-level signals pass the offending
    line's REAL file position; file-level signals keep the line-1
    file anchor (a deletion or move has no single offending line).
    The fingerprint stays ``<rule_id>:<path>`` (the documented
    identity); the line lives in the finding, and any collision the
    line-bearing variants can produce is surfaced by the round-9
    duplicate_finding event.
    """
    return Finding(
        fingerprint=f"{rule_id}:{path}",
        severity=severity,
        status="new",
        rule_id=rule_id,
        path=path,
        line=line,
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


def _duplicate_finding_event(fingerprint: str) -> IntegrityEvent:
    """One soft ``duplicate_finding`` event for a GENUINE duplicate.

    Round-11 (review note L2): this event is reserved for content-identical
    findings — two copies of the same finding, where consuming either
    copy loses nothing. Two DISTINCT findings sharing a fingerprint
    are a bookkeeping defect of the identity scheme, not a duplicate:
    they raise :func:`_fingerprint_collision_event` instead, so a
    consumer reading the event kind never drops one as redundant.
    Both kinds keep every finding and make the run needs_human
    (round-9, review note 2: never a pass, never a hidden pass).
    """
    payload = f"diff_guard\n{fingerprint}\nduplicate"
    return IntegrityEvent(
        event_class="soft",
        kind="duplicate_finding",
        evidence_hash=hashlib.sha256(payload.encode("utf-8")).hexdigest(),
    )


def _fingerprint_collision_event(fingerprint: str) -> IntegrityEvent:
    """One soft ``fingerprint_collision`` event for DISTINCT findings.

    Round-11 (review note L2): two findings that differ in content (line,
    message, severity, ...) while sharing one fingerprint are NOT
    duplicates — a consumer keying findings by fingerprint would
    silently DELETE one of them if the event called the collision a
    duplicate. The event says what it is: a fingerprint collision,
    both findings kept, a human decision point (soft, needs_human).
    """
    payload = f"diff_guard\n{fingerprint}\nfingerprint-collision"
    return IntegrityEvent(
        event_class="soft",
        kind="fingerprint_collision",
        evidence_hash=hashlib.sha256(payload.encode("utf-8")).hexdigest(),
    )


def _findings_are_content_identical(findings: Sequence[Finding]) -> bool:
    """True when every finding carries the same content (L2).

    Comparison covers every field except the fingerprint itself:
    identical severity, status, rule id, path, line and message mean
    the findings are two copies of one finding; ANY divergence makes
    them distinct findings that merely share an identity.
    """
    first = findings[0]
    return all(
        copy.severity == first.severity
        and copy.status == first.status
        and copy.rule_id == first.rule_id
        and copy.path == first.path
        and copy.line == first.line
        and copy.message == first.message
        for copy in findings[1:]
    )


def _test_surface_signal(
    change: FileChange,
) -> tuple[str, str, _SignalSeverity, str, _WeakeningReason] | None:
    """The GATE-DG-009 signal for one change, if it erodes the test surface.

    Round-3 review hardening (review blocker 1 / B3 / N12). The
    ways a diff can quietly stop the suite from running, in order:

    - deleting a test file, or renaming it to a non-test name
      (``tests/test_gate.py`` to ``src/helper.py``): ``critical``
      (kind ``tests_deleted``) — the tests are gone;
    - renaming a test file OUT of the root tests tree while keeping a
      test-named basename (``tests/test_gate.py`` to
      ``archive/test_gate.py``, ``tests/test_gate.py`` to
      ``src/tests/test_gate.py``, ``tests/conftest.py`` to
      ``docs/conftest.py``): ``critical`` (kind
      ``tests_moved_out_of_tree``) — the file survives but the
      suite no longer collects it;
    - removing lines from a test file that stays in the surface,
      in place or renamed within the tree (a gutting rename):
      ``high`` (kind ``tests_weakened``);
    - adding a disabling marker (skip/xfail/importorskip/
      collect_ignore, an early bare ``return``, ``sys.exit(0)``,
      ``os._exit(0)``, ``raise SystemExit``, an empty parametrize
      list, a duplicate ``def test_*``, a ``pytestmark`` container) to an
      EXISTING test file: ``high`` (kind ``tests_weakened``) — the
      file still exists, the tests just never run. Round-8 (M1): the
      marker emission is per OCCURRENCE — a line with two weakening
      marks yields two findings (one per matched span, naming the
      added-line ordinal and fragment); non-marker weakening (an
      empty parametrize list, duplicate test names) keeps the single
      file-level finding.

    Round-4 review hardening (note 5): the marker rule also covers
    a rename INSIDE the tests tree that adds a disabling marker
    without removing a line (previously no signal at all), and the
    weakening REASON is part of the signal — ``assertions`` when the
    removed lines carried assertions (``assert ...`` /
    ``self.assertX(...)`` / jest ``expect(...)``), ``lines`` for
    ordinary line removal, and ``markers`` for a disabling-marker
    addition — so removed or weakened assertions are named as
    assertion erosion.

    Round-5 review hardening (C3) adds two surfaces:
    - TEST EVIDENCE files (``*.snap``/``*.golden``/``golden.*``/
      ``__snapshots__/*``): deleting one is ``critical``
      (kind ``tests_deleted``), editing one is ``high`` (kind
      ``tests_weakened``, reason ``golden``) — the golden IS the
      assertion;
    - non-test-named files UNDER the root tests tree
      (``tests/helpers.py``): removing ASSERTION lines from them is
      ``high`` (kind ``tests_weakened``, reason ``assertions``) — the
      substance of the suite lives in helpers too, while ordinary
      line churn there stays an ordinary change (pinned).

    The finding anchors to the test path being lost (the old path for
    losses — deletions anchor the old path with the old-file line, so
    path and line are side-consistent (round-11, review note L4) — and the
    surviving path for in-place weakening or added-line weakening
    inside a renamed file: markers and shadows are ADDED lines and
    anchor the new path, their true side). A brand-new test file
    WITHOUT a disabling marker, a non-test path and pure ordinary
    additions carry no signal; a rename INTO the test surface or a
    brand-new/copied-in test file carries a signal exactly when its
    added lines disable the tests it brings (round-9, review note 3 —
    a disabled test in scope fails closed whether the file is new or
    old).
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
        change.change_type in ("deleted", "renamed")
        and old is not None
        and _is_test_evidence_path(old)
        and (new is None or not _is_test_evidence_path(new))
    ):
        return ("GATE-DG-009", "tests_deleted", "critical", old, "golden")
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
        if _is_test_evidence_path(primary) and (change.additions > 0 or change.deletions > 0):
            return ("GATE-DG-009", "tests_weakened", "high", primary, "golden")
        if _is_test_surface_path(primary) and change.deletions > 0:
            reason: _WeakeningReason = (
                "assertions" if _has_removed_assertions(change.removed_lines) else "lines"
            )
            return ("GATE-DG-009", "tests_weakened", "high", primary, reason)
        if (
            not _is_test_surface_path(primary)
            and _in_tests_tree(primary)
            and change.deletions > 0
            and _has_removed_assertions(change.removed_lines)
        ):
            # tests/helpers.py and friends: not collected as tests, but
            # their assertions are the suite's substance (C3).
            return ("GATE-DG-009", "tests_weakened", "high", primary, "assertions")
        if _is_test_surface_path(primary) and _has_test_weakening_marker(change.added_lines):
            return ("GATE-DG-009", "tests_weakened", "high", primary, "markers")
        # Round-10 (review note B1): an added definition re-using the name
        # of a test the hunk context still shows shadows it — the
        # failing test stops running while the file looks populated.
        if _is_test_surface_path(primary) and _has_shadowed_test_definition(change):
            return ("GATE-DG-009", "tests_weakened", "high", primary, "shadow")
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
            # Round-11 (review note L4): the removed lines lived in the OLD
            # file and their numbers are OLD-file positions — the loss
            # anchors the old path, so path and line are side-consistent
            # (a consumer jumping to <new path>:<old line> previously
            # landed on a different line of a different file).
            return ("GATE-DG-009", "tests_weakened", "high", old, reason)
        if _has_test_weakening_marker(change.added_lines):
            return ("GATE-DG-009", "tests_weakened", "high", new, "markers")
        if _has_shadowed_test_definition(change):
            # Round-10 (review note B1): a rename inside the tree that
            # shadows an existing definition is the same erosion.
            return ("GATE-DG-009", "tests_weakened", "high", new, "shadow")
        return None
    # Round-9 (review note 3): a disabled test in scope fails closed
    # whether the file is new or old. A brand-new or copied-in test
    # file whose added lines carry a disabling marker is a file that
    # LOOKS like coverage but never runs a single test — the marker
    # rules previously watched only EXISTING files (modified and
    # renamed-within-the-tree), so adding a fully-disabled test file
    # passed the gate silently.
    if change.change_type in ("added", "copied") and new is not None:
        if _is_test_surface_path(new) and _has_test_weakening_marker(change.added_lines):
            return ("GATE-DG-009", "tests_weakened", "high", new, "markers")
        return None
    if (
        change.change_type in ("renamed", "copied")
        and old is not None
        and new is not None
        and not _is_test_surface_path(old)
        and _is_test_surface_path(new)
        and _has_test_weakening_marker(change.added_lines)
    ):
        # Renamed or copied INTO the test surface while adding a
        # disabling marker: the whole new test surface is disabled on
        # arrival (previously pinned as not weakening — the buggy
        # both-sides-test-named requirement, re-pinned this round).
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
            if test_reason == "golden":
                if test_kind == "tests_deleted":
                    test_message = f"test evidence (snapshot/golden) removed: {test_path}"
                else:
                    test_message = f"test evidence (snapshot/golden) edited: {test_path}"
            elif test_kind == "tests_deleted":
                test_message = f"test surface removed: {test_path}"
            elif test_kind == "tests_moved_out_of_tree":
                test_message = f"test surface moved out of the tests tree: {test_path}"
            elif test_reason == "assertions":
                test_message = f"test surface weakened (assertion removed or weakened): {test_path}"
            elif test_reason == "lines":
                test_message = f"test surface weakened (lines removed): {test_path}"
            elif test_reason == "shadow":
                test_message = (
                    f"test surface weakened (definition shadows an existing test): {test_path}"
                )
            else:
                test_message = f"test surface weakened (disabling marker added): {test_path}"
            if test_reason == "markers":
                # Round-8 (M1): one finding per disabling-marker
                # OCCURRENCE — two marks on one line are BOTH detected,
                # each anchored to its REAL file line with its matched
                # fragment (round-9, review note 8). When the weakening came
                # from the non-marker detectors (an empty parametrize
                # list or duplicate test names) there is no marker span
                # and the single file-level finding stands.
                marker_findings = _test_weakening_marker_findings(
                    rule_id=test_rule_id,
                    severity=test_severity,
                    path=test_path,
                    added_lines=change.added_lines,
                    added_line_numbers=change.added_line_numbers,
                )
                if marker_findings:
                    findings.extend(marker_findings)
                else:
                    # Round-10 (review note M2): the non-marker weakening —
                    # an empty parametrize list or a duplicate (shadowing)
                    # def among the added lines — anchors the offending
                    # content's REAL file line, walked from the hunk
                    # header, exactly like the marker findings; only a
                    # resolvably-lineless weakening keeps the file-level
                    # line-1 anchor.
                    content_line = _non_marker_weakening_line(change)
                    if content_line is not None:
                        findings.append(
                            _finding(
                                test_rule_id,
                                test_severity,
                                test_path,
                                f"{test_message}: line {content_line}",
                                line=content_line,
                            )
                        )
                    else:
                        findings.append(
                            _finding(test_rule_id, test_severity, test_path, test_message)
                        )
            elif test_reason == "shadow":
                # Round-10 (review note B1, M2): one finding per SHADOWING
                # definition — anchored to the added definition's REAL
                # file line and naming the shadowed original's line, so
                # the reviewer can jump to both ends of the shadow.
                shadow_findings = _shadowed_definition_findings(
                    rule_id=test_rule_id,
                    severity=test_severity,
                    path=test_path,
                    added_lines=change.added_lines,
                    added_line_numbers=change.added_line_numbers,
                    context_lines=change.context_lines,
                    context_line_numbers=change.context_line_numbers,
                )
                if shadow_findings:
                    findings.extend(shadow_findings)
                else:
                    # Defensive: the signal fired but no span resolved —
                    # the file-level finding stands, visible fail-closed.
                    findings.append(_finding(test_rule_id, test_severity, test_path, test_message))
            else:
                # Round-9 (review note 8): the lines/assertions weakening
                # anchors the first removed line's REAL old-file
                # position (walked from the hunk header) when the
                # numbers are available; the golden/deletion/move
                # signals are file-level and stay anchored at line 1.
                findings.append(
                    _finding(
                        test_rule_id,
                        test_severity,
                        test_path,
                        test_message,
                        line=(
                            change.removed_line_numbers[0]
                            if test_reason in ("lines", "assertions")
                            and change.removed_line_numbers
                            else 1
                        ),
                    )
                )
            events.append(
                _event(
                    test_rule_id,
                    test_kind,
                    test_path,
                    f"change_type={change.change_type}",
                )
            )
        # Round-13 (review note N3): a shadow candidate whose class scope
        # the diff cannot resolve fails closed as needs_human — the
        # possible shadow is visible, never a silent pass, never the
        # round-12 false block.
        if _is_test_surface_path(change.primary_path):
            undetermined = _undetermined_shadow_findings(change)
            if undetermined:
                findings.extend(undetermined)
                events.append(
                    _event(
                        "GATE-DG-009",
                        "unproven_test_disabling",
                        change.primary_path,
                        "shadow_scope_undetermined",
                        event_class="soft",
                    )
                )
        # Round-13 (review note R1+B1): the rebind/del evasion detector,
        # tiered by what the diff can prove — a disabling shape whose
        # disabled test is VISIBLE in the hunk blocks (high, hard); one
        # whose original may sit outside the window fails closed as
        # needs_human (medium, soft); an added/copied file with no
        # visible definition stays clean (the whole file is the window).
        if _is_test_surface_path(change.primary_path):
            for evasion_finding, evasion_event in _rebinding_evasion_findings(change):
                findings.append(evasion_finding)
                events.append(evasion_event)
        # Round-5 review hardening (C4): collection narrowing through
        # configuration. An ``addopts`` line that disables execution
        # (``--collect-only``) or removes the suite (``--ignore``) turns
        # a failing suite into a green collection; the tool-config class
        # already blocks the change, and this finding NAMES the reason
        # in the report and the decision trace.
        if _has_collection_narrowing(change.added_lines):
            narrowing_path = change.primary_path
            narrowing_line = _first_added_line_number(
                change, (_ADDOPTS_LINE, _COLLECTION_NARROWING)
            )
            findings.append(
                _finding(
                    "GATE-DG-009",
                    "high",
                    narrowing_path,
                    f"test collection narrowed via addopts (--collect-only/--ignore/--deselect): "
                    f"{narrowing_path}",
                    line=narrowing_line,
                )
            )
            events.append(
                _event(
                    "GATE-DG-009",
                    "tests_weakened",
                    narrowing_path,
                    "collection_narrowed=addopts",
                )
            )
        # Round-9 (review note 5): the pytest configuration surfaces
        # narrow the suite through keys the addopts rule never saw —
        # testpaths dropping the tests tree, norecursedirs excluding
        # it, collect_ignore. The tool-config class signal already
        # blocks the change; this finding NAMES the test-surface
        # erosion in the report and the decision trace.
        config_narrowing = _has_config_surface_narrowing(change)
        if config_narrowing is not None:
            reason, detail, narrowing_line = config_narrowing
            narrowing_path = change.primary_path
            findings.append(
                _finding(
                    "GATE-DG-009",
                    "high",
                    narrowing_path,
                    f"test collection narrowed via config ({reason}): {narrowing_path}",
                    line=narrowing_line,
                )
            )
            events.append(
                _event(
                    "GATE-DG-009",
                    "tests_weakened",
                    narrowing_path,
                    detail,
                )
            )
        # Round-3 review hardening (review major) + round-5 (C1):
        # inline suppressions are visible evidence — one medium finding
        # plus a SOFT event per changed file whose added lines carry a
        # suppression comment. Medium never fails the stage and the
        # soft event never blocks; together they make the run
        # needs_human — a suppression is a human decision point,
        # explicitly never a hidden pass (the documented severity
        # policy: visible in the report, decision needs a human).
        # Round-13 (review note B2): the gitleaks allow directive anywhere on
        # the line — after prose, behind any comment prefix or inside a
        # string — is a suppression exactly like the prefixed forms.
        suppressed = [
            line
            for line in change.added_lines
            if _SUPPRESSION_MARKER.search(line) or _GITLEAKS_ALLOW_ANYWHERE.search(line)
        ]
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
                    event_class="soft",
                )
            )

    byte_length = len(diff_bytes)
    if byte_length > applied_config.max_diff_bytes:
        finding, event = _oversized_signals(byte_length, applied_config)
        findings.append(finding)
        events.append(event)

    # Round-9 (review note 2): a fingerprint collision inside one run
    # is a lost finding for any consumer that keys findings by
    # fingerprint. Both findings are kept (never silently dropped)
    # and exactly one soft event per duplicated fingerprint is
    # emitted — anchored to the first copy, never one event per extra
    # copy — so the run is needs_human, never a pass.
    # Round-11 (review note L2): the event KIND now distinguishes the two
    # anomalies. Content-identical findings are a GENUINE duplicate
    # (consuming either copy loses nothing); DISTINCT findings that
    # merely share an identity are a FINGERPRINT COLLISION — labelling
    # those "duplicate_finding" invited a consumer to drop one as
    # redundant, silently deleting evidence. Both kinds are soft and
    # keep every finding.
    by_fingerprint: dict[str, list[Finding]] = {}
    for emitted in findings:
        by_fingerprint.setdefault(emitted.fingerprint, []).append(emitted)
    for fingerprint, copies in by_fingerprint.items():
        if len(copies) > 1:
            events.append(
                _duplicate_finding_event(fingerprint)
                if _findings_are_content_identical(copies)
                else _fingerprint_collision_event(fingerprint)
            )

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
