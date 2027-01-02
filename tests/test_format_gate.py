"""Format gate for Gate (M0, Session 5 round-2 review, note 1).

``ruff format --check`` reported three unformatted files at the round-1
head (``src/gate_core/cli.py``, ``src/gate_core/diff_guard.py``,
``tests/test_cli.py``): the format gate is not part of the five gates, so
nothing failed when formatting drifted. This test makes the pytest gate
cover it: a formatting regression now fails the suite instead of passing
silently.

Run: ``uv run pytest``
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

REPO_ROOT: Path = Path(__file__).resolve().parents[1]


class TestFormatGate:
    """``ruff format --check .`` must pass over the whole repository."""

    def test_ruff_format_check_passes(self) -> None:
        ruff = shutil.which("ruff")
        assert ruff is not None, "ruff must be on PATH (the gate env is `uv run pytest`)"
        completed = subprocess.run(  # noqa: S603
            [ruff, "format", "--check", "."],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert completed.returncode == 0, (
            "files need `ruff format`:\n" + completed.stdout + completed.stderr
        )
