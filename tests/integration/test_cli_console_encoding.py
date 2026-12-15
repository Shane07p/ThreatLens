"""The installed `threatlens` command, run as a user runs it, with a cp1252 stdout.

The unit tests call the entry point function. This one starts the console script that
`pyproject.toml` installs, so it also fails if the script stops pointing at that function.
`PYTHONIOENCODING=cp1252` gives stdout the encoding a piped Windows console has, on any OS.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.db,
    pytest.mark.skipif(not os.getenv("THREATLENS_TEST_DSN"), reason="no THREATLENS_TEST_DSN"),
]


def test_db_init_exits_zero_through_a_cp1252_pipe() -> None:
    script = shutil.which("threatlens", path=str(Path(sys.executable).parent))
    assert script, "the threatlens console script is not installed; run uv sync"
    env = {
        **os.environ,
        "DATABASE_URL": os.environ["THREATLENS_TEST_DSN"],
        "PYTHONIOENCODING": "cp1252",
    }

    result = subprocess.run(
        [script, "db", "init"], env=env, capture_output=True, timeout=120, check=False
    )

    assert result.returncode == 0, result.stderr.decode("cp1252", errors="replace")
    assert b"Schema applied successfully" in result.stdout
