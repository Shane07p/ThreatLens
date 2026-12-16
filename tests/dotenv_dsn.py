"""Find the test database's DSN where a developer keeps it, and say when it is missing.

Every integration module decides at collection time whether to skip, from the process
environment. `.env` is read only by `get_settings()`, later or never, so a DSN kept there
was never seen: 103 database tests skipped while the run reported green. `conftest.py`
calls `export_test_dsn_from_dotenv` before anything is collected.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, MutableMapping
from pathlib import Path
from typing import Any

from dotenv import dotenv_values

VARIABLE = "THREATLENS_TEST_DSN"


def export_test_dsn_from_dotenv(
    env_file: Path, environ: MutableMapping[str, str] = os.environ
) -> str | None:
    """Copy THREATLENS_TEST_DSN from `env_file` into `environ`, unless it is already set.

    Only that one variable. Loading the whole file would also set DATABASE_URL for every
    unit test, and the test that a missing DATABASE_URL is rejected could no longer see the
    missing case.

    Returns the DSN `environ` now holds, or None when there is none.
    """
    if environ.get(VARIABLE):
        return environ[VARIABLE]
    value = dotenv_values(env_file).get(VARIABLE) if env_file.is_file() else None
    if not value:
        return None
    environ[VARIABLE] = value
    return value


def skipped_for_missing_dsn(skipped_reports: Iterable[Any]) -> int:
    """How many of these skip reports were skipped for want of a test database."""
    return sum(1 for report in skipped_reports if VARIABLE in str(report.longrepr))
