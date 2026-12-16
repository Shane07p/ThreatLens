"""Integration tests find the test database's DSN in `.env`, and say so when they cannot.

Every integration module decides at collection time whether to skip, from the process
environment. `.env` was read only by `get_settings()`, later or never, so a DSN kept there
was never seen: 103 database tests skipped and the run still reported green.
"""

from __future__ import annotations

from pathlib import Path

from dotenv_dsn import export_test_dsn_from_dotenv, skipped_for_missing_dsn

DSN = "postgresql://u:p@127.0.0.1:5433/threatlens_test"


def write_env(tmp_path: Path, *lines: str) -> Path:
    path = tmp_path / ".env"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_a_dsn_kept_only_in_dotenv_is_exported(tmp_path):
    environ: dict[str, str] = {}

    found = export_test_dsn_from_dotenv(write_env(tmp_path, f"THREATLENS_TEST_DSN={DSN}"), environ)

    assert found == DSN
    assert environ == {"THREATLENS_TEST_DSN": DSN}


def test_an_exported_dsn_wins_over_dotenv(tmp_path):
    environ = {"THREATLENS_TEST_DSN": "postgresql://from-the-shell/db"}

    found = export_test_dsn_from_dotenv(write_env(tmp_path, f"THREATLENS_TEST_DSN={DSN}"), environ)

    assert found == "postgresql://from-the-shell/db"
    assert environ == {"THREATLENS_TEST_DSN": "postgresql://from-the-shell/db"}


def test_nothing_else_in_dotenv_is_exported(tmp_path):
    """Loading the whole file would set DATABASE_URL for every unit test, and the test that
    a missing DATABASE_URL is rejected could no longer see the missing case."""
    environ: dict[str, str] = {}
    env_file = write_env(
        tmp_path, f"THREATLENS_TEST_DSN={DSN}", "DATABASE_URL=postgresql://prod/db", "NVD_API_KEY=k"
    )

    export_test_dsn_from_dotenv(env_file, environ)

    assert set(environ) == {"THREATLENS_TEST_DSN"}


def test_no_dotenv_and_no_variable_exports_nothing(tmp_path):
    environ: dict[str, str] = {}

    assert export_test_dsn_from_dotenv(tmp_path / ".env", environ) is None
    assert environ == {}


def test_an_empty_value_in_dotenv_is_not_a_dsn(tmp_path):
    environ: dict[str, str] = {}

    assert export_test_dsn_from_dotenv(write_env(tmp_path, "THREATLENS_TEST_DSN="), environ) is None
    assert environ == {}


class _Report:
    def __init__(self, reason: str) -> None:
        self.longrepr = ("tests/integration/test_x.py", 1, f"Skipped: {reason}")


def test_skips_for_a_missing_dsn_are_counted_and_other_skips_are_not():
    reports = [
        _Report("no THREATLENS_TEST_DSN"),
        _Report("no THREATLENS_TEST_DSN"),
        _Report("needs the mappings snapshot"),
    ]

    assert skipped_for_missing_dsn(reports) == 2
