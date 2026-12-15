"""The CLI must never fail because the console cannot show a character.

On Windows, a piped or redirected stdout is encoded as cp1252, which has no ✔, ✖ or →.
Python opens stdout strictly, so one of those characters in a message raised
UnicodeEncodeError. `db init` printed its success line inside the `try` around the
schema call, so the schema was applied and the command then reported that applying it
had failed, with exit code 1 and a suggestion to start Postgres. `ingest attack` crashed
on its success line after committing, and `--help` crashed on the arrows in the help text.
"""

from __future__ import annotations

import io
import sys
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from threatlens import cli
from threatlens.cli import app, run


@pytest.fixture(autouse=True)
def _cli_needs_settings(configured_env: str) -> None:
    """Every CLI command loads Settings, so this module opts in to a DATABASE_URL."""


def _run_with_cp1252_stdout(monkeypatch: pytest.MonkeyPatch, *args: str) -> tuple[int, str]:
    """Run the console-script entry point with stdout as a piped Windows console has it."""
    stdout = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")  # strict, like the real one
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "argv", ["threatlens", *args])
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)  # Typer replaces it; restore after
    with pytest.raises(SystemExit) as exited:
        run()
    stdout.flush()
    return exited.value.code, stdout.buffer.getvalue().decode("cp1252")


@patch("threatlens.graph.store.init_schema")
@patch("threatlens.graph.store.get_engine")
def test_db_init_exits_zero_when_stdout_cannot_encode_the_tick(
    _get_engine, _init_schema, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out = _run_with_cp1252_stdout(monkeypatch, "db", "init")

    assert code == 0
    assert "Schema applied successfully" in out


def test_help_survives_a_stdout_that_cannot_encode_arrows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    code, out = _run_with_cp1252_stdout(monkeypatch, "ingest", "--help")

    assert code == 0
    assert "mappings" in out


@patch("threatlens.graph.store.init_schema")
@patch("threatlens.graph.store.get_engine")
def test_a_failed_success_message_is_not_reported_as_a_failed_init(
    _get_engine, _init_schema
) -> None:
    """Whatever goes wrong while printing, it must not be blamed on the schema."""
    with patch.object(cli.console, "print", side_effect=BrokenPipeError("stdout closed")):
        result = CliRunner().invoke(app, ["db", "init"])

    assert "schema init failed" not in result.output.lower()
    assert "start postgres" not in result.output.lower()
