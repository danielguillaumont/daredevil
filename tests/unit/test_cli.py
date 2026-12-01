from pathlib import Path

from typer.testing import CliRunner

from daredevil import __version__
from daredevil.cli import app

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_init_writes_config_and_refuses_overwrite(tmp_path: Path) -> None:
    target = tmp_path / "daredevil.yaml"
    result = runner.invoke(app, ["init", "--path", str(target)])
    assert result.exit_code == 0
    assert "heartbeat:" in target.read_text(encoding="utf-8")
    again = runner.invoke(app, ["init", "--path", str(target)])
    assert again.exit_code == 1
