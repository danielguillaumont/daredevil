from pathlib import Path

import pytest
import yaml

from daredevil.config import (
    Settings,
    detections_dir,
    load_settings,
    products_file,
    project_root,
    resolve_path,
)

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ("DAREDEVIL_CONFIG", "DAREDEVIL_VERDICT_MODEL", "DAREDEVIL_WORKSPACE_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)


def test_example_yaml_matches_builtin_defaults() -> None:
    example = yaml.safe_load((ROOT / "daredevil.example.yaml").read_text(encoding="utf-8"))
    from_file = Settings.model_validate(example)
    assert from_file.model_dump() == Settings().model_dump()


def test_yaml_file_is_loaded(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cfg = tmp_path / "custom.yaml"
    cfg.write_text("heartbeat:\n  min_windows: 5\nkingpin:\n  allowed_hosts: [WIN11-LAB-01]\n")
    monkeypatch.setenv("DAREDEVIL_CONFIG", str(cfg))
    settings = load_settings()
    assert settings.heartbeat.min_windows == 5
    assert settings.kingpin.allowed_hosts == ["WIN11-LAB-01"]
    assert settings.heartbeat.window_minutes == 15


def test_default_yaml_in_cwd_is_loaded(tmp_path: Path) -> None:
    (tmp_path / "daredevil.yaml").write_text("echolocation:\n  min_active_senses: 3\n")
    assert load_settings().echolocation.min_active_senses == 3


def test_env_overrides_yaml(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / "daredevil.yaml").write_text("heartbeat:\n  min_windows: 5\n")
    monkeypatch.setenv("DAREDEVIL_HEARTBEAT__MIN_WINDOWS", "7")
    assert load_settings().heartbeat.min_windows == 7


def test_short_aliases(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DAREDEVIL_VERDICT_MODEL", "some-model")
    monkeypatch.setenv("DAREDEVIL_WORKSPACE_ID", "00000000-0000-0000-0000-000000000000")
    settings = load_settings()
    assert settings.verdict.model == "some-model"
    assert settings.live.workspace_id == "00000000-0000-0000-0000-000000000000"


def test_invalid_threshold_rejected() -> None:
    with pytest.raises(ValueError, match="greater than or equal to 1"):
        Settings.model_validate({"heartbeat": {"min_windows": 0}})


def test_paths_resolve_against_project_root() -> None:
    root = project_root()
    assert resolve_path(None, "detections") == root / "detections"
    assert resolve_path(Path("x/y"), "unused") == root / "x" / "y"
    absolute = Path(root.anchor) / "abs"
    assert resolve_path(absolute, "unused") == absolute
    assert detections_dir(Settings()) == root / "detections"
    assert products_file(Settings()).name == "security_products.yaml"
    assert products_file(Settings(paths={"products": "p.yaml"})) == root / "p.yaml"
