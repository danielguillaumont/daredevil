"""Kingpin's safety guard. WinRM, Hyper-V and Sentinel are never reached: probes are fakes."""

from __future__ import annotations

import inspect
import shutil
from pathlib import Path

import pytest

from daredevil import audit as chained
from daredevil.config import Settings, project_root
from daredevil.kingpin import audit, guard
from daredevil.kingpin.guard import GuardRefusal, authorize, check_host, check_technique

LAB_EMULATIONS = project_root() / "lab" / "emulations"


class Probe:
    def __init__(
        self,
        registry: int | Exception | None = None,
        tags: frozenset[str] | Exception = frozenset(),
    ) -> None:
        self.registry = registry
        self.tags = tags
        self.calls: list[str] = []

    def registry_marker(self, host: str) -> int | None:
        self.calls.append(f"registry:{host}")
        if isinstance(self.registry, Exception):
            raise self.registry
        return self.registry

    def device_tags(self, host: str) -> frozenset[str]:
        self.calls.append(f"tags:{host}")
        if isinstance(self.tags, Exception):
            raise self.tags
        return self.tags


MARKED = Probe(registry=1)


@pytest.fixture
def emulations(tmp_path: Path) -> Path:
    root = tmp_path / "emulations"
    shutil.copytree(LAB_EMULATIONS / "KP-DECEIVE-RTP", root / "KP-DECEIVE-RTP")
    return root


@pytest.fixture
def settings(tmp_path: Path, emulations: Path) -> Settings:
    return Settings(
        kingpin={
            "allowed_hosts": ["WIN11-LAB-01", "win11-lab-02.lab.example"],
            "audit_log": tmp_path / "audit.jsonl",
            "emulations_dir": emulations,
        }
    )


NOT_ME = ["DEV-LAPTOP"]


# --- host checks ---------------------------------------------------------------------------


def test_refuses_unknown_host(settings: Settings) -> None:
    probe = Probe(registry=1, tags=frozenset({"daredevil-lab"}))
    with pytest.raises(GuardRefusal) as err:
        check_host("PROD-DC01", settings, probe, this_machine=NOT_ME)
    assert err.value.code == "unknown-host"
    assert probe.calls == []  # never probes a host that is not allow-listed


def test_refuses_when_nothing_is_allow_listed(tmp_path: Path) -> None:
    empty = Settings(kingpin={"audit_log": tmp_path / "a.jsonl"})
    with pytest.raises(GuardRefusal, match="allowed: nothing"):
        check_host("WIN11-LAB-01", empty, MARKED, this_machine=NOT_ME)


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "::1", ".", "LOCALHOST"])
def test_refuses_loopback(settings: Settings, host: str) -> None:
    with pytest.raises(GuardRefusal) as err:
        check_host(host, settings, MARKED, this_machine=NOT_ME)
    assert err.value.code == "local-host"


def test_refuses_this_machine_even_if_listed(settings: Settings) -> None:
    with pytest.raises(GuardRefusal) as err:
        check_host("WIN11-LAB-01", settings, MARKED, this_machine=["win11-lab-01.corp"])
    assert err.value.code == "local-host"


def test_real_local_name_is_refused(tmp_path: Path) -> None:
    me = next(iter(guard.local_names()))
    s = Settings(kingpin={"allowed_hosts": [me], "audit_log": tmp_path / "a.jsonl"})
    with pytest.raises(GuardRefusal) as err:
        check_host(me, s, MARKED)
    assert err.value.code == "local-host"


@pytest.mark.parametrize("host", ["WIN11-LAB-01; rm -rf /", "$(whoami)", "", "-ComputerName"])
def test_refuses_malformed_host_names(settings: Settings, host: str) -> None:
    with pytest.raises(GuardRefusal) as err:
        check_host(host, settings, MARKED, this_machine=NOT_ME)
    assert err.value.code == "invalid-host"


def test_refuses_missing_marker_and_missing_tag(settings: Settings) -> None:
    probe = Probe(registry=None, tags=frozenset({"some-other-tag"}))
    with pytest.raises(GuardRefusal) as err:
        check_host("WIN11-LAB-01", settings, probe, this_machine=NOT_ME)
    assert err.value.code == "missing-marker"
    assert "expected 1" in str(err.value)
    assert "'daredevil-lab' not present" in str(err.value)


def test_wrong_registry_value_is_not_a_marker(settings: Settings) -> None:
    with pytest.raises(GuardRefusal, match="is 0, expected 1"):
        check_host("WIN11-LAB-01", settings, Probe(registry=0), this_machine=NOT_ME)


def test_unreachable_probes_refuse(settings: Settings) -> None:
    probe = Probe(registry=ConnectionError("WinRM timeout"), tags=RuntimeError("no workspace"))
    with pytest.raises(GuardRefusal) as err:
        check_host("WIN11-LAB-01", settings, probe, this_machine=NOT_ME)
    assert err.value.code == "missing-marker"
    assert "ConnectionError" in str(err.value)
    assert "RuntimeError" in str(err.value)


def test_registry_marker_clears(settings: Settings) -> None:
    cleared = check_host("win11-lab-01", settings, Probe(registry=1), this_machine=NOT_ME)
    assert cleared.host == "WIN11-LAB-01"
    assert cleared.marker == "registry"


def test_device_tag_alone_is_refused_by_default(settings: Settings) -> None:
    probe = Probe(registry=ConnectionError("down"), tags=frozenset({"daredevil-lab"}))
    assert settings.kingpin.require_registry_marker is True
    with pytest.raises(GuardRefusal) as err:
        check_host("WIN11-LAB-02.lab.example", settings, probe, this_machine=NOT_ME)
    assert err.value.code == "missing-marker"
    assert "require_registry_marker is on" in str(err.value)


def test_device_tag_clears_when_registry_marker_is_not_required(settings: Settings) -> None:
    relaxed = settings.model_copy(
        update={"kingpin": settings.kingpin.model_copy(update={"require_registry_marker": False})}
    )
    probe = Probe(registry=ConnectionError("down"), tags=frozenset({"daredevil-lab"}))
    cleared = check_host("WIN11-LAB-02.lab.example", relaxed, probe, this_machine=NOT_ME)
    assert cleared.host == "WIN11-LAB-02"
    assert cleared.marker == "device-tag"


# --- technique checks ----------------------------------------------------------------------


def test_real_techniques_pass(tmp_path: Path) -> None:
    s = Settings(kingpin={"emulations_dir": LAB_EMULATIONS, "audit_log": tmp_path / "a.jsonl"})
    for technique in ("KP-DECEIVE-RTP", "KP-ERASE-LOG"):
        cleared = check_technique(technique, s)
        assert cleared.kind == "script"
        assert cleared.spec.id == technique


def test_refuses_missing_revert(settings: Settings, emulations: Path) -> None:
    (emulations / "KP-DECEIVE-RTP" / "revert.ps1").unlink()
    with pytest.raises(GuardRefusal) as err:
        check_technique("KP-DECEIVE-RTP", settings)
    assert err.value.code == "missing-revert"


def test_refuses_comment_only_revert(settings: Settings, emulations: Path) -> None:
    (emulations / "KP-DECEIVE-RTP" / "revert.ps1").write_text(
        "<#\n.SYNOPSIS\n  todo\n#>\n# nothing here\n\n", encoding="utf-8"
    )
    with pytest.raises(GuardRefusal) as err:
        check_technique("KP-DECEIVE-RTP", settings)
    assert err.value.code == "missing-revert"


def test_refuses_missing_emulate(settings: Settings, emulations: Path) -> None:
    (emulations / "KP-DECEIVE-RTP" / "emulate.ps1").unlink()
    with pytest.raises(GuardRefusal) as err:
        check_technique("KP-DECEIVE-RTP", settings)
    assert err.value.code == "missing-emulate"


@pytest.mark.parametrize(
    ("technique", "code"),
    [
        ("KP-NOPE-NOPE", "unknown-technique"),
        ("../etc", "invalid-technique"),
        ("x", "invalid-technique"),
    ],
)
def test_refuses_unknown_or_bad_technique_ids(
    settings: Settings, technique: str, code: str
) -> None:
    with pytest.raises(GuardRefusal) as err:
        check_technique(technique, settings)
    assert err.value.code == code


def test_refuses_broken_technique_yaml(settings: Settings, emulations: Path) -> None:
    (emulations / "KP-DECEIVE-RTP" / "technique.yaml").write_text("id: KP-OTHER-ID\n")
    with pytest.raises(GuardRefusal) as err:
        check_technique("KP-DECEIVE-RTP", settings)
    assert err.value.code == "invalid-technique"


def test_replay_needs_replay_file_not_scripts(settings: Settings, emulations: Path) -> None:
    folder = emulations / "KP-DECEIVE-WSC"
    folder.mkdir()
    (folder / "technique.yaml").write_text(
        "id: KP-DECEIVE-WSC\nname: x\nemulates: x\nkind: replay\nattack: [T1685]\n"
        "detections: [DD-004]\nrevert: Nothing changes on the host.\n",
        encoding="utf-8",
    )
    with pytest.raises(GuardRefusal) as err:
        check_technique("KP-DECEIVE-WSC", settings)
    assert err.value.code == "missing-replay"
    (folder / "replay.jsonl").write_text("{}\n")
    assert check_technique("KP-DECEIVE-WSC", settings).kind == "replay"


# --- authorize + audit ---------------------------------------------------------------------


def test_authorize_audits_success(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DAREDEVIL_OPERATOR", "purple-team")
    clearance = authorize(
        "WIN11-LAB-01", "KP-DECEIVE-RTP", settings, MARKED, run_id="r1", this_machine=NOT_ME
    )
    assert clearance.host.host == "WIN11-LAB-01"
    assert clearance.technique.kind == "script"
    [entry] = audit.read(guard.audit_log(settings))
    assert entry.event == "authorized"
    assert entry.operator == "purple-team"
    assert entry.run_id == "r1"
    assert "registry" in entry.detail


def test_authorize_audits_refusals_and_checks_technique_first(settings: Settings) -> None:
    probe = Probe(registry=1)
    with pytest.raises(GuardRefusal):
        authorize("WIN11-LAB-01", "KP-NOPE-NOPE", settings, probe, this_machine=NOT_ME)
    assert probe.calls == []  # bad technique: no remote probe at all
    with pytest.raises(GuardRefusal):
        authorize("PROD-DC01", "KP-DECEIVE-RTP", settings, probe, this_machine=NOT_ME)
    entries = audit.read(guard.audit_log(settings))
    assert [e.event for e in entries] == ["refused", "refused"]
    assert entries[0].detail.startswith("unknown-technique")
    assert entries[1].detail.startswith("unknown-host")


def test_there_is_no_bypass() -> None:
    """No force/skip/override parameter exists on any guard entry point."""
    banned = {"force", "skip", "bypass", "override", "unsafe", "no_guard"}
    for fn in (guard.authorize, guard.check_host, guard.check_technique):
        params = set(inspect.signature(fn).parameters)
        assert not params & banned, (fn.__name__, params)
    source = inspect.getsource(guard)
    assert "--force" not in source.replace("no ``force``", "")


def test_operator_falls_back_to_os_user(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DAREDEVIL_OPERATOR", raising=False)
    monkeypatch.setattr(chained.getpass, "getuser", lambda: "labadmin")
    assert audit.current_operator() == "labadmin"

    def boom() -> str:
        raise OSError("no user")

    monkeypatch.setattr(chained.getpass, "getuser", boom)
    assert audit.current_operator() == "unknown"


def test_audit_read_missing_file(tmp_path: Path) -> None:
    assert audit.read(tmp_path / "none.jsonl") == []
