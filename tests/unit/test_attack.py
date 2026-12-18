"""ATT&CK snapshot lookups (ADR 0010)."""

from __future__ import annotations

from pathlib import Path

import yaml

from daredevil import attack
from daredevil.config import project_root


def test_snapshot_is_current_enterprise_attack() -> None:
    assert attack.version() >= "20"
    assert attack.name("T1685") == "Disable or Modify Tools"
    assert attack.name("T1685.005") == "Clear Windows Event Logs"
    assert attack.name("T1562.001") is None


def test_problems_point_revoked_ids_at_their_replacement() -> None:
    assert attack.problems(["T1685", "T1489"]) == []
    assert attack.problems(["T1562.001"]) == [
        f"T1562.001 was revoked in ATT&CK {attack.version()}; use T1685"
    ]
    assert attack.problems(["T1070.001"])[0].endswith("use T1685.005")
    assert "not an ATT&CK" in attack.problems(["T9999"])[0]


def test_sentinel_translation_uses_v16_parents() -> None:
    assert attack.sentinel_techniques(["T1685"]) == ["T1562"]
    assert attack.sentinel_techniques(["T1685.005"]) == ["T1070"]
    assert attack.sentinel_techniques(["T1686.003", "T1687"]) == ["T1562"]
    assert attack.sentinel_techniques(["T1489", "T1068"]) == ["T1068", "T1489"]
    # Techniques Sentinel's v16 schema knows stay as they are, not the IDs they replaced.
    assert attack.sentinel_techniques(["T1543.003"]) == ["T1543"]
    assert attack.sentinel_techniques(["T1518.001"]) == ["T1518"]
    assert attack.sentinel_tactics(["T1685", "T1489"]) == ["DefenseEvasion", "Impact"]


def test_every_kingpin_technique_uses_current_attack_ids() -> None:
    for path in sorted((project_root() / "lab" / "emulations").glob("KP-*/technique.yaml")):
        spec = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        assert attack.problems(spec["attack"]) == [], path.parent.name
