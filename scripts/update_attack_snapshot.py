"""Refresh ``src/daredevil/data/attack.json`` from MITRE's Enterprise ATT&CK STIX bundle.

The snapshot keeps only what Daredevil needs offline: technique IDs, names and tactics,
tactic IDs and names, and the revoked-by map (old ID -> current ID). Usage:

    uv run python scripts/update_attack_snapshot.py               # download the bundle
    uv run python scripts/update_attack_snapshot.py --source enterprise-attack.json
"""

from __future__ import annotations

import argparse
import json
import urllib.request
from pathlib import Path
from typing import Any

BUNDLE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
TARGET = Path(__file__).resolve().parent.parent / "src" / "daredevil" / "data" / "attack.json"


def external_id(obj: dict[str, Any]) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return str(ref.get("external_id"))
    return None


def build_snapshot(bundle: dict[str, Any]) -> dict[str, Any]:
    objects = bundle["objects"]
    by_id = {o["id"]: o for o in objects}
    collection = next(o for o in objects if o["type"] == "x-mitre-collection")
    tactics = {
        o["x_mitre_shortname"]: {"id": external_id(o), "name": o["name"]}
        for o in objects
        if o["type"] == "x-mitre-tactic" and not o.get("x_mitre_deprecated")
    }
    techniques: dict[str, Any] = {}
    for o in objects:
        if o["type"] != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = external_id(o)
        if tid:
            phases = [p["phase_name"] for p in o.get("kill_chain_phases", [])]
            techniques[tid] = {"name": o["name"], "tactics": phases}
    revoked: dict[str, str] = {}
    for o in objects:
        if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by":
            old, new = by_id.get(o["source_ref"]), by_id.get(o["target_ref"])
            if old and new and old["type"] == "attack-pattern":
                old_id, new_id = external_id(old), external_id(new)
                if old_id and new_id:
                    revoked[old_id] = new_id
    return {
        "source": BUNDLE_URL,
        "version": collection.get("x_mitre_version"),
        "modified": collection.get("modified"),
        "tactics": dict(sorted(tactics.items())),
        "techniques": dict(sorted(techniques.items())),
        "revoked": dict(sorted(revoked.items())),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--source", type=Path, help="local enterprise-attack.json")
    args = parser.parse_args(argv)
    if args.source:
        bundle = json.loads(args.source.read_text(encoding="utf-8"))
    else:
        with urllib.request.urlopen(BUNDLE_URL, timeout=120) as resp:
            bundle = json.loads(resp.read())
    snapshot = build_snapshot(bundle)
    TARGET.write_text(json.dumps(snapshot, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(
        f"ATT&CK {snapshot['version']}: {len(snapshot['techniques'])} techniques, "
        f"{len(snapshot['revoked'])} revoked -> {TARGET}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
