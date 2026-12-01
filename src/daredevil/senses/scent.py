"""Scent: is a known vulnerable or malicious driver loaded? (BUILD_PLAN §6.3)

Driver intelligence comes from two public sources, trimmed to hashes and names:

* **LOLDrivers** (https://www.loldrivers.io, Apache-2.0): per sample, the file SHA256 and the
  Authenticode SHA256, the driver's names and whether it is a vulnerable or a malicious driver.
* **Microsoft's recommended driver block rules** (``aka.ms/VulnerableDriverBlockList``): an App
  Control policy. Its hash rules are *Authenticode* hashes, not file hashes, and its few
  ``FileName`` rules depend on the file version.

Sysmon event 6 and MDE ``DeviceEvents`` ``DriverLoad`` report the **file** SHA256 and no file
version. So Daredevil matches file SHA256 against LOLDrivers, and marks a LOLDrivers sample as
"on the Microsoft blocklist" when its Authenticode SHA256 appears there. Microsoft's name-only
rules are kept in the snapshot for reference but never alert (no version to compare).

``daredevil scent update`` downloads both, keeps only the fields above, and writes a JSONL
snapshot (a header line, then one driver per line). It never downloads a driver file: neither
source links to binaries in the fields read here, and nothing else is fetched.

Lab test blocklists use the same JSONL format with ``category: test``.
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from defusedxml import ElementTree
from pydantic import BaseModel, ConfigDict

from daredevil.models import TelemetryEvent

LOLDRIVERS_URL = "https://www.loldrivers.io/api/drivers.json"
MS_BLOCKLIST_URL = "https://aka.ms/VulnerableDriverBlockList"
MS_POLICY_MEMBER = "VulnerableDriverBlockList/DriverPolicy_Enforced.xml"
SIPOLICY_NS = "{urn:schemas-microsoft-com:sipolicy}"
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

Category = Literal["vulnerable driver", "malicious", "test"]


class DriverEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    sha256: str
    name: str
    category: Category
    source: str
    authentihash_sha256: str | None = None
    names: tuple[str, ...] = ()
    loldrivers_id: str | None = None
    verified: bool = True
    ms_blocklist: bool = False
    note: str = ""


@dataclass(frozen=True)
class MsBlocklist:
    version: str
    authentihashes: frozenset[str]  # Authenticode SHA256 (flat), upper-case hex
    filename_rules: tuple[dict[str, str], ...]


def parse_ms_blocklist(xml_text: str) -> MsBlocklist:
    """Authenticode SHA256 hashes and FileName rules from the driver block policy XML."""
    root = ElementTree.fromstring(xml_text.encode("utf-8"))
    version = root.findtext(f"{SIPOLICY_NS}VersionEx") or ""
    hashes: set[str] = set()
    names: list[dict[str, str]] = []
    for deny in root.iter(f"{SIPOLICY_NS}Deny"):
        friendly = deny.attrib.get("FriendlyName", "")
        value = deny.attrib.get("Hash", "")
        if value and friendly.endswith("Hash Sha256") and SHA256_RE.match(value):
            hashes.add(value.upper())
        elif deny.attrib.get("FileName"):
            names.append(
                {
                    "file_name": deny.attrib["FileName"],
                    "min_version": deny.attrib.get("MinimumFileVersion", ""),
                    "max_version": deny.attrib.get("MaximumFileVersion", ""),
                    "rule": friendly,
                }
            )
    return MsBlocklist(version, frozenset(hashes), tuple(names))


def ms_blocklist_from_zip(data: bytes) -> MsBlocklist:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return parse_ms_blocklist(archive.read(MS_POLICY_MEMBER).decode("utf-8-sig"))


def _sample_names(entry: dict[str, Any], sample: dict[str, Any]) -> list[str]:
    evidence = sample.get("ResearchEvidence")
    names: list[str] = []
    if isinstance(evidence, dict) and evidence.get("Filename"):
        names.append(str(evidence["Filename"]))
    names.extend(str(t) for t in entry.get("Tags") or [] if t)
    seen: dict[str, None] = {}
    for n in names:
        seen.setdefault(n.strip().lower(), None)
    return [n for n in seen if n]


def loldrivers_entries(
    data: Sequence[dict[str, Any]], ms: MsBlocklist | None = None
) -> list[DriverEntry]:
    """Trim the LOLDrivers API JSON to one entry per sample with a file SHA256."""
    out: dict[str, DriverEntry] = {}
    for entry in data:
        category = str(entry.get("Category") or "").lower()
        if category not in ("vulnerable driver", "malicious"):
            continue
        for sample in entry.get("KnownVulnerableSamples") or []:
            sha = str(sample.get("SHA256") or "")
            if not SHA256_RE.match(sha):
                continue
            auth = sample.get("Authentihash")
            auth256 = str(auth.get("SHA256") or "") if isinstance(auth, dict) else ""
            auth256 = auth256.upper() if SHA256_RE.match(auth256) else ""
            names = _sample_names(entry, sample)
            out[sha.lower()] = DriverEntry(
                sha256=sha.lower(),
                name=names[0] if names else "unknown.sys",
                names=tuple(names) if len(names) > 1 else (),
                category=category,
                source="loldrivers",
                authentihash_sha256=auth256 or None,
                loldrivers_id=str(entry.get("Id") or "") or None,
                verified=str(entry.get("Verified", "")).upper() == "TRUE",
                ms_blocklist=bool(ms and auth256 and auth256 in ms.authentihashes),
            )
    return sorted(out.values(), key=lambda e: e.sha256)


def build_snapshot(
    loldrivers: Sequence[dict[str, Any]], ms: MsBlocklist | None, fetched: datetime
) -> tuple[dict[str, Any], list[DriverEntry]]:
    entries = loldrivers_entries(loldrivers, ms)
    header: dict[str, Any] = {
        "kind": "header",
        "fetched": fetched.isoformat(),
        "sources": {
            "loldrivers": {
                "url": LOLDRIVERS_URL,
                "license": "Apache-2.0 (https://github.com/magicsword-io/LOLDrivers)",
                "drivers": len(loldrivers),
                "samples": len(entries),
            }
        },
        "note": "Hashes and names only. No driver files were downloaded.",
    }
    if ms is not None:
        header["sources"]["ms_blocklist"] = {
            "url": MS_BLOCKLIST_URL,
            "version": ms.version,
            "authenticode_sha256_rules": len(ms.authentihashes),
            "matched_to_loldrivers": sum(e.ms_blocklist for e in entries),
            "filename_rules": list(ms.filename_rules),
        }
    return header, entries


def write_snapshot(path: Path, header: dict[str, Any], entries: Iterable[DriverEntry]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(header, sort_keys=True)]
    lines += [e.model_dump_json(exclude_defaults=True) for e in entries]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def read_snapshot(path: Path) -> tuple[dict[str, Any], list[DriverEntry]]:
    header: dict[str, Any] = {}
    entries: list[DriverEntry] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("kind") == "header":
            header = row
        else:
            entries.append(DriverEntry.model_validate(row))
    return header, entries


class DriverIntel:
    """File-SHA256 index over one or more snapshots / test blocklists."""

    def __init__(self, entries: Iterable[DriverEntry], sources: Sequence[str] = ()) -> None:
        self.by_sha256: dict[str, DriverEntry] = {}
        for entry in entries:
            self.by_sha256.setdefault(entry.sha256.lower(), entry)
        self.sources = tuple(sources)

    def __len__(self) -> int:
        return len(self.by_sha256)

    def lookup(self, sha256: str | None) -> DriverEntry | None:
        return self.by_sha256.get(sha256.lower()) if sha256 else None


def load_intel(paths: Iterable[Path]) -> DriverIntel:
    entries: list[DriverEntry] = []
    sources: list[str] = []
    for path in paths:
        if path.is_file():
            entries.extend(read_snapshot(path)[1])
            sources.append(path.name)
    return DriverIntel(entries, sources)


# --------------------------------------------------------------------------- driver loads


@dataclass(frozen=True)
class DriverLoad:
    time: datetime
    host_id: str
    sha256: str | None
    path: str
    table: str
    signature: str = ""
    event: TelemetryEvent | None = None

    @property
    def name(self) -> str:
        return re.split(r"[\\/]", self.path)[-1].lower() if self.path else ""


def sysmon_sha256(hashes: str) -> str | None:
    """``SHA1=..,MD5=..,SHA256=..,IMPHASH=..`` -> the SHA256 (lower-case), if present."""
    for part in hashes.split(","):
        key, _, value = part.partition("=")
        if key.strip().upper() == "SHA256" and SHA256_RE.match(value.strip()):
            return value.strip().lower()
    return None


def driver_loads(events: Iterable[TelemetryEvent]) -> list[DriverLoad]:
    """Driver loads from Sysmon 6 and MDE ``DeviceEvents`` (``ActionType == DriverLoad``)."""
    out = []
    for e in events:
        f = e.fields
        if e.table == "Event" and e.event_id == 6 and "Sysmon" in (e.channel or e.provider or ""):
            out.append(
                DriverLoad(
                    e.time,
                    e.host_id,
                    sysmon_sha256(str(f.get("Hashes") or "")),
                    str(f.get("ImageLoaded") or ""),
                    "Sysmon 6",
                    str(f.get("Signature") or ""),
                    e,
                )
            )
        elif e.table == "DeviceEvents" and f.get("ActionType") == "DriverLoad":
            sha = str(f.get("SHA256") or "")
            out.append(
                DriverLoad(
                    e.time,
                    e.host_id,
                    sha.lower() if SHA256_RE.match(sha) else None,
                    str(f.get("FolderPath") or f.get("FileName") or ""),
                    "DeviceEvents DriverLoad",
                    event=e,
                )
            )
    return sorted(out, key=lambda d: d.time)


# --------------------------------------------------------------------------- export / update

WATCHLIST_COLUMNS = ("SHA256", "Name", "Category", "Lists", "Reference")


def watchlist_rows(intel: DriverIntel) -> list[dict[str, str]]:
    """Rows for the Sentinel watchlist ``DaredevilDriverIntel`` (SearchKey = SHA256)."""
    rows = []
    for entry in sorted(intel.by_sha256.values(), key=lambda e: e.sha256):
        lists = [entry.source] + (["microsoft-driver-blocklist"] if entry.ms_blocklist else [])
        reference = (
            f"https://www.loldrivers.io/drivers/{entry.loldrivers_id}/"
            if entry.loldrivers_id
            else entry.note
        )
        rows.append(
            {
                "SHA256": entry.sha256,
                "Name": entry.name,
                "Category": entry.category,
                "Lists": "; ".join(lists),
                "Reference": reference,
            }
        )
    return rows


def fetch(url: str, timeout_s: int = 120) -> bytes:
    """Download one metadata file. Only the two source URLs above are ever fetched."""
    import urllib.request

    if url not in (LOLDRIVERS_URL, MS_BLOCKLIST_URL):
        raise ValueError(f"refusing to fetch unexpected URL {url!r}")
    request = urllib.request.Request(  # noqa: S310 - only the two fixed https URLs
        url, headers={"User-Agent": "daredevil-scent-update"}
    )
    with urllib.request.urlopen(request, timeout=timeout_s) as response:  # noqa: S310 - as above
        data: bytes = response.read()
    return data
