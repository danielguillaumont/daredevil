"""Content integrity: a SHA-256 manifest of the detection content (``daredevil verify``).

A rule weakened by one changed line is as good as a disabled rule, and much quieter
(threat model T5). ``detections/MANIFEST.sha256`` lists every file of every detection folder
plus the security products catalog, in ``sha256sum`` format. CI fails when the manifest is
stale, so every content change goes through review with the manifest change next to it, and
``daredevil verify`` on a deployed copy shows any file that differs from the release.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from daredevil.config import Settings, detections_dir, products_file, project_root

MANIFEST_NAME = "MANIFEST.sha256"


def manifest_path(settings: Settings) -> Path:
    return detections_dir(settings) / MANIFEST_NAME


def _label(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def _digest(path: Path) -> str:
    # Normalise line endings so a Windows checkout (autocrlf) verifies the same as Linux.
    data = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def content_files(settings: Settings) -> list[Path]:
    root = detections_dir(settings)
    files = [
        p
        for folder in sorted(root.glob("DD-*"))
        if folder.is_dir()
        for p in sorted(folder.rglob("*"))
        if p.is_file() and "__pycache__" not in p.parts
    ]
    products = products_file(settings)
    if products.is_file():
        files.append(products)
    return files


def build(settings: Settings) -> dict[str, str]:
    """``{relative path: sha256}`` for the current content.

    Detection files are named relative to the folder above ``detections/`` (so
    ``detections/DD-001-.../sentinel.kql``); the products catalog relative to the project.
    """
    base = detections_dir(settings).parent
    root = project_root()
    entries: dict[str, str] = {}
    for path in content_files(settings):
        inside = path.resolve().is_relative_to(base.resolve())
        entries[_label(path, base if inside else root)] = _digest(path)
    return entries


def render(entries: dict[str, str]) -> str:
    return "".join(f"{digest}  {path}\n" for path, digest in sorted(entries.items()))


def parse(text: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line in text.splitlines():
        if line.strip() and not line.startswith("#"):
            digest, _, path = line.partition("  ")
            entries[path.strip()] = digest.strip()
    return entries


@dataclass
class IntegrityReport:
    changed: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    missing_manifest: bool = False

    @property
    def ok(self) -> bool:
        return not (self.changed or self.added or self.removed or self.missing_manifest)


def check(settings: Settings) -> IntegrityReport:
    path = manifest_path(settings)
    if not path.is_file():
        return IntegrityReport(missing_manifest=True)
    expected = parse(path.read_text(encoding="utf-8"))
    actual = build(settings)
    return IntegrityReport(
        changed=sorted(p for p in expected.keys() & actual.keys() if expected[p] != actual[p]),
        added=sorted(actual.keys() - expected.keys()),
        removed=sorted(expected.keys() - actual.keys()),
    )


def write(settings: Settings) -> Path:
    path = manifest_path(settings)
    path.write_text(render(build(settings)), encoding="utf-8", newline="\n")
    return path
