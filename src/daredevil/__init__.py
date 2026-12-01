"""Daredevil: detect EDR blinding by treating silence as a signal."""

from importlib.metadata import PackageNotFoundError, version

try:
    # Single source: the version in pyproject.toml, as installed by uv sync.
    __version__ = version("daredevil")
except PackageNotFoundError:  # pragma: no cover - running from a tree that isn't installed
    __version__ = "0+unknown"
