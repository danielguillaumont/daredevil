"""Shared pytest configuration."""

from __future__ import annotations

import os

import pytest

# Wide, colourless Rich output so CLI assertions don't depend on the terminal.
os.environ.setdefault("COLUMNS", "200")
os.environ.setdefault("NO_COLOR", "1")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Skip live tests unless DAREDEVIL_LIVE=1."""
    if os.environ.get("DAREDEVIL_LIVE") == "1":
        return
    skip_live = pytest.mark.skip(reason="live test: set DAREDEVIL_LIVE=1 to run")
    for item in items:
        if "live" in item.keywords:
            item.add_marker(skip_live)
