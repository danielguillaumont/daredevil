"""Sentinel's scheduled-rule limits are checked when a detection loads."""

import pytest
from pydantic import ValidationError

from daredevil.detections.registry import SentinelRule


def test_long_lookback_needs_hourly_frequency() -> None:
    with pytest.raises(ValidationError, match="at least PT1H"):
        SentinelRule(frequency="PT15M", period="P8D")


def test_allowed_combinations() -> None:
    SentinelRule(frequency="PT1H", period="P8D")
    SentinelRule(frequency="PT15M", period="P1D")
    SentinelRule(frequency="P1D", period="P14D")
