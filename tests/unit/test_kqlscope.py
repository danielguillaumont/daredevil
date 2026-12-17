"""Verdict's run_kql must be provably bound to the case host (``verdict/kqlscope.py``)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pytest

from daredevil.config import Settings
from daredevil.radar.api import default_offline, load_snapshot
from daredevil.verdict import casefile as cf
from daredevil.verdict import llm
from daredevil.verdict.kqlscope import ScopeError, check_host_scope

HOST = "WIN11-LAB-02"


@pytest.mark.parametrize(
    "query",
    [
        'SecurityEvent | where Computer == "WIN11-LAB-02" | take 10',
        "DeviceProcessEvents | where DeviceName =~ 'win11-lab-02.lab.daredevil.local' "
        "| where FileName has 'union' | project Timestamp, FileName",
        'Event // a comment with union and join\n| where Computer startswith "WIN11-LAB-02" '
        "| summarize count() by EventID",
        'DeviceEvents | where DeviceName has "WIN11-LAB-02" and ActionType == "DriverLoad"',
    ],
)
def test_scoped_queries_pass(query: str) -> None:
    assert check_host_scope(query, HOST) == query


@pytest.mark.parametrize(
    ("query", "reason"),
    [
        ("SecurityEvent | take 10", "must start with"),
        ('SecurityEvent | where EventID == "4624"', "not a host column"),
        ('SecurityEvent | where Computer == "DC01"', "must name the case host"),
        ('SecurityEvent | where Computer == "WIN11-LAB-02" or 1 == 1', "'or'"),
        ('SecurityEvent | where Computer == "WIN11-LAB-02" and A == 1 or B == 2', "'or'"),
        ('SecurityEvent | where Computer == "WIN11-LAB-02" | union SigninLogs', "union"),
        ('SecurityEvent | where Computer == "WIN11-LAB-02" | join (Event) on Computer', "join"),
        ('let h = "WIN11-LAB-02"; SecurityEvent | where Computer == h', "';'"),
        ('workspace("other").SecurityEvent | where Computer == "WIN11-LAB-02"', "workspace"),
        ('SecurityEvent | where Computer == "WIN11-LAB-02" | lookup (Event) on Computer', "lookup"),
        ('search "WIN11-LAB-02"', "search"),
    ],
)
def test_unscoped_queries_are_refused(query: str, reason: str) -> None:
    with pytest.raises(ScopeError, match=reason):
        check_host_scope(query, HOST)


class FakeRunner:
    def __init__(self) -> None:
        self.queries: list[str] = []

    def run(self, query: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        self.queries.append(query)
        return [{"Computer": HOST}]


class LiveLike:
    """Just enough of a live source for Tools to offer run_kql."""

    simulated = False

    def __init__(self) -> None:
        self.runner = FakeRunner()


def test_run_kql_tool_enforces_the_case_host() -> None:
    settings = Settings()
    snap = load_snapshot(settings, default_offline(settings), 24)
    case = snap.cases[0]
    tools = llm.Tools(cf.bundle(snap, case.case_id), LiveLike())  # type: ignore[arg-type]
    assert "run_kql" in {t["name"] for t in tools.definitions()}
    ok = tools.run("run_kql", {"query": f'Event | where Computer == "{case.host_id}" | take 5'})
    assert case.host_id in ok
    with pytest.raises(llm.ToolError, match="must name the case host"):
        tools.run("run_kql", {"query": 'Event | where Computer == "SRV22-LAB-DC"'})
    with pytest.raises(llm.ToolError, match="must start with"):
        tools.run("run_kql", {"query": "SigninLogs | take 100"})
    assert len(tools.source.runner.queries) == 1  # type: ignore[union-attr]
