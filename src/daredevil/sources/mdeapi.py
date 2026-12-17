"""Read-only Defender for Endpoint API: machine actions.

Isolation is a *machine action*, a platform event that no advanced hunting or Log Analytics
table carries (the Action Center shows it; the API lists it as ``machineactions``). DD-028
needs it, so this module reads it, read-only (``Machine.Read.All``), and shapes each action as
a ``TelemetryEvent`` in a table of our own naming, ``MdeMachineActions``. Offline fixtures put
the same rows in ``events.jsonl``.

VERIFY-IN-LAB: the API host and token scope for the tenant's cloud, and the field names below
against a real response.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from daredevil.config import MdeApiConfig
from daredevil.models import TelemetryEvent
from daredevil.sources.hostmap import short_host

TABLE = "MdeMachineActions"
Getter = Callable[[str, str, int], dict[str, Any]]
"""(url, bearer token, timeout) -> parsed JSON."""


def http_get_json(url: str, token: str, timeout_s: int) -> dict[str, Any]:
    if not url.startswith("https://"):
        raise ValueError("the MDE API is called over HTTPS only")
    request = urllib.request.Request(  # noqa: S310 - https checked above
        url, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=timeout_s) as response:  # noqa: S310
        data = json.loads(response.read().decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("unexpected MDE API response")
    return data


def _time(value: Any) -> datetime:
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def to_event(action: dict[str, Any]) -> TelemetryEvent | None:
    """One machine action as an event, or None when it names no machine or time."""
    name = str(action.get("computerDnsName") or "")
    when = action.get("lastUpdateDateTimeUtc") or action.get("creationDateTimeUtc")
    if not name or not when:
        return None
    keep = ("id", "type", "status", "machineId", "computerDnsName", "requestor",
            "creationDateTimeUtc", "lastUpdateDateTimeUtc")  # fmt: skip
    return TelemetryEvent(
        time=_time(when),
        host_id=short_host(name),
        table=TABLE,
        fields={k: action[k] for k in keep if k in action},
    )


class MachineActions:
    """Isolation and release actions from the MDE API, newest last."""

    def __init__(
        self,
        cfg: MdeApiConfig,
        token: Callable[[], str] | None = None,
        get: Getter = http_get_json,
    ) -> None:
        self.cfg = cfg
        self._token = token
        self._get = get

    def _bearer(self) -> str:
        if self._token is not None:
            return self._token()
        from azure.identity import DefaultAzureCredential  # lazy: offline never needs it

        return str(DefaultAzureCredential().get_token(self.cfg.scope).token)

    def events(self, start: datetime, end: datetime) -> list[TelemetryEvent]:
        query = urllib.parse.urlencode(
            {
                "$filter": "type eq 'Isolate' or type eq 'Unisolate'",
                "$top": "1000",
            }
        )
        url = f"{self.cfg.base_url.rstrip('/')}/api/machineactions?{query}"
        token = self._bearer()
        out: list[TelemetryEvent] = []
        while url:
            page = self._get(url, token, self.cfg.timeout_s)
            for action in page.get("value", []):
                event = to_event(action)
                if event is not None and start <= event.time < end:
                    out.append(event)
            url = str(page.get("@odata.nextLink") or "")
            if url and not url.startswith(self.cfg.base_url):
                raise ValueError("MDE API paged to another host; refusing")
        return sorted(out, key=lambda e: e.time)
