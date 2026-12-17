"""Where alerts go: JSON lines, webhooks (generic, Slack, Teams) and syslog (CEF, RFC 5424).

Every sink formats with a pure function (tested offline) and sends through a small injectable
transport, so tests never open a socket. A failed send never stops the other sinks: the loop
keeps the alert in the state outbox and retries it on the next run.

Webhook URLs are secrets (anyone holding one can post to the channel), so the config names an
environment variable, never the URL. Plain ``http://`` is accepted only for loopback.
"""

from __future__ import annotations

import json
import os
import socket
import urllib.request
from collections.abc import Callable
from datetime import UTC
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlparse

from daredevil import __version__
from daredevil.config import OutputsConfig, SyslogOutput, WebhookOutput
from daredevil.watch.incidents import Alert

CEF_SEVERITY = {"low": 3, "medium": 5, "high": 8, "critical": 10}
SYSLOG_SEVERITY = {"low": 6, "medium": 5, "high": 4, "critical": 2}  # info..critical
SLACK_EMOJI = {"low": ":large_blue_circle:", "medium": ":large_yellow_circle:",
               "high": ":red_circle:", "critical": ":rotating_light:"}  # fmt: skip
SIMULATED = "SIMULATED (fixture replay)"


class Sink(Protocol):
    name: str

    def send(self, alert: Alert) -> None: ...


def headline(alert: Alert) -> str:
    prefix = f"[{SIMULATED}] " if alert.simulated else ""
    if alert.kind == "heartbeat":
        return f"{prefix}{alert.title}"
    change = (
        f" ({alert.previous_severity} -> {alert.severity})"
        if alert.previous_severity
        else f" ({alert.severity})"
    )
    return f"{prefix}{alert.title}{change}"


# --- JSON lines -----------------------------------------------------------------------------


class JsonLinesSink:
    def __init__(self, path: Path, name: str = "jsonl") -> None:
        self.name = name
        self.path = path

    def send(self, alert: Alert) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps({"alert_id": alert.alert_id, **alert.model_dump(mode="json")})
        with self.path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(line + "\n")


# --- webhooks -------------------------------------------------------------------------------


def generic_payload(alert: Alert) -> dict[str, Any]:
    return {
        "alert_id": alert.alert_id,
        "source": "daredevil",
        "version": __version__,
        **alert.model_dump(mode="json"),
    }


def slack_payload(alert: Alert) -> dict[str, Any]:
    text = headline(alert)
    lines = [f"{SLACK_EMOJI[alert.severity]} *{text}*"]
    if alert.summary:
        lines.append(alert.summary)
    if alert.detections:
        lines.append(f"Detections: {', '.join(alert.detections)}")
    if alert.first_seen:
        lines.append(f"Since {alert.first_seen.astimezone(UTC):%Y-%m-%d %H:%M} UTC")
    return {
        "text": text,
        "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines)}}],
    }


def teams_payload(alert: Alert) -> dict[str, Any]:
    """An Adaptive Card message, the shape Teams workflow webhooks accept."""
    facts = [{"title": "Severity", "value": alert.severity}]
    if alert.host_id:
        facts.append({"title": "Host", "value": alert.host_id})
    if alert.detections:
        facts.append({"title": "Detections", "value": ", ".join(alert.detections)})
    if alert.first_seen:
        facts.append(
            {"title": "Since", "value": f"{alert.first_seen.astimezone(UTC):%Y-%m-%d %H:%M} UTC"}
        )
    body: list[dict[str, Any]] = [
        {"type": "TextBlock", "text": headline(alert), "weight": "Bolder", "wrap": True},
        {"type": "FactSet", "facts": facts},
    ]
    if alert.summary:
        body.append({"type": "TextBlock", "text": alert.summary, "wrap": True})
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": body,
                },
            }
        ],
    }


PAYLOADS: dict[str, Callable[[Alert], dict[str, Any]]] = {
    "generic": generic_payload,
    "slack": slack_payload,
    "teams": teams_payload,
}

Poster = Callable[[str, bytes, int], None]


def check_url(url: str) -> str:
    parsed = urlparse(url)
    loopback = parsed.hostname in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme == "https" or (parsed.scheme == "http" and loopback):
        return url
    raise ValueError("webhook URLs must be https:// (http:// only for loopback)")


def http_post(url: str, body: bytes, timeout_s: int) -> None:
    request = urllib.request.Request(  # noqa: S310 - scheme checked by check_url
        check_url(url),
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": f"daredevil/{__version__}"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout_s) as response:  # noqa: S310
        if response.status >= 300:
            raise OSError(f"webhook answered HTTP {response.status}")


class WebhookSink:
    def __init__(self, config: WebhookOutput, url: str, post: Poster = http_post) -> None:
        self.name = f"webhook:{config.name}"
        self.config = config
        self.url = check_url(url)
        self._post = post

    def send(self, alert: Alert) -> None:
        body = json.dumps(PAYLOADS[self.config.format](alert)).encode()
        self._post(self.url, body, self.config.timeout_s)


# --- syslog ---------------------------------------------------------------------------------


def _cef_header(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def _cef_ext(value: str) -> str:
    return value.replace("\\", "\\\\").replace("=", "\\=").replace("\r", "").replace("\n", "\\n")


def cef(alert: Alert) -> str:
    """One ArcSight CEF:0 line."""
    signature = alert.detections[0] if alert.detections else f"watch-{alert.kind}"
    ext: list[tuple[str, str]] = [
        ("rt", str(int(alert.time.timestamp() * 1000))),
        ("act", alert.kind),
        ("msg", alert.summary or alert.title),
    ]
    if alert.host_id:
        ext.append(("dhost", alert.host_id))
    if alert.incident_id:
        ext += [("cs1Label", "incident"), ("cs1", alert.incident_id)]
    if alert.detections:
        ext += [("cs2Label", "detections"), ("cs2", ",".join(alert.detections))]
    if alert.attack:
        ext += [("cs3Label", "attack"), ("cs3", ",".join(alert.attack))]
    if alert.first_seen:
        ext.append(("start", str(int(alert.first_seen.timestamp() * 1000))))
    if alert.simulated:
        ext += [("cs4Label", "evidence"), ("cs4", SIMULATED)]
    header = "|".join(
        [
            "CEF:0",
            "Daredevil",
            "Daredevil",
            _cef_header(__version__),
            _cef_header(signature),
            _cef_header(headline(alert)),
            str(CEF_SEVERITY[alert.severity]),
        ]
    )
    return header + "|" + " ".join(f"{k}={_cef_ext(v)}" for k, v in ext)


def rfc5424(alert: Alert, message: str, hostname: str) -> str:
    """Wrap ``message`` in an RFC 5424 header (facility local4)."""
    pri = 20 * 8 + SYSLOG_SEVERITY[alert.severity]
    stamp = alert.time.astimezone(UTC).isoformat().replace("+00:00", "Z")
    return f"<{pri}>1 {stamp} {hostname or '-'} daredevil - {alert.kind} - {message}"


Sender = Callable[[str, int, str, bytes], None]


def socket_send(host: str, port: int, protocol: str, data: bytes) -> None:
    if protocol == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(data, (host, port))
        return
    with socket.create_connection((host, port), timeout=10) as sock:
        sock.sendall(data + b"\n")  # newline framing (RFC 6587 non-transparent)


class SyslogSink:
    def __init__(self, config: SyslogOutput, send: Sender = socket_send) -> None:
        self.name = f"syslog:{config.name}"
        self.config = config
        self._send = send
        self._hostname = socket.gethostname()

    def format(self, alert: Alert) -> str:
        if self.config.format == "cef":
            return rfc5424(alert, cef(alert), self._hostname)
        body = json.dumps(generic_payload(alert), separators=(",", ":"))
        return rfc5424(alert, body, self._hostname)

    def send(self, alert: Alert) -> None:
        data = self.format(alert).encode("utf-8")
        self._send(self.config.host, self.config.port, self.config.protocol, data)


# --- wiring ---------------------------------------------------------------------------------


def build_sinks(
    config: OutputsConfig,
    *,
    env: dict[str, str] | None = None,
    post: Poster = http_post,
    send: Sender = socket_send,
    root: Path | None = None,
) -> tuple[list[Sink], list[str]]:
    """Sinks from config, and a problem line for each one that can't be built."""
    environ = os.environ if env is None else env
    sinks: list[Sink] = []
    problems: list[str] = []
    if config.jsonl is not None:
        path = config.jsonl if config.jsonl.is_absolute() or root is None else root / config.jsonl
        sinks.append(JsonLinesSink(path))
    for hook in config.webhooks:
        url = environ.get(hook.url_env, "")
        if not url:
            problems.append(f"webhook {hook.name}: ${hook.url_env} is not set")
            continue
        try:
            sinks.append(WebhookSink(hook, url, post))
        except ValueError as exc:
            problems.append(f"webhook {hook.name}: {exc}")
    sinks += [SyslogSink(s, send) for s in config.syslog]
    return sinks, problems
