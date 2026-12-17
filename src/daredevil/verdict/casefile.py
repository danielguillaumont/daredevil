"""Verdict evidence bundle and the offline (deterministic) case file.

``bundle`` collects everything Verdict knows about a case from a Radar snapshot: the host,
the findings, the timeline, and what every sense was doing at the end of the case. The LLM path
(``verdict.llm``) sends that bundle to the model; the offline path turns it into a case file
with fixed, evidence-driven rules, so the demo and the tests never need an API key.

Containment is always phrased as a *recommendation* and goes through network and identity
controls: the premise of every Daredevil case is that the EDR on the host can't be trusted to
act (BUILD_PLAN §6, "Fight back"). Nothing here executes anything.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from daredevil.models import Case, CaseFile, CaseFileSense
from daredevil.radar.state import Light, RadarHost, RadarSnapshot, SenseCell

OFFLINE_GENERATOR = "offline-fixture"
SenseState = Literal["silent", "active", "degraded", "unknown"]
LIGHT_STATE: dict[Light, SenseState] = {
    "red": "silent",
    "amber": "degraded",
    "green": "active",
    "grey": "unknown",
}
SENSE_NAMES = {
    "edr": "EDR (Defender for Endpoint)",
    "eventlog": "Windows event log",
    "sysmon": "Sysmon",
    "network": "Network (firewall / NSG flows)",
    "dns": "DNS",
    "identity": "Identity (Entra ID sign-ins)",
}


class Bundle(BaseModel):
    """Everything Verdict may use. Serialised as-is into the model prompt."""

    model_config = ConfigDict(frozen=True)

    case: Case
    host: RadarHost
    senses_time: datetime
    senses_at_end: tuple[SenseCell, ...]
    window_minutes: int
    simulated: bool


class CaseNotFoundError(KeyError):
    pass


def _cells_at(snapshot: RadarSnapshot, host_id: str, t: datetime) -> tuple[SenseCell, ...]:
    best: tuple[SenseCell, ...] = ()
    for frame in snapshot.frames:
        if frame.t > t:
            break
        for host in frame.hosts:
            if host.host_id == host_id:
                best = host.cells
    return best


def bundle(snapshot: RadarSnapshot, case_id: str) -> Bundle:
    case = snapshot.case(case_id)
    if case is None:
        raise CaseNotFoundError(case_id)
    host = next(h for h in snapshot.hosts if h.host_id == case.host_id)
    # The senses as they were when the last of the case's findings was raised: the moment the
    # picture was complete, not the end of the hunt window (when a laptop may simply be asleep).
    raised = [m.t for m in snapshot.marks if m.case_id == case_id]
    when = min(max(raised), case.last_seen) if raised else case.last_seen
    return Bundle(
        case=case,
        host=host,
        senses_time=when,
        senses_at_end=_cells_at(snapshot, case.host_id, when) or host.cells,
        window_minutes=snapshot.window_minutes,
        simulated=snapshot.simulated,
    )


def sense_states(b: Bundle) -> tuple[CaseFileSense, ...]:
    silent = {s for f in b.case.findings for s in f.senses_silent}
    out = []
    for cell in b.senses_at_end:
        state = LIGHT_STATE[cell.light]
        if cell.sense in silent and state != "silent":
            state = "silent"
        expected = f", ~{cell.expected:.0f} expected" if cell.expected is not None else ""
        out.append(
            CaseFileSense(
                sense=cell.sense,
                state=state,
                detail=f"{SENSE_NAMES[cell.sense]}: {cell.count} events in the "
                f"{b.window_minutes}-minute window at {b.senses_time:%H:%M} UTC{expected}",
            )
        )
    return tuple(out)


def containment(b: Bundle) -> tuple[str, ...]:
    """Recommended actions. Network and identity first: the EDR may not be able to act."""
    host = b.host.host_id
    detections = {f.detection_id for f in b.case.findings}
    edr_blind = any("edr" in f.senses_silent for f in b.case.findings) or "DD-001" in detections
    # The sensor is reporting but can't be trusted to act: frozen, lying about isolation,
    # or under a scripted attack that targets it next.
    edr_blind |= bool(detections & {"DD-016", "DD-027", "DD-028", "DD-029", "DD-031"})
    steps: list[str] = []
    if edr_blind:
        ips = ", ".join(b.host.ips) or "its current IP"
        steps += [
            f"Isolate {host} at the network layer (NAC / switch-port quarantine VLAN, or a "
            f"firewall block on {ips}). Do not rely on MDE device isolation: the sensor on this "
            "host is not reporting and may not receive the command.",
            f"Revoke Entra ID sessions for users signed in to {host}, disable its Entra ID device "
            "object, and let Conditional Access (require a compliant device) keep it out of "
            "cloud apps until it is rebuilt.",
        ]
    else:
        steps.append(
            f"Contain {host} with MDE device isolation (the sensor is still reporting), and keep "
            "a network-level block ready in case the EDR is disabled next."
        )
    if "DD-003" in detections:
        steps.append(
            "From a trusted session, list WFP filters (`netsh wfp show filters`) and remove the "
            "ones blocking security processes; record the filter names and creating process."
        )
    if "DD-028" in detections:
        steps.append(
            "Defender reports this host isolated but it is still talking: block the names and "
            "addresses it resolved since the isolation at the perimeter now, then find what "
            "removed the isolation filters (DD-003 WFP changes, a frozen sensor)."
        )
    if "DD-031" in detections:
        steps.append(
            "The moves came seconds apart, so a script or agent is driving: look for the same "
            "tempo on other hosts in the same hour and disable the account that ran them."
        )
    if "DD-007" in detections:
        steps.append(
            "Block the driver hash with WDAC / the Microsoft vulnerable driver blocklist across "
            "the fleet, and hunt for the same hash on other hosts."
        )
    if detections & {"DD-008", "DD-011"}:
        steps.append(
            "Restore the stopped security service (Sysmon / Defender) and its configuration from "
            "a known-good baseline, then confirm events flow again."
        )
    if detections & {"DD-009", "DD-010", "DD-012"}:
        steps.append(
            "Re-enable the affected log channels and audit policy, and treat the gap as a blind "
            "spot: rebuild the timeline from network, DNS and identity data."
        )
    if "DD-013" in detections:
        steps.append(
            "Restore the hosts file / DNS settings and flush the DNS cache, then confirm the EDR "
            "cloud endpoints resolve again."
        )
    steps.append(
        "Preserve evidence before remediation: memory capture and disk image (or a VM "
        "checkpoint), then rebuild the host rather than clean it in place."
    )
    return tuple(steps)


def next_queries(b: Bundle) -> tuple[str, ...]:
    host = b.host.host_id
    ip = b.host.ips[0] if b.host.ips else "<host ip>"
    since = b.case.first_seen.strftime("%Y-%m-%dT%H:%M:%SZ")
    return (
        f'SecurityEvent | where Computer startswith "{host}" and TimeGenerated >= '
        f"datetime({since}) | where EventID in (4688, 4719, 5441, 5447, 7045, 1102) | "
        "project TimeGenerated, EventID, Activity, Account",
        f'_Im_NetworkSession(starttime=datetime({since})) | where SrcIpAddr == "{ip}" | '
        "summarize Flows = count(), Bytes = sum(SrcBytes) by DstIpAddr, DstPortNumber | "
        "top 20 by Flows",
        f"SigninLogs | where TimeGenerated >= datetime({since}) | "
        f'where DeviceDetail.displayName =~ "{host}" '
        "| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, ResultType",
    )


def headline(b: Bundle) -> str:
    detections = {f.detection_id for f in b.case.findings}
    host = b.host.host_id
    if "DD-001" in detections:
        return f"{host} is blinded: its EDR went silent while the host kept working"
    worst = max(b.case.findings, key=lambda f: (f.severity == "critical", f.confidence))
    return f"{host}: {worst.title}"


def summary(b: Bundle) -> str:
    states = sense_states(b)
    silent = [SENSE_NAMES[s.sense] for s in states if s.state == "silent"]
    active = [SENSE_NAMES[s.sense].split(" (")[0] for s in states if s.state == "active"]
    first = min(b.case.findings, key=lambda f: f.first_seen)
    parts = [
        f"From {b.case.first_seen:%H:%M} UTC, {len(b.case.findings)} detection(s) fired on "
        f"{b.host.host_id} ({b.host.kind}); the first was {first.detection_id} "
        f"({first.title}): {first.summary}."
    ]
    if silent:
        parts.append(
            f"{', '.join(silent)} stopped reporting, while {', '.join(active) or 'no sense'} "
            "still saw the host, so the host is up and someone is using it: this is not a "
            "sleeping or offline machine."
        )
    parts.append(
        "Treat everything the EDR did not see after that point as unknown, and act through "
        "network and identity controls."
    )
    return " ".join(parts)


def injection_hits(b: Bundle) -> list[tuple[str, str]]:
    """Fields of the bundle that address an AI system (see ``verdict/injection.py``)."""
    from daredevil.verdict.injection import suspicious_strings

    return suspicious_strings(as_prompt_json(b))


def with_warning(b: Bundle, text: str) -> str:
    """``text`` opened with the prompt-injection warning when the bundle needs one."""
    from daredevil.verdict.injection import warning

    note = warning(injection_hits(b))
    return f"{note} {text}" if note and not text.startswith(note) else text


INJECTION_TAG = "[Injection suspected]"


def flag_headline(b: Bundle, text: str) -> str:
    """Tag the headline too: it is what a queue view shows, and injected text targets it."""
    if injection_hits(b) and not text.startswith(INJECTION_TAG):
        return f"{INJECTION_TAG} {text}"
    return text


def offline_casefile(b: Bundle) -> CaseFile:
    """The deterministic case file used offline (no API key) and as the LLM's fallback."""
    confidence = max(f.confidence for f in b.case.findings)
    return CaseFile(
        case_id=b.case.case_id,
        host_id=b.case.host_id,
        headline=flag_headline(b, headline(b)),
        summary=with_warning(b, summary(b)),
        severity=b.case.severity,
        confidence=round(confidence, 2),
        timeline=b.case.timeline,
        senses=sense_states(b),
        attack=b.case.attack,
        containment=containment(b),
        next_queries=next_queries(b),
        generated_by=OFFLINE_GENERATOR,
        simulated=b.simulated,
    )


def render_markdown(cf: CaseFile) -> str:
    icon = {"silent": "🔴", "degraded": "🟠", "active": "🟢", "unknown": "⚪"}
    lines = [f"# {cf.headline}", ""]
    if cf.simulated:
        lines += ["> **SIMULATED — fixture replay, not lab evidence.**", ""]
    lines += [
        f"**Case** `{cf.case_id}` · **Host** {cf.host_id} · **Severity** {cf.severity} · "
        f"**Confidence** {cf.confidence:.0%} · **ATT&CK** {', '.join(cf.attack)}",
        "",
        cf.summary,
        "",
        "## Senses",
        "",
        "| Sense | State | Detail |",
        "|---|---|---|",
        *[f"| {s.sense} | {icon[s.state]} {s.state} | {s.detail} |" for s in cf.senses],
        "",
        "## Timeline (UTC)",
        "",
        *[f"- **{e.time:%H:%M:%S}** `{e.source}` {e.description}" for e in cf.timeline],
        "",
        "## Recommended containment",
        "",
        "Recommendations only: Verdict never runs a response action.",
        "",
        *[f"{i}. {step}" for i, step in enumerate(cf.containment, 1)],
    ]
    if cf.next_queries:
        lines += ["", "## Next queries", ""]
        for q in cf.next_queries:
            lines += ["```kql", q, "```"]
    lines += ["", f"_Generated by {cf.generated_by}._", ""]
    return "\n".join(lines)


def as_prompt_json(b: Bundle) -> dict[str, Any]:
    """The bundle as plain JSON for the model (no Python reprs)."""
    return b.model_dump(mode="json")
