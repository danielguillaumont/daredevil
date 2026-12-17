"""Process starts and image loads from any sense, in one shape (v3 detections).

Three tables report a process start, each with its own column names:

* ``DeviceProcessEvents`` (Defender for Endpoint): ``FileName``, ``FolderPath``,
  ``ProcessCommandLine``, ``InitiatingProcessFileName``, ``InitiatingProcessFolderPath``,
  ``AccountName``.
* Sysmon event 1 in ``Event``: ``Image``, ``CommandLine``, ``ParentImage``, ``User``.
* Security 4688 in ``SecurityEvent``: ``NewProcessName``, ``CommandLine``,
  ``ParentProcessName``, ``SubjectUserName``. The command line only appears when
  "Include command line in process creation events" is on.

Image loads come from ``DeviceImageLoadEvents`` (``FileName``, ``FolderPath``,
``InitiatingProcessFileName``, ``InitiatingProcessFolderPath``) or Sysmon event 7
(``ImageLoaded``, ``Image``).

Detections match on the normalised record, so one rule covers a host with only Sysmon, only
Defender, or only Windows auditing.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from daredevil.models import TelemetryEvent
from daredevil.senses.tripwire import field

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
PROCESS_TABLES = ("DeviceProcessEvents", "Event", "SecurityEvent")
IMAGE_LOAD_TABLES = ("DeviceImageLoadEvents", "Event")


def basename(path: str) -> str:
    """File name of a Windows or POSIX path, lower-cased."""
    return path.replace("/", "\\").rsplit("\\", 1)[-1].strip().strip('"').lower()


@dataclass(frozen=True)
class ProcessStart:
    """One process creation, whatever table reported it."""

    event: TelemetryEvent
    name: str  # lower-cased file name
    path: str  # full image path as reported (may be empty for DeviceProcessEvents gaps)
    command_line: str
    parent_name: str  # lower-cased
    parent_path: str
    account: str

    @property
    def host_id(self) -> str:
        return self.event.host_id

    @property
    def time(self) -> datetime:
        return self.event.time


@dataclass(frozen=True)
class ImageLoad:
    """A module loaded into a process."""

    event: TelemetryEvent
    module: str  # lower-cased file name of the loaded DLL
    module_path: str
    process_name: str  # lower-cased
    process_path: str


def as_process_start(event: TelemetryEvent) -> ProcessStart | None:
    """Normalise a process-creation row, or None when the row is something else."""
    if event.table == "DeviceProcessEvents":
        if field(event, "ActionType", default="ProcessCreated") != "ProcessCreated":
            return None
        folder = field(event, "FolderPath")
        name = field(event, "FileName") or basename(folder)
        parent_path = field(event, "InitiatingProcessFolderPath")
        parent = field(event, "InitiatingProcessFileName") or basename(parent_path)
        return ProcessStart(
            event=event,
            name=name.lower(),
            path=folder,
            command_line=field(event, "ProcessCommandLine"),
            parent_name=parent.lower(),
            parent_path=parent_path,
            account=field(event, "AccountName"),
        )
    if event.table == "Event" and event.channel == SYSMON_CHANNEL and event.event_id == 1:
        image, parent = field(event, "Image"), field(event, "ParentImage")
        return ProcessStart(
            event=event,
            name=basename(image),
            path=image,
            command_line=field(event, "CommandLine"),
            parent_name=basename(parent),
            parent_path=parent,
            account=field(event, "User"),
        )
    if event.table == "SecurityEvent" and event.event_id == 4688:
        image, parent = field(event, "NewProcessName"), field(event, "ParentProcessName")
        return ProcessStart(
            event=event,
            name=basename(image),
            path=image,
            command_line=field(event, "CommandLine"),
            parent_name=basename(parent),
            parent_path=parent,
            account=field(event, "SubjectUserName"),
        )
    return None


def as_image_load(event: TelemetryEvent) -> ImageLoad | None:
    """Normalise an image-load row, or None when the row is something else."""
    if event.table == "DeviceImageLoadEvents":
        module_path = field(event, "FolderPath")
        process_path = field(event, "InitiatingProcessFolderPath")
        return ImageLoad(
            event=event,
            module=(field(event, "FileName") or basename(module_path)).lower(),
            module_path=module_path,
            process_name=(
                field(event, "InitiatingProcessFileName") or basename(process_path)
            ).lower(),
            process_path=process_path,
        )
    if event.table == "Event" and event.channel == SYSMON_CHANNEL and event.event_id == 7:
        module_path, process_path = field(event, "ImageLoaded"), field(event, "Image")
        return ImageLoad(
            event=event,
            module=basename(module_path),
            module_path=module_path,
            process_name=basename(process_path),
            process_path=process_path,
        )
    return None


def process_starts(events: Iterable[TelemetryEvent]) -> list[ProcessStart]:
    """Every process creation among ``events``, oldest first."""
    found = [p for e in events if (p := as_process_start(e)) is not None]
    return sorted(found, key=lambda p: (p.time, p.host_id))


def image_loads(events: Iterable[TelemetryEvent]) -> list[ImageLoad]:
    """Every image load among ``events``, oldest first."""
    found = [i for e in events if (i := as_image_load(e)) is not None]
    return sorted(found, key=lambda i: (i.event.time, i.event.host_id))
