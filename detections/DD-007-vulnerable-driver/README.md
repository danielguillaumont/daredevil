# DD-007 Vulnerable or known-killer driver loaded

| | |
|---|---|
| Module | Scent |
| Family | kill |
| Severity | high; critical when LOLDrivers classes the driver as malicious |
| ATT&CK | [T1068 Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/), [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) |
| Data | Sysmon event 6 (`Event`, via AMA), MDE `DeviceEvents` `DriverLoad`, watchlist `DaredevilDriverIntel` |
| Sigma | Not shipped. SigmaHQ already maintains [`driver_load_win_vuln_drivers.yml`](https://github.com/SigmaHQ/sigma/tree/master/rules/windows/driver_load), generated from LOLDrivers; use it for portability. Daredevil's value is the refreshed, Microsoft-tagged list and the cross-sense follow-up (DD-001) |
| Kingpin | `KP-KILL-DRIVER`: a benign, self-built, test-signed driver whose hash is on a *test copy* of the blocklist (offline proof: `byovd`) |

## What it detects

A kernel driver whose file SHA256 is a known vulnerable or malicious driver gets loaded.

## Why it matters

Most EDR killers need kernel access to terminate a protected sensor, and the cheapest way to
get it is bring-your-own-vulnerable-driver (BYOVD): load a legitimately signed driver with a
known flaw and abuse it. [ATT&CK T1068](https://attack.mitre.org/techniques/T1068/) describes
exactly this ("Adversaries may bring a signed vulnerable driver onto a compromised machine").
[LOLDrivers](https://www.loldrivers.io/) catalogues these drivers, and Microsoft publishes
[recommended driver block rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules)
that Windows applies when the vulnerable driver blocklist is on.

A driver load is often the *last* thing the EDR reports before it goes silent, which is why
DD-001 raises a blinded host to critical when DD-007 fired shortly before.

## Logic

1. Collect driver loads from Sysmon 6 (SHA256 from `Hashes`) and MDE `DriverLoad` (`SHA256`).
2. Look the **file** SHA256 up in the Scent driver intelligence:
   - LOLDrivers samples (vulnerable and malicious drivers), trimmed to hashes and names;
   - tagged "on the Microsoft blocklist" when Microsoft's policy has the sample's Authenticode
     SHA256 (481 of 2,221 samples in the committed snapshot);
   - lab test blocklists (`category: test`).
3. One finding per host and driver hash; a Sysmon and an MDE report of the same load within
   10 minutes are one finding with both as evidence.

**Why file hashes only.** Microsoft's block rules are Authenticode hashes plus a handful of
file-name-and-version rules. Neither Sysmon 6 nor MDE `DriverLoad` reports an Authenticode hash
or the file version, so those rules can't be matched directly: the Authenticode hashes are
joined to file hashes through LOLDrivers, and the 11 name rules are kept in the snapshot header
but never alert. Names alone are not evidence; see the false positives.

The driver intelligence lives in [`tests/fixtures/scent/drivers.jsonl`](../../tests/fixtures/scent/drivers.jsonl),
refreshed with `uv run daredevil scent update` (it downloads only the LOLDrivers JSON and the
Microsoft policy zip, never a driver).

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| A normal week of benign driver loads | Their hashes are on no list | `baseline` |
| A driver named like a LOLDrivers entry (`RTCore64.sys`) but a build on no list | Only hashes match, never names | `vendor_driver_update` |

A vulnerable driver that IT installed on purpose (an old hardware utility) **is** reported:
it is a real kernel-level risk. Remove or update it rather than tuning the rule. To accept one
deliberately, filter its SHA256 in the watchlist and record why.

## Triage

1. Which process installed and loaded the driver? Check the service creation (System 7045,
   Sysmon 1/13 for the service registry key) and the file's arrival (Sysmon 11,
   `DeviceFileEvents`).
2. Is the EDR still reporting? Look for DD-008 (service stopped) or DD-001 (blinded host) on
   the same host in the following minutes.
3. Is the Microsoft vulnerable driver blocklist enabled on the host (Windows Security → Device
   security → Core isolation)? If the driver is on it and still loaded, the blocklist is off.
4. Contain through network and identity controls if the EDR has gone quiet; collect the driver
   file for analysis.

## Sentinel deployment notes

- Upload the watchlist first: `uv run daredevil scent watchlist out/driver-intel.csv`, then
  create watchlist `DaredevilDriverIntel` with SearchKey `SHA256` (portal or
  `az sentinel watchlist create`). Re-export after each `scent update`.
- In the lab, put the hash of your own `ddtest.sys` build in
  `lab/emulations/KP-KILL-DRIVER/test-blocklist.local.jsonl` (gitignored) before exporting.
- `defender.kql` is a Defender XDR custom-detection variant that reads the LOLDrivers CSV with
  `externaldata` (no watchlists in advanced hunting).

## To verify

- `// VERIFY-IN-LAB`: Sysmon `Source` value under AMA, and that the lab Sysmon config's
  `HashAlgorithms` includes SHA256 so event 6 carries `SHA256=`.
- MDE `DriverLoad` populates `SHA256` for the test driver.
- `// VERIFY-IN-LAB`: `externaldata` from loldrivers.io is allowed in Defender XDR custom
  detections in your tenant, and the CSV columns are unchanged.
- How many of the lab's ordinary drivers (if any) appear in LOLDrivers.
