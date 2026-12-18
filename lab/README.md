# Daredevil lab

Every Daredevil detection is proven by a Kingpin emulation against this lab. The lab is small
on purpose: two Windows 11 VMs on an isolated Hyper-V network, plus an optional Server 2022
domain controller.

> **Lab hosts only.** Nothing in `lab/` is meant to run on a workstation you care about.
> Every script refuses to run unless the computer name matches `WIN11-LAB-0x` / `SRV22-LAB-DC`
> and (for anything that changes state) the lab marker is present. Kingpin checks the same
> marker over WinRM before connecting, and there is no override flag.

| Host | Role | Notes |
|---|---|---|
| `WIN11-LAB-01` | Windows 11 Pro, "laptop" | Used for sleep/VPN false-positive checks |
| `WIN11-LAB-02` | Windows 11 Pro, "desktop" | Default Kingpin target |
| `SRV22-LAB-DC` | Windows Server 2022 DC (optional) | Identity sense (4624/4768), DNS server |

The decision record is [ADR 0002](../docs/decisions/0002-lab-topology.md).

**On a budget, or without Hyper-V:** [`azure/`](azure/README.md) builds a one-VM lab in Azure
(Windows Server 2022, Defender for Servers and Sentinel trials) for about $1.45 a day, and
deletes it again ([ADR 0023](../docs/decisions/0023-azure-lab.md)).

## 1. Build the VMs (Hyper-V host)

Needs Windows 11 Pro/Enterprise or Windows Server with Hyper-V, about 16 GB RAM and 200 GB of disk.

```powershell
# Elevated PowerShell 7 on the Hyper-V host. Preview first.
.\lab\hyperv\New-DaredevilLab.ps1 -IsoPath D:\iso\Win11_24H2.iso -WhatIf
.\lab\hyperv\New-DaredevilLab.ps1 -IsoPath D:\iso\Win11_24H2.iso
```

This creates:
- an **internal switch `Daredevil-Lab` with NAT** (`10.20.0.0/24`, gateway `10.20.0.1`), so
  VMs reach Azure and Defender cloud services but are not bridged onto your LAN;
- Generation 2 VMs with vTPM, 2 vCPU, 4 GB RAM and an 80 GB disk.

Install Windows, name each VM exactly as in the table above, and give it a static IP
(`.21`, `.22`; DC `.10`). If you build the DC, join both clients to the domain. Then take a
clean checkpoint of each VM.

`lab/hyperv/LabCheckpoint.ps1` provides `Save-LabCheckpoint` / `Restore-LabCheckpoint`, which
Kingpin uses around each run (`daredevil-kingpin-<run-id>`).

## 2. Mark each VM as a lab host

On each VM, in an elevated PowerShell 7 session:

```powershell
.\lab\onboarding\Set-LabMarker.ps1 -WhatIf
.\lab\onboarding\Set-LabMarker.ps1
```

This writes the registry marker `HKLM\SOFTWARE\Daredevil\Lab = 1` (DWORD). Also add the
Defender device tag **`daredevil-lab`** (device page → *Manage tags*; it must match
`kingpin.lab_marker`) so the marker is visible in `DeviceInfo`. Kingpin accepts either one,
but the host must also be in `kingpin.allowed_hosts`.

## 3. Microsoft Defender for Endpoint (P2 trial)

[ADR 0001](../docs/decisions/0001-mde-p2.md) explains why P2 is assumed and what still works
without it.

1. Start a **Microsoft Defender for Endpoint P2** (or Microsoft 365 E5) trial in the Microsoft
   365 admin center and assign the licence to your lab admin.
2. In the Defender portal: **Settings → Endpoints → Device management → Onboarding**, pick
   *Windows 10 and 11*, deployment method **Local script**, and download the package.
3. Run the onboarding script elevated on each VM. Devices show up in *Assets → Devices*
   within about 30 minutes.
4. **Tamper protection.** Run the techniques in two passes. With it **on**, run
   KP-DECEIVE-TAMPER: the change is *blocked* (Defender event 5013, DD-006), and the script
   refuses to start if Tamper Protection is off. Then turn it **off** for the lab devices only
   (Settings → Endpoints → Advanced features, or an Intune policy scoped to the lab group) and
   run KP-DECEIVE-RTP to emulate a successful disable (DD-005).
5. In Microsoft Sentinel, enable the **Microsoft Defender XDR** data connector and stream the
   `Device*` tables (DeviceEvents, DeviceProcessEvents, DeviceNetworkEvents,
   DeviceRegistryEvents, DeviceFileEvents, DeviceInfo, DeviceNetworkInfo).

Without P2 (no `Device*` tables in the workspace), `daredevil doctor` reports
`eventlog-only` mode. Heartbeat then watches the event log and Sysmon senses, and the EDR
sense is taken from Defender's operational channel.

## 4. Sysmon

Download Sysmon from Microsoft Sysinternals onto each VM (the script never downloads
anything), then:

```powershell
.\lab\onboarding\Install-LabSysmon.ps1 -SysmonPath C:\Tools\Sysmon -WhatIf
.\lab\onboarding\Install-LabSysmon.ps1 -SysmonPath C:\Tools\Sysmon
```

[`sysmon-config.xml`](onboarding/sysmon-config.xml) is small on purpose. It logs all process
creation and driver loads (steady heartbeat volume, and DD-007), DNS queries (DD-013),
Defender and service registry changes, hosts-file writes, and security-product network
connections.

## 5. Audit policy

```powershell
.\lab\onboarding\Set-LabAuditPolicy.ps1 -WhatIf
.\lab\onboarding\Set-LabAuditPolicy.ps1
```

This backs up the current policy to `%ProgramData%\Daredevil\auditpol-backup.csv`, then enables:

| Subcategory | Success | Failure | Used by |
|---|---|---|---|
| Audit Policy Change | ✔ | ✔ | DD-010 (4719) |
| Other Policy Change Events | ✔ | | DD-003 (5447) |
| Filtering Platform Policy Change | ✔ | | DD-003 context (5441, VERIFY-IN-LAB) |
| Security State Change | ✔ | | boot/shutdown context |
| Security System Extension | ✔ | | DD-008 context (4697) |
| Other System Events | ✔ | ✔ | context |
| Logon | ✔ | ✔ | triage, identity |

In a domain, set the same subcategories through *Advanced Audit Policy Configuration* in a GPO
linked to the lab OU instead.

## 6. Azure Monitor Agent and data collection

The VMs are not Azure VMs, so onboard them to **Azure Arc** (Azure portal → *Azure Arc →
Machines → Add* → single server script) into the lab resource group. Then deploy the data
collection rule and associate it with the Arc machines:

```bash
uv run daredevil deploy sentinel --what-if -g <rg> -w <workspace>
uv run daredevil deploy sentinel -g <rg> -w <workspace>
# then add machineResourceIds to the DCR association (see deploy/README.md)
```

The DCR installs nothing on the VM by itself: add the **AzureMonitorWindowsAgent** extension
to each Arc machine (portal: machine → *Extensions*), or let the DCR association prompt for it.

After about 15 minutes, `uv run daredevil doctor` with `DAREDEVIL_WORKSPACE_ID` set should
report the workspace mode, the tables present, and `DCR: Defender Operational` and `DCR: Sysmon`
as ok.

## 7. WinRM for Kingpin

Kingpin drives emulations over PowerShell remoting, **HTTPS (5986) preferred**:

```powershell
# On each VM (lab only): self-signed cert, HTTPS listener, firewall rule for the lab subnet
$cert = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force
New-NetFirewallRule -DisplayName 'WinRM HTTPS (Daredevil lab)' -Direction Inbound -Protocol TCP -LocalPort 5986 -RemoteAddress 10.20.0.0/24 -Action Allow
```

Then list the VMs in `daredevil.yaml`:

```yaml
kingpin:
  allowed_hosts: [WIN11-LAB-01, WIN11-LAB-02]
  lab_marker: daredevil-lab
  hyperv_host: <your Hyper-V host>   # for checkpoints
```

`uv run daredevil doctor` checks TCP reachability of 5986/5985 for each allowed host.

## 8. Before the first run

- Let the lab collect for **at least 48 hours**. Heartbeat (DD-002) needs that much history,
  and 7 days for seasonal baselines.
- Analytics rules are deployed **disabled**. Enable them after the baseline period
  (`--enable-rules`).
- Take a fresh checkpoint of each VM.

## Teardown

Remove the lab marker (`Set-LabMarker.ps1 -Remove`), offboard the devices from Defender
(offboarding package), delete the Arc machines and the resource group, then remove the VMs and
the `Daredevil-Lab` switch and NAT on the Hyper-V host.

## Testing the lab scripts

Nothing here is executed on a dev machine. CI (and `lab/tests`) runs only:

- **PSScriptAnalyzer** via `./lab/tools/Invoke-LabLint.ps1`;
- **Pester** tests in which every system-changing cmdlet (Defender, firewall, services,
  registry, event logs, Hyper-V, remoting, native executables) is mocked
  (`lab/tests/SafetyMocks.ps1`).
