# 0023: An Azure lab on a small budget

- Status: accepted
- Date: 2026-12-18

## Context

ADR 0002's lab is two Windows 11 Hyper-V VMs with an MDE P2 trial. The owner's laptop already
runs VirtualBox (Hyper-V would get in its way), and the Azure subscription available has a
US$10 monthly budget. No detection had run in a lab yet: 0 of 31.

## Decision

Add an Azure-hosted lab next to the Hyper-V one (`lab/azure/`), sized to that budget:

- **One Windows Server 2022 VM** (`SRV22-LAB-01`, Standard_B2als_v2, Standard SSD) on its own
  virtual network. RDP and WinRM over HTTPS are reachable from the operator's IP only. Windows 11
  client images in Azure need a Windows Enterprise licence the subscription doesn't have.
  `SRV22-LAB-0x` joins the lab naming pattern.
- **Defender for Endpoint through Defender for Servers** (Plan 1 by default, inside its 30-day
  free trial), instead of a separate Microsoft 365 E5 tenant.
- **Sentinel on a new workspace**, inside its 31-day free trial (10 GB a day, Log Analytics
  included). The lab sends a few hundred MB a day.
- **Checkpoints are OS-disk snapshots** (`AzureCheckpoint.ps1`, same function names as
  `LabCheckpoint.ps1`), taken and restored from the operator's machine with the Azure CLI.
- **Kingpin reaches the VM by address** (`kingpin.addresses`) and accepts its self-signed WinRM
  certificate (`kingpin.skip_cert_check`). To make up for the certificate no longer proving the
  server's identity, the marker probe now also reads the computer name, and refuses a mapped
  address that answers with another name.
- `Remove-DaredevilAzureLab.ps1` deletes the resource group and sets Defender for Servers back to
  free, so nothing keeps billing once the evidence is in.

Every lab script that changes Azure refuses a resource group not tagged `purpose=daredevil-lab`.

## Consequences

- Expected cost: about US$1.45 a day while the VM runs (compute about $1.12, disk and public IP
  the rest), so a 48-hour baseline plus a day of runs stays well under $10. Defender and Sentinel
  cost nothing inside their trials.
- One host, and a server: techniques that need a second host or a Windows client feature
  (Windows Security Center, the "laptop" sleep and VPN checks on `WIN11-LAB-01`) stay
  LAB-PENDING. The evidence records name the host, so a Server result is never presented as a
  Windows 11 one.
- Restoring a snapshot deallocates the VM, so a full `kingpin all` takes hours, not minutes.
- The Hyper-V lab in ADR 0002 remains the reference topology.
- First build (2026-12-18), on an Azure for Students subscription: its region policy rules out
  `eastus` and the subscription is not offered `Standard_B2s`, so the defaults became
  `northcentralus` and `Standard_B2als_v2` (2 vCPU, 4 GiB, $0.0468 an hour for Windows). The
  CLI also needed `az login --tenant`, because the subscription sits in a directory other than
  the account's home one. Sentinel rejected three analytics rules (an 8-day look-back must run
  at most hourly) and two deprecated technique IDs; both are fixed in the generator and checked
  when detections load.
