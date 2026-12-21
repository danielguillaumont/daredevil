# Daredevil Azure lab

A cheaper alternative to the Hyper-V lab in [`../README.md`](../README.md): one Windows Server
2022 VM in Azure, Defender for Endpoint through Defender for Servers, and a Sentinel workspace,
all built and deleted by script. The reasons and trade-offs are in
[ADR 0023](../../docs/decisions/0023-azure-lab.md).

> **Lab hosts only.** The VM is named `SRV22-LAB-01`, carries the lab marker, and is reachable
> from the operator's public IP only. Every script that changes Azure refuses a resource group
> that is not tagged `purpose=daredevil-lab`.

## Cost

| Item | While it runs | Notes |
|---|---|---|
| `Standard_B2als_v2` Windows VM | about $1.12 a day | $0.0468 an hour, North Central US |
| 64 GB Standard SSD, public IP | about $0.30 a day | |
| Sentinel and Log Analytics | $0 | 31-day free trial, 10 GB a day; the lab sends far less |
| Defender for Servers Plan 1 | $0 | 30-day free trial, then billed per server: run the teardown first |

About $1.45 a day in all, so a 48-hour baseline plus a day of Kingpin runs comes to about $5. Delete the lab when the
evidence is in.

## Build

On the operator's machine, in PowerShell 7 with the Azure CLI signed in to the lab
subscription:

```powershell
az login                      # or: az login --tenant <your-tenant>.onmicrosoft.com
./lab/azure/New-DaredevilAzureLab.ps1 -WhatIf
./lab/azure/New-DaredevilAzureLab.ps1 -SysmonPath C:\Tools\Sysmon   # folder with Sysmon64.exe
```

If `az login` reports *No subscriptions found*, the subscription lives in another directory
than your account's home one: sign in with `az login --tenant <tenant>.onmicrosoft.com` (the
directory name the portal shows under your account).

**Region and size.** The defaults are `northcentralus` and `Standard_B2als_v2`. Azure for
Students subscriptions carry an *Allowed resource deployment regions* policy (at the time of
writing: canadacentral, northcentralus, westus, belgiumcentral, norwayeast, so not eastus), and
are not offered `Standard_B2s` in them. Check yours with
`az policy assignment list --query "[].parameters"` and
`az vm list-skus -l <region> --resource-type virtualMachines`, then pass `-Location` and
`-VmSize`. Basv2 sizes need a Generation 2 image, which the lab's Azure Edition image is.

The script prints the `kingpin:` block to add to `daredevil.yaml`, and saves the VM's
administrator credential for the current Windows user only
(`%LOCALAPPDATA%\Daredevil\azure-lab-credential.xml`).

Then, in the portal:

1. **Defender portal** (security.microsoft.com): the VM appears under *Assets → Devices* within
   about an hour. Add the device tag `daredevil-lab`.
2. **Sentinel**: enable the **Microsoft Defender XDR** data connector and stream the `Device*`
   tables, as in step 3.5 of the Hyper-V guide.
3. Let it collect for **48 hours** before enabling rules (`daredevil deploy sentinel
   --enable-rules`) and running Kingpin.

## Run

```powershell
$cred = Import-Clixml "$env:LOCALAPPDATA\Daredevil\azure-lab-credential.xml"
$env:DAREDEVIL_LAB_USER = $cred.UserName
$env:DAREDEVIL_LAB_PASSWORD = $cred.GetNetworkCredential().Password
$env:DAREDEVIL_WORKSPACE_ID = '<workspace id>'
uv run daredevil kingpin all --host SRV22-LAB-01
```

Each run takes an OS-disk snapshot first and restores it afterwards (`AzureCheckpoint.ps1`),
which deallocates the VM for a few minutes.

## Teardown

```powershell
./lab/azure/Remove-DaredevilAzureLab.ps1 -WhatIf
./lab/azure/Remove-DaredevilAzureLab.ps1
```

This deletes the resource group (VM, disks, snapshots, network, workspace) and sets Defender for
Servers back to free. Remove the `kingpin:` block from `daredevil.yaml` and the saved credential.

## What this lab can't prove

- Anything that needs a Windows client: Windows Security Center (DD-004's replay still runs) and
  the `WIN11-LAB-01` "laptop" sleep and VPN false-positive checks.
- Anything that needs a second host or a domain controller (identity sense).

Those stay LAB-PENDING until the Hyper-V lab, or a second VM, exists.

## To verify in the lab

- Defender for Servers onboards the VM to Defender for Endpoint in this subscription type.
- The OS-disk swap in `Restore-LabCheckpoint` on a running lab VM, and how long it takes.
- The lab emulation scripts under Windows PowerShell 5.1, which is what WinRM's default endpoint
  runs on the VM.
