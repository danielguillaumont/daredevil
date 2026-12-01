# KP-SILENCE-WFP: block the EDR sensor's outbound traffic

| | |
|---|---|
| Emulates | EDRSilencer-style silencing: the sensor runs but cannot reach its cloud |
| ATT&CK | [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools, [T1686.003](https://attack.mitre.org/techniques/T1686/003/) Windows Host Firewall |
| Proves | [DD-003](../../../detections/DD-003-wfp-security-filter/README.md), then DD-002 and DD-001 |
| Method | Built-in `New-NetFirewallRule -Direction Outbound -Action Block -Program <sensor binary>` |
| Revert | `revert.ps1` removes the rule group and verifies it is empty |
| Status | ⏳ LAB-PENDING: not yet run in the lab |

## Why not EDRSilencer itself

The project's safety rules forbid WFP-API silencing tools. EDRSilencer calls the WFP API
directly. The Windows Firewall service reaches the same layer when it compiles a program rule
into WFP filters, so the built-in cmdlet produces the same effect without offensive code.

## What happens

1. `emulate.ps1` adds one outbound Block rule per binary (`MsSense.exe` and
   `SenseCncProxy.exe` by default), all in the group `Daredevil Kingpin KP-SILENCE-WFP`.
2. Expected telemetry:
   - Security **5447** with `Action` Block and the binary in `Conditions` → **DD-003**
     (VERIFY-IN-LAB: that firewall-compiled filters log 5447 with the application path).
   - Security 4946 (a rule was added to the firewall exception list), if MPSSVC rule-level
     auditing is on.
   - The EDR heartbeat stops while Security, System and Sysmon continue → **DD-002**, and
     cross-sense **DD-001**.
3. `revert.ps1` removes the group and checks that no rule is left. The sensor reconnects
   within minutes.

## Run (lab only)

```powershell
.\emulate.ps1 -WhatIf
uv run daredevil kingpin check --host WIN11-LAB-02 --technique KP-SILENCE-WFP   # guard only
```

## To verify

- That firewall rules produce 5447 (not only 4946) with the sensor path in `Conditions`.
- Whether the MDE sensor needs other binaries blocked to go fully silent on the lab build.
