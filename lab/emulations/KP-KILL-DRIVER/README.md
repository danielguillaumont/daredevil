# KP-KILL-DRIVER: benign test driver as a BYOVD stand-in

| | |
|---|---|
| Emulates | First step of a bring-your-own-vulnerable-driver (BYOVD) EDR killer: a signed kernel driver that is on a vulnerable-driver list gets loaded |
| ATT&CK | [T1068](https://attack.mitre.org/techniques/T1068/), [T1685](https://attack.mitre.org/techniques/T1685/) |
| Proves | DD-007 (and, with the sensor still running, nothing else; the `byovd` fixture adds the sensor dying) |
| Kind | script: `emulate.ps1` / `revert.ps1` on the lab VM |

**No real vulnerable driver is used, shipped or downloaded.** The driver is
[`src/ddtest.c`](src/ddtest.c): a non-PnP KMDF driver that logs on load and unload and does
nothing else. It creates no device object and exposes no IOCTLs, so it grants no capability.
The "blocklist" is a *test copy*: Scent loads [`test-blocklist.jsonl`](test-blocklist.jsonl)
(a deliberately **fake** hash used by the fixtures) and your local `test-blocklist.local.jsonl`
(gitignored) holding the hash of your own build.

The repository contains source only. Daredevil never compiles or signs the driver for you.

## 1. Build (on a development machine with the WDK)

1. Install Visual Studio 2022 with *Desktop development with C++* and the
   [Windows Driver Kit](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk).
2. New project: **Kernel Mode Driver, Empty (KMDF)**, name `ddtest`. Add `src/ddtest.c`.
3. Configuration `Release`, platform `x64`. In *Driver Settings*, target Windows 10 or later. The
   driver is non-PnP and installed with `sc.exe`, so delete the generated `.inf` from the
   project (and turn off *Inf2Cat* if the build asks for it).
4. Build. The output is `x64\Release\ddtest.sys`.

## 2. Test-sign it with a lab-only certificate

On the build machine (PowerShell):

```powershell
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Daredevil Test Signing' `
    -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(1)
Export-Certificate -Cert $cert -FilePath .\DaredevilTestSigning.cer
signtool sign /fd SHA256 /s My /n "Daredevil Test Signing" .\x64\Release\ddtest.sys
```

The emulation refuses any driver not signed by a certificate whose subject is exactly
`CN=Daredevil Test Signing`. Keep the private key on the build machine; `*.pfx` and `*.cer`
are gitignored.

## 3. Prepare the lab VM (once)

Only on a Daredevil lab VM (`WIN11-LAB-01` / `WIN11-LAB-02`), after a Hyper-V checkpoint:

1. Turn Secure Boot off for the VM (on the Hyper-V host:
   `Set-VMFirmware -VMName WIN11-LAB-02 -EnableSecureBoot Off`). Test signing can't be enabled
   while Secure Boot is on.
2. In the VM, as administrator: `bcdedit /set testsigning on`, then reboot. The desktop shows a
   "Test Mode" watermark.
3. Import `DaredevilTestSigning.cer` into **Local Machine → Trusted Root Certification
   Authorities** and **Trusted Publishers**.
4. Copy `ddtest.sys` to `C:\Daredevil\ddtest\ddtest.sys`.
5. Register the build's hash as the test blocklist entry, in the repository checkout you run
   Kingpin from (Kingpin copies this folder to the VM on every run, so `emulate.ps1` finds it):

   ```powershell
   $sha = (Get-FileHash .\x64\Release\ddtest.sys -Algorithm SHA256).Hash.ToLower()
   '{"sha256":"' + $sha + '","name":"ddtest.sys","category":"test","source":"daredevil-test-blocklist","note":"lab build of ddtest.sys"}' |
       Set-Content .\lab\emulations\KP-KILL-DRIVER\test-blocklist.local.jsonl
   ```

   Then re-export the Sentinel watchlist (`uv run daredevil scent watchlist out/driver-intel.csv`)
   and upload it, so DD-007 in Sentinel knows the hash too.

To undo the preparation: `bcdedit /set testsigning off`, reboot, remove the certificate and turn
Secure Boot back on. Restoring the pre-lab checkpoint does all of it.

## 4. Run

Through Kingpin (guarded, audited, checkpointed):

```bash
uv run daredevil kingpin run KP-KILL-DRIVER --host WIN11-LAB-02
```

Or by hand on the VM: `.\emulate.ps1 -WhatIf`, then `.\emulate.ps1`, then `.\revert.ps1`.

`emulate.ps1` checks, before changing anything: marked lab host; test signing on (read-only
`bcdedit /enum`); signer `CN=Daredevil Test Signing`; SHA256 listed with `category: test` in
`test-blocklist.local.jsonl`; no existing `DaredevilTest` service. It then runs
`sc.exe create DaredevilTest type= kernel ...` and `sc.exe start DaredevilTest`.

Expected telemetry: System 7045 (service installed), Sysmon 6 (driver loaded, `Signature:
Daredevil Test Signing`), MDE `DeviceEvents` `DriverLoad`. Expected alert: DD-007.

`revert.ps1` stops (unloads) and deletes the service and verifies `sc.exe query` no longer finds
it. It leaves the driver file and test signing in place (lab prerequisites).

## To verify in the lab

- MDE reports `DriverLoad` with `SHA256` for a test-signed driver, and how MDE itself rates a
  test-signed driver load (it may raise its own alert, which is fine).
- Memory integrity (HVCI) on the lab VM accepts the test-signed build; if not, note whether
  turning it off for the lab is acceptable or the build needs changes.
- Sysmon 6 `Signature` / `SignatureStatus` values for the test certificate.
