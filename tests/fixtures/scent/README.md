# Scent driver snapshot

`drivers.jsonl` is the driver intelligence DD-007 matches against: one header line, then one
driver per line (file SHA256, Authenticode SHA256, names, category, LOLDrivers ID, and whether
Microsoft's driver blocklist has the same Authenticode hash). **Hashes and names only: no driver
file was downloaded to build it.**

Refresh it with:

```bash
uv run daredevil scent update        # downloads the two metadata sources below, nothing else
```

## Sources and attribution

- **LOLDrivers**, https://www.loldrivers.io/ (`api/drivers.json`), by the LOLDrivers project
  contributors, licensed under the
  [Apache License 2.0](https://github.com/magicsword-io/LOLDrivers/blob/main/LICENSE). This
  snapshot is a derived, trimmed subset: only the fields listed above are kept.
- **Microsoft recommended driver block rules**, https://aka.ms/VulnerableDriverBlockList
  (`DriverPolicy_Enforced.xml`). Used only to tag LOLDrivers samples whose Authenticode SHA256 is
  on the list; the header records the policy version and its 11 file-name rules for reference.

The snapshot header records when it was fetched and how many entries each source contributed.
The Kingpin test hash is **not** in this file; it lives in
[`lab/emulations/KP-KILL-DRIVER/test-blocklist.jsonl`](../../../lab/emulations/KP-KILL-DRIVER/test-blocklist.jsonl)
and is clearly fake.
