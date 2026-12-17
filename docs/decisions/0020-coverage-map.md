# 0020: Coverage map: an inventory, rule health and an evidence layer (v8)

- Status: accepted
- Date: 2026-12-17

## Context

The [v1 review](../critique-v1.md) called the never-onboarded host "the biggest blind spot of
all": every detection compares a host with its own past, and a host with no EDR has none. Two
more blind spots hide the same way: a host-local sense that was never collected on one host,
and a rule whose table stopped arriving (it never fires and never errors). None of them shows up
as a finding, because each is the absence of the data a finding would need.

## Decisions

1. **An inventory is the only way to see what isn't there.** `coverage.inventory` takes a CSV
   with a host column or an Entra device export. No agent, no CMDB integration: an export is
   enough, and the loader takes the common column names. Offline fixtures may ship an
   `inventory.csv`.
2. **DD-030 Never-heard host** fires for an inventory host the EDR never reported over the
   whole history read (28 days plus the hunt) that another sense saw in at least two windows.
   An inventory host nothing sees is a stale row, reported by `coverage`, not alerted on.
   Severity medium: usually an onboarding gap, sometimes an offboarded sensor.
3. **`daredevil coverage`**: per host and sense, events and last seen, graded `never_seen`,
   `no_edr`, `partial`, `covered`; plus rule health and a plain list of blind spots.
   `--strict` exits 1 when there are any, for scheduled checks.
4. **Rule health from the KQL itself.** Table names are read from each detection's queries
   (comments stripped, known tables only), and each table's last row comes from one
   `union isfuzzy=true` query. Dead when none of a rule's tables has data, degraded when some
   are missing or stale: rules that union MDE, Sysmon and 4688 keep working on one of them.
5. **The ATT&CK layer only repeats the scorecards.** Scores are evidence tiers (written,
   simulated, recorded, lab) read from the committed scorecards, so the layer cannot claim
   more than they do. It is committed and checked in CI.

## Consequences

- Gate: `coverage_gaps` (an unmanaged host, a retired inventory row, a host without Sysmon,
  SecurityEvent never collected) is reported in full, and DD-030 fires on the unmanaged host
  (`tests/unit/test_coverage_v8.py`).
- Offline table freshness is approximated from sense and channel counts; the live source asks
  the workspace.
- The coverage report is a map of blind spots: threat model T12.
- LIVE-PENDING: the `DaredevilInventory` watchlist, and `SigninLogs`/`IdentityLogonEvents`
  device names matching inventory short names.
