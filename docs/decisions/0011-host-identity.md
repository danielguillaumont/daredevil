# 0011: Host identity resolution with time-bound IP claims

- Status: accepted
- Date: 2026-12-01

## Context

Echolocation (DD-001) compares the EDR with senses that name hosts differently: DNS and
firewall logs only see an IP address, Entra sign-ins carry an Entra device ID, the event log
uses `Computer`, MDE uses `DeviceName` / `DeviceId` (BUILD_PLAN §3.2). The Phase 1 live
source mapped IPs through an untimed inventory snapshot.

That breaks the flagship detection in a common case. A laptop leaves the VPN and goes to sleep;
its pool address is handed to another device minutes later. With a static map, that device's
DNS and firewall traffic is credited to the sleeping laptop, whose EDR is (correctly) silent.
The result is "EDR silent while network and DNS are active", which is DD-001 on a laptop
that is simply off.

## Decision

- `sources/hostmap.py` resolves any host key to a canonical `host_id` with a confidence:
  MDE DeviceId 1.0, Entra device ID and FQDN 0.95, short name 0.9, names not in inventory
  0.5. IPs are resolved from **time-stamped claims** (`DeviceNetworkInfo`, `Heartbeat`),
  never from a static map when claims exist:
  - one host claimed the IP within `ip_fresh_minutes` (30): 0.85;
  - one claim, older but within `ip_window_minutes` (120): 0.65;
  - several hosts claimed it inside the window (DHCP or VPN reuse): the latest claimant, 0.55;
  - no claim in the window: unattributed;
  - inventory only, no claims: 0.6.
- Rows below `hostmap.min_confidence` (0.5) are not attributed at all. Each `SenseReading`
  carries `mapping_confidence`, the lowest confidence among the rows it counts.
- Echolocation counts a sense as active only if `mapping_confidence >=
  echolocation.min_hostmap_confidence` (0.8, BUILD_PLAN §3.2). In practice: name- and
  ID-keyed senses always count, a freshly claimed IP counts, a stale or shared IP never does.
- Fixtures can include `identities.jsonl` and `observations.jsonl`, which go through the same
  `HostMap` code as live rows, so the VPN-reuse case is tested offline.
- DHCP server logs are not used yet. Most labs and many small estates don't ship them to
  Sentinel, and their table and schema vary by connector. This is listed as VERIFY.

## Consequences

- An IP-only sense can keep a blinded host "active" only while that IP's claim is fresh. A
  host that reports its IP less often than every 30 minutes loses that sense in Echolocation.
  That trades recall for precision; the cadence is a VERIFY-IN-LAB item.
- All thresholds live in `daredevil.example.yaml` under `hostmap:`.
