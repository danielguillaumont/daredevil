# 0002: Lab topology

- Status: accepted
- Date: 2026-12-01

## Context

Kingpin needs disposable Windows hosts that can be snapshotted and reverted. Identity telemetry
is richer with Defender for Identity, which needs a domain controller.

## Decision

Baseline lab: two Windows 11 Pro Hyper-V VMs, `WIN11-LAB-01` and `WIN11-LAB-02`, both onboarded
to an MDE P2 trial and a Sentinel workspace through the Azure Monitor Agent. `SRV22-LAB-DC`
(Windows Server 2022 domain controller) is optional; it enables Defender for Identity and the
`IdentityLogonEvents` table. Without it, the identity sense falls back to Entra ID `SigninLogs`.

## Consequences

- Synthetic fixtures model the same three hosts so the offline demo matches the lab.
- Lab-only gate items are tracked as `LAB-PENDING` in `BUILD_PLAN.md` until the lab exists.
