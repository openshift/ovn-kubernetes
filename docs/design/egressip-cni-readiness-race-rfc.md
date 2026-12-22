# RFC: EgressIP readiness vs CNI `ovn-installed` race

> **Status: RFC / draft — NOT a final fix**
>
> This document captures a customer-observed race for engineering discussion.
> It does **not** claim a complete solution and must **not** be treated as an
> accepted design until Networking / OVN-Kubernetes maintainers review and
> approve an approach. No production behavior change is intended by landing
> this RFC alone.

## Tracking

| Item | Reference |
| --- | --- |
| Jira | [OCPBUGS-161245](https://redhat.atlassian.net/browse/OCPBUGS-161245) |
| Support case | [07842281](https://access.redhat.com/support/cases/#/case/07842281) |
| Related (not duplicates) | OCPBUGS-99315, OCPBUGS-128629, FDP-3983 |

## Problem summary

On OpenShift 4.18 with primary-network EgressIP, newly created pods can send
outbound traffic using the **worker node IP** instead of the configured
EgressIP for a short window after container start.

Customer symptom: init containers that immediately contact an IP-allowlisted
external service receive `403` because the source IP is the node IP, not the
EgressIP. Observed intermittently (~8% on affected CronJobs) on a large
on-prem cluster. **Not reproduced in a Support lab** at filing time.

## Observed sequence (customer evidence)

Failing pod example `wxd7t` (pod IP `10.129.121.113`):

1. Tx1 commits Logical_Switch_Port + default worker SNAT.
2. Tx2 commits EgressIP `Logical_Router_Policy` (reroute) a few ms later in NBDB.
3. ovn-northd compiles Tx1 into OVS first; Tx2 lands in a later cycle.
4. CNI observes `ovn-installed=true` and returns success after Tx1 is active.
5. Init starts and sends outbound HTTPS while only node SNAT is present.
6. EgressIP reroute flow commits hundreds of ms later (example ~842 ms after
   `ovn-installed=true`), after the failed request.

Customer-side correlation: a substantial portion of EgressIP pod creations had
EgressIP flows committed after `ovn-installed=true` (delays up to ~861 ms),
amplified by large ovn-northd recompute load.

## Why existing trackers are related but different

- **OCPBUGS-99315** — ClusterIP/DNS path hits explicit drop after CNI ADD.
- **OCPBUGS-128629** — persistent duplicate/stale SNAT entries.
- **OCPBUGS-64855** — multi-EgressIP-on-one-node hang (closed).
- **FDP-3983** — northd router-policy recompute cost (latency amplifier).

## Code touchpoints (for discussion)

- CNI readiness today waits on OVS `external-ids:ovn-installed=true`
  (`waitForPodInterface` in `go-controller/pkg/cni`).
- That signal reflects port binding / local install progress, not necessarily
  that EgressIP `Logical_Router_Policy` (or equivalent SNAT path) is programmed
  for the new pod.
- Pod networking is intentionally two-phase / loosely coupled; see
  [Pod Creation Workflow](pod-creation-workflow.md) and
  [EgressIP Design](egressip.md).

## Options for engineering (not selected)

These are **discussion options only**. Prefer maintainer direction before any
implementation PR.

1. **Stronger readiness for EgressIP-selected pods**  
   Do not complete CNI ADD until the applicable EgressIP policy/SNAT path is
   present for that pod (or until a bounded wait expires with clear metrics).

2. **Atomic / ordered NBDB updates**  
   Ensure port + EgressIP policy programming cannot expose a window where
   default node SNAT is the only active egress path after CNI success.

3. **Datapath hold-down**  
   Drop or hold outbound traffic until EgressIP programming completes (similar
   in spirit to other “don’t leak before SNAT” work), with care for latency
   and non-EgressIP pods.

4. **Document as known limitation + app mitigation only**  
   If product accepts the race at scale; Support already uses delays/retries as
   interim customer guidance — that is not a platform fix.

## Non-goals of this RFC PR

- No claim that a chosen option is correct.
- No claim the customer case is fixed.
- No merge of behavior-changing code in this draft.
- Lab reproduction and performance impact assessment remain open.

## Ask for reviewers

1. Confirm whether this matches a known class of EgressIP/CNI races.
2. Indicate preferred direction among the options (or an alternate).
3. Advise whether follow-up should be upstream `ovn-kubernetes/ovn-kubernetes`,
   OpenShift carry, or both, and which release trains to target.

## Author note

Opened as a **draft PR** so Networking eng can review before any implementation.
Safe to close or reshape; nothing ships until an approved fix PR is merged.
