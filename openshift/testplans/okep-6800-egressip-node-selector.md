<!--
SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
SPDX-License-Identifier: Apache-2.0
-->

# Test Plan: OKEP-6800 EgressIP Node Selector (`egressNodeSelector`)

> Template note. First document under `openshift/testplans/`. Copy as the
> skeleton for future plans; keep the section order: *Metadata → Introduction →
> Unit Tests → E2E Tests → Cross-Feature Tests → Scale Testing*.

## 1. Metadata

| Field | Value |
|-------|-------|
| Feature | EgressIP `egressNodeSelector` + health-check scoping |
| Epic | [CORENET-7425](https://redhat.atlassian.net/browse/CORENET-7425) |
| OKEP | [okep-6800-egressip-node-selector](../../docs/okeps/okep-6800-egressip-node-selector.md) |
| Upstream PRs | [ovn-kubernetes/ovn-kubernetes#6903](https://github.com/ovn-kubernetes/ovn-kubernetes/pull/6903): controller implementation (cluster-manager assignment, event handlers, reachability loop) + unit tests<br>[ovn-kubernetes/ovn-kubernetes#6921](https://github.com/ovn-kubernetes/ovn-kubernetes/pull/6921): `egressNodeSelector` CRD/API (schema + defaulting) + CRD integration tests |
| Downstream feature gate | [openshift/api#3032](https://github.com/openshift/api/pull/3032) |
| Downstream PRs | [openshift/ovn-kubernetes#3676](https://github.com/openshift/ovn-kubernetes/pull/3676): downstream merge that landed the egressNodeSelector feature (controller, unit/integration tests, and e2e specs); the downstream counterpart of upstream #6903<br>[openshift/ovn-kubernetes#3691](https://github.com/openshift/ovn-kubernetes/pull/3691): enable those e2e specs in OTE, gated behind `EgressIPNodeSelector`<br>[openshift/cluster-network-operator#3235](https://github.com/openshift/cluster-network-operator/pull/3235): gate the EgressIP node selector schema for TechPreview |
| Component impacted | `ovnkube-cluster-manager` only (`egressIPClusterController`), control plane |
| Data plane impact | None (selector affects assignment, not the datapath) |

## 2. Introduction

`egressNodeSelector` lets an EgressIP object restrict which nodes its IPs may be
assigned to. Omitting the field defaults to the legacy
`k8s.ovn.org/egress-assignable` label selector, so existing behavior is preserved.
A custom selector (`matchLabels` and/or `matchExpressions`) narrows the eligible
node pool to an arbitrary label scheme: zone, tenant, compliance domain, etc.

The feature is a control-plane only change: it changes which nodes
`ovnkube-cluster-manager` considers for assignment and which nodes it health-checks.
The datapath (SNAT, routing, marks) is unchanged, so the feature behaves identically
across the default cluster network and User Defined Networks (including BGP and
dynamic UDNs).

Three code paths became selector-aware: the assignment path, the node/EIP
event handlers, and the periodic reachability (health-check) loop. Only the
last is a scale concern (§5).

## 3. Unit Tests

Everything in this section runs in the downstream `unit` CI lane
(`pull-ci-openshift-ovn-kubernetes-main-unit`), which executes `make test` for
`go-controller` and `openshift`, then `make test-crd` for the CRD integration suite.

### 3.1 Controller reconcile tests

File: `go-controller/pkg/clustermanager/egressip_controller_test.go`, suite
`OVN cluster-manager EgressIP Operations` → `Context("Egress Node Selector Operations")`.
These are Ginkgo controller tests: they run against fake clients and real informers,
create `EgressIP` CRs and `Node` objects, and drive the full reconcile loop (status and
events). They are integration-style but execute within the Go unit-test target, so they
live here rather than in a separate integration tier.

| Sub-context | Representative `It` blocks | OKEP requirement |
|-------------|---------------------------|------------------|
| node events | assign/no-assign on add; rebalance + go-pending on delete; assign pending on new matching node without moving assigned; unassign on label removal; two-IP spread + toggle | subset match, label add/remove reassignment |
| EgressIP events | clear allocations on EIP delete; move on selector change; unassign when selector matches nothing | selector-update reassignment |
| ordering / readiness / restart | node added after EIP; EIP created after nodes; labels change to match / stop matching; NotReady→Ready; stale status moved on restart | ordering & restart robustness |
| corner cases | empty selector matches all; no match → pending; unrelated label change → no churn; selector update still matches → no churn; node shifts between pools; invalid selector skipped, valid ones assigned; warning event emitted on the EgressIP for an invalid selector | default behavior, no-churn, invalid-selector handling & event |
| selector / EgressIP subnet incompatibility | selector matches only node-A (subnet 10.0.1.0/24) but the EgressIP (10.0.2.5) is hostable only by the unselected node-B (subnet 10.0.2.0/24) → pending, `NoMatchingNodeFound` ("which can host"); widen the selector to include node-B → assigns to node-B | selector + EgressIP must be subnet-compatible (multi-subnet clusters) |
| matchExpressions | In / NotIn / Exists / DoesNotExist; matchLabels+matchExpressions spread | `matchExpressions` support |
| health-check scoping | only probe nodes matching ≥1 EIP selector; start probing after a matching EIP is added; stop after the last matching EIP is deleted; overlapping selectors; CloudPrivateIPConfig only for matching node; secondary-host-network + selector intersection | health-check membership reconciliation, cloud + multi-NIC interaction |

Run:
```bash
cd go-controller/
make test WHAT=pkg/clustermanager GINKGO_FOCUS="Egress Node Selector Operations"
```

### 3.2 CRD integration tests (apiserver schema defaulting / validation)

File: `test/crd-integration/egressip_test.go`, suite `Describe("EgressIP CRD")`. Added
upstream in [ovn-kubernetes/ovn-kubernetes#6921](https://github.com/ovn-kubernetes/ovn-kubernetes/pull/6921)
(the `egressNodeSelector` API PR). Unlike §3.1, these exercise the real apiserver CRD
schema (OpenAPI defaulting and validation) for `spec.egressNodeSelector` with no
controller involved: a CR is created or updated through the client and the stored object
is asserted. It is a separate Go module (`test/crd-integration/go.mod`), but it still
runs in the downstream `unit` lane, which does `go mod vendor` then `make test-crd` after
the controller tests above.

| Context | Representative `It` blocks | What it validates |
|---------|---------------------------|-------------------|
| defaulting | omitted selector → apiserver injects the `k8s.ovn.org/egress-assignable` Exists default; explicit custom selector preserved; explicit empty `{}` preserved (matches all nodes) | CRD default + custom/empty passthrough |
| updates | selector unset (nil) on update → default re-applied; explicit empty `{}` preserved on update; default → custom switch on update | defaulting/validation on update |

Run:
```bash
cd test/
make test-crd
```

## 4. E2E Tests

### 4.1 Upstream

File: `test/e2e/egressip.go`, inside the existing `DescribeTableSubtree` that fans
out across network types (CDN / UDN / Dynamic-UDN).

| `It` block | Validates | Network types |
|------------|-----------|---------------|
| `[Primary EgressIP] egressNodeSelector lifecycle` | 12-step lifecycle: node-first & EIP-first ordering; label add/remove → pending/reassign; selector update (pool round-trip + pool→hostname type change); EIP delete → node-IP fallback; anti-churn on unrelated label/selector changes; multi-IP active-active→active-passive; concurrent label+selector churn converges without duplication | CDN/UDN/D-UDN |
| `[Primary EgressIP] egressNodeSelector backward compatibility: legacy egress-assignable label` | omitted selector → CRD default (`egress-assignable: Exists`); healthcheck down/up → pending/reassign; label remove/restore → pending/reassign; EIP delete → node-IP fallback | CDN/UDN/D-UDN |
| `[Primary EgressIP] egressNodeSelector mixed fleet: legacy and custom selectors coexist` | legacy + custom selectors partition without cross-contamination; per-pod traffic isolation; add pool label → new eligibility without churning existing; egress-assignable remove/restore → pending/reassign; migrate legacy→custom selector moves the EIP | CDN/UDN/D-UDN |
| `[Primary EgressIP] egressNodeSelector multiple label ops in a single patch move the EgressIP` | atomic multi-label patch convergence, no dup/loss | CDN/UDN/D-UDN |
| `[Primary EgressIP] egressNodeSelector scopes health-check probes to matching nodes` | probes hit only matching nodes | CDN |
| `[Multi-NIC EgressIP] egressNodeSelector restricts assignment to labeled node` | selector + secondary host network intersection | CDN |

Tests 1–4 run on CDN/UDN/D-UDN. Tests 5 and 6 are CDN-only via the
`isUserDefinedNetwork` guard: test 5 because health-check probing is network-type
agnostic (CDN coverage suffices), test 6 because secondary-host EgressIP is
unsupported on UDNs.

Run (Kind):
```bash
cd test/
make -C e2e WHAT=egressip GINKGO_FOCUS="egressNodeSelector"
```

### 4.2 Downstream (OpenShift / OTE)

The same upstream `test/e2e` specs run downstream via the openshift-tests-extension
(OTE) binary built from `openshift/`. Downstream-specific notes:

- Feature gate: the EgressIP node selector API is gated behind the
  `EgressIPNodeSelector` feature gate added in
  [openshift/api#3032](https://github.com/openshift/api/pull/3032). Downstream we
  need to tag these specs with `[FeatureGate:EgressIPNodeSelector]` so the origin
  test selector runs them only where the gate is enabled (i.e. TechPreview clusters
  until the gate graduates to Default). The schema itself is gated for TechPreview by
  [openshift/cluster-network-operator#3235](https://github.com/openshift/cluster-network-operator/pull/3235).
  The spec tagging and OTE registration is done in
  [openshift/ovn-kubernetes#3691](https://github.com/openshift/ovn-kubernetes/pull/3691)
  (the feature itself, including these specs, landed downstream via the merge
  [openshift/ovn-kubernetes#3676](https://github.com/openshift/ovn-kubernetes/pull/3676)):
  it registers the 6 specs × 5 network-type variants in `openshift/test/tests.go` and
  attaches both the `FeatureGate:EgressIPNodeSelector` label and the matching
  environment selector (`featureGates.exists(fg, fg=="EgressIPNodeSelector")`) so they
  run only on TechPreview/DevPreview lanes. While the feature is TechPreview (pre-GA)
  these gated specs run on the four existing TechPreview core-networking serial OTE lanes:
  - `pull-ci-openshift-ovn-kubernetes-main-e2e-aws-core-networking-serial-ote-techpreview`
  - `pull-ci-openshift-ovn-kubernetes-main-e2e-azure-core-networking-serial-ote-techpreview`
  - `pull-ci-openshift-ovn-kubernetes-main-e2e-gcp-core-networking-serial-ote-techpreview`
  - `pull-ci-openshift-ovn-kubernetes-main-e2e-metal-ipi-corenet-dualstack-serial-ote-techpreview`
- CI lanes (post-GA): these are `[Feature:EgressIP]` and `[Serial]` specs
  (`openshift/test/annotate/rules.go`), so they run in the core-networking serial
  OTE lanes. The serial variant is required because EgressIP tests mutate node
  labels / readiness and must not run in parallel. They are not part of the
  parallel conformance suite. These lanes run the specs unconditionally only once
  the gate is Default (post-GA); before then the gated specs execute via the
  TechPreview core-networking serial OTE lanes above. We plan to run the downstream tests in these lanes
  (across cloud providers and bare-metal dual-stack):
  - `pull-ci-openshift-ovn-kubernetes-main-e2e-aws-core-networking-serial-ote`
  - `pull-ci-openshift-ovn-kubernetes-main-e2e-azure-core-networking-serial-ote`
  - `pull-ci-openshift-ovn-kubernetes-main-e2e-gcp-core-networking-serial-ote`
  - `pull-ci-openshift-ovn-kubernetes-main-e2e-metal-ipi-core-networking-dualstack-serial-ote`
- Per-lane coverage by IP family: these specs fan out across CDN and UDN (L2/L3) and
  both IP families. The shared EgressIP e2e `BeforeEach` (`filterSupportedNetworkConfig`
  + `isNetworkSupported` in `test/e2e/egressip.go`) auto-skips any variant whose IP
  family the cluster lacks, with reason `UDN network must have subnet specified` (no
  manual skip needed). So the IPv6 UDN variants run only on the dual-stack lane
  (metal-ipi) and auto-skip on the single-stack IPv4 cloud lanes. On aws and azure the
  IPv4 UDN and CDN variants run (9 egressNodeSelector specs pass each); gcp ran only the
  CDN variants (3 pass), because the UDN fan-out is not exercised on that lane (network
  segmentation not enabled).
- NOTE on the gRPC health-check specs: the CDN `scopes health-check probes to matching
  nodes` spec and the backward-compatibility iptables steps skip with `health-check port
  not configured for gRPC mode`. They gate on the `OVN_EGRESSIP_HEALTHCHECK_PORT` env var
  on the `ovnkube-node` DaemonSet, which is not present on the OTE clusters, so they skip.
  (This is the spec's detection mechanism; the actual port is still configured by CNO, see
  §6.1.1.) These specs toggle that env var to exercise up/down behavior, which triggers a
  rolling restart of ovnkube-node that cascades into multus pod CrashLoopBackOff; for that
  reason the pre-existing gRPC-health-check EgressIP E2Es were removed from the OTE list in
  [openshift/ovn-kubernetes#3227](https://github.com/openshift/ovn-kubernetes/pull/3227)
  (commit `13221fff`). Re-enabling them is tracked by
  [CORENET-7675](https://redhat.atlassian.net/browse/CORENET-7675).
  ```bash
  make -C openshift update   # refreshes zz_generated.annotations.go / tests.go
  ```
  Confirm the new `egressNodeSelector` specs appear with the expected
  `[Feature:EgressIP][FeatureGate:EgressIPNodeSelector][Serial][Suite:...]`
  annotations.
- Periodics & graduation: beyond per-PR presubmits, we will hook these specs
  into periodic jobs so they run continuously against nightlies (not just on PRs
  touching this area). The goal is to add TechPreview periodics for all four serial
  OTE jobs listed above (aws, azure, gcp, and metal-ipi dualstack), so the gated specs
  run nightly on every platform. Once they pass at a sufficient rate there, we hook them
  into the GA periodics (the post-GA core-networking serial OTE lanes above).
  With those periodics wired into the component-readiness signal, we graduate the
  feature, promoting the `EgressIPNodeSelector` gate from TechPreview to Default (and
  the specs move from gated to unconditional conformance accordingly).

## 5. Cross-Feature Tests

These confirm the selector composes with adjacent EgressIP features. The selector
is IP-family- and network-type-agnostic (it only affects control-plane node
choice), so these are regression guards rather than new datapath logic.

| Interaction | What to verify | Notes |
|-------------|----------------|-------|
| Dual-stack / IPv6 | selector filtering works for IPv4-only, IPv6-only, and dual-stack EgressIP assignments; correct source IP on egress | exercised on `e2e-metal-ipi-core-networking-dualstack-serial-ote` (§4.2), which gives IPv4/IPv6/dual-stack datapath coverage; unit tests already parametrize the families |
| UDN (User Defined Networks) | EgressIP with `egressNodeSelector` works for pods on a UDN | run on `e2e-aws-core-networking-serial-ote` and `e2e-azure-core-networking-serial-ote` (IPv4 UDN) and `e2e-metal-ipi-core-networking-dualstack-serial-ote` (IPv4+IPv6 UDN); gcp runs CDN only (network segmentation not enabled), so it does not exercise UDN |
| Multi-NIC (secondary host network) | assignment only to a node satisfying both the selector and the secondary-host-network constraint | baremetal only: run on `e2e-metal-ipi-core-networking-dualstack-serial-ote`. Secondary-host-network (Multi-NIC) EgressIP is not supported on cloud yet, so the spec is gated off the AWS/Azure/GCP lanes; its UDN variants skip (`secondary-host-eip is unsupported for UDNs`) |
| Cloud (CloudPrivateIPConfig) | `CloudPrivateIPConfig` created only for the selector-matched node | cloud only: run on `e2e-aws-core-networking-serial-ote`, `e2e-azure-core-networking-serial-ote`, `e2e-gcp-core-networking-serial-ote`. `CloudPrivateIPConfig` does not exist on baremetal, so this does not apply on metal-ipi |

Dynamic UDN is not supported on OpenShift, so the Dynamic-UDN interaction does
not need downstream coverage (the upstream `DescribeTableSubtree` D-UDN fan-out in
§4.1 covers it where it is supported).

The matrix is otherwise exercised by the §4.1 `DescribeTableSubtree` fan-out (all network
types, upstream) and the §4.2 lanes: dual-stack on metal-ipi, cloud CDN on AWS/Azure/GCP,
and UDN on AWS/Azure (IPv4) plus metal-ipi (IPv4+IPv6). GCP does not exercise UDN (CDN
only).

## 6. Scale Testing

### 6.1 Health check

#### 6.1.1 What the health check does

`ovnkube-cluster-manager` (the EgressIP leader) periodically probes every egress
candidate node to decide whether it is reachable and therefore usable for
assignment. On OpenShift the probe is always a gRPC health check served by
`ovnkube-node` on each node's management-port IP: the Cluster Network Operator
renders `egressip-node-healthcheck-port` unconditionally (it defaults
`OVN_EGRESSIP_HEALTHCHECK_PORT` to 9107 when unset; see
`pkg/network/ovn_kubernetes.go` and `bindata/.../004-config.yaml` in
openshift/cluster-network-operator). Upstream ovn-kubernetes additionally supports a
legacy mode when the port is `0` (a plain TCP dial to port 9 (discard) via
`isReachableLegacy`), but OpenShift never sets `0`, so that path is not exercised
downstream.

```
 ovnkube-cluster-manager (leader)                    ovnkube-node  (every candidate node)
 ┌──────────────────────────────────────┐             ┌─────────────────────────────────────┐
 │ egressIPClusterController            │             │ EgressIPHealthServer                │
 │                                      │             │  gRPC server bound on               │
 │ checkEgressNodesReachability()       │             │  <nodeMgmtIP>:<healthCheckPort>     │
 │   time.Ticker, every 5s              │             │  (grpc_health_v1.Health)            │
 │        │                             │   gRPC      │                                     │
 │        ▼                             │  Health.    │  Check(service="Service_Egress_IP") │
 │ checkEgressNodesReachabilityIterate()│  Check ───▶│      → SERVING                      │
 │        │                             │ (TLS opt.)  │                                     │
 │        ▼                             │ ◀──────────│                                     │
 │ isReachableViaGRPC()                 │  SERVING    └─────────────────────────────────────┘
 │   EgressIPHealthClient.Connect/Probe │
 └──────────────────────────────────────┘
```

Key parameters (OVNKubernetesFeature config):

| Setting | Flag | Default | Meaning |
|---------|------|---------|---------|
| Health-check port | `egressip-node-healthcheck-port` | 9107 on OpenShift (CNO; `0` is the upstream default) | gRPC port on the node's mgmt IP. `0` ⇒ upstream-only legacy mode (TCP dial to port 9 / discard); OpenShift always sets 9107, so gRPC is always used downstream |
| Reachability timeout | `egressip-reachability-total-timeout` | `1` (second) | per-poll dial/probe budget. `0` disables reachability checks entirely |
| Probe interval | *(constant)* | `5s` (`egressIPReachabilityCheckInterval`) | timer period of the loop |
| TLS | `EgressIPHealthCheckTLS` (cert/key, CA, CN) | insecure if unset | optional mTLS on the gRPC channel |

Flow per poll ([`checkEgressNodesReachabilityIterate`](https://github.com/openshift/ovn-kubernetes/blob/02ec4914c4c40ad428001d5fa363da97c3146d32/go-controller/pkg/clustermanager/egressip_controller.go#L755)): for each candidate
node the client either `Connect`s (first time) or sends a `Probe`
(`grpc_health_v1.Health.Check` with service `Service_Egress_IP`, expecting
`SERVING`). A node that was reachable and fails is removed from assignment; a node
that becomes reachable is re-added.

#### 6.1.2 What behaviour changed (and why it's a scale question)

For scale, the only behaviour that matters is this periodic health-check loop,
because it runs unconditionally on a timer every 5 seconds in cluster-manager. In the
legacy loop (before this feature) its cost was a function of node count only. The
`egressNodeSelector` feature is what makes
it also a function of EgressIP count: each tick the loop now matches every node
against every EgressIP's selector. That `node-count × EgressIP-count` matching term
is what makes this a scale question, and it comes from the node selector.

The selector compilation is cached, not redone per tick. Each EgressIP's
`metav1.LabelSelectorAsSelector()` is compiled once, when the object is added or
changed, and stored in a controller-level cache
(`egressIPNodeSelectors map[string]labels.Selector`, guarded by an `RWMutex`):

- `reconcileEgressIP` calls `setEgressIPNodeSelector` / `deleteEgressIPNodeSelector`
  on every EgressIP add/update/delete, and `initEgressNodeReachability` prepopulates
  the cache before the reachability goroutine's first tick.
- The loop (`checkEgressNodesReachabilityIterate`) calls
  `getEgressIPNodeSelectors()`, which returns a snapshot `MultiSelector`
  (`[]labels.Selector` with OR-match semantics) of the already-compiled selectors.
  No EgressIP `List` and no `LabelSelectorAsSelector()` happen per poll.

So the per-tick cost the feature adds is just the match: `selectors.Matches(node.labels)`
per node → O(nodes × EIPs) `selector.Matches()` against pre-compiled selectors,
plus an O(EIPs) copy of selector pointers into the snapshot slice. The compile cost
is amortized over EgressIP events, not paid on the 5 s timer.

The legacy loop did neither match nor compile; it only checked per-node readiness and
assignability, then probed. (Related caching change: the node's
`isReachable` is now a three-state `*bool` (`nil` = unknown / not a current
health-check candidate, `true`/`false` = last probe result), so unselected nodes are
dropped from the probe set and their cached result cleared.)

#### 6.1.3 Measuring it with a Go benchmark

A [Go benchmark](https://pkg.go.dev/testing#hdr-Benchmarks) (`go test -bench`) times
`checkEgressNodesReachabilityIterate` with the gRPC probe faked, so `ns/op` is pure CPU:
the `O(nodes × EIPs)` selector-match cost the feature adds. `-benchmem` adds `B/op` and
`allocs/op`. The probe dominates on a real cluster and is unchanged by the feature, so
faking it isolates the added work.

The benchmark is a single `BenchmarkCheckEgressNodesReachabilityIterate` in
`go-controller/pkg/clustermanager/egressip_controller_bench_test.go`, carried in
[openshift/ovn-kubernetes#3693](https://github.com/openshift/ovn-kubernetes/pull/3693)
on a fresh branch off `main` (the merged implementation). It sweeps nodes {50, 120, 250} × EIPs
{0, 10, 50, 100, 250} × selector {custom, default}. The `EIPs = 0` rows are the
baseline: with no selectors cached, no node matches, so the loop probes nothing and does
no selector work.

Node model: `total nodes` is the whole cluster; all nodes are host-cidrs ready. The
first `min(total nodes, 50)` are `eligible nodes`, labeled `egress-assignable=""` and
`egress-pool=pool-0`; the rest carry no labels. An eligible node is probed only when some
EIP selector matches it (so at `EIPs = 0`, none are).

Selector variants:
- default: every EIP uses the legacy `egress-assignable` selector. Labeled (eligible)
  nodes match the first selector and short-circuit; unlabeled nodes match none and scan
  the full snapshot, so once non-matching nodes exist (120/250-node cases) default also
  carries the O(non-matching nodes × EIPs) term.
- custom: EIP i selects `egress-pool=pool-i`, so only eip-0 matches the eligible nodes
  and every other node scans selectors before failing. This is the O(nodes × EIPs) worst
  case.

Run it:
```bash
cd go-controller/
go test ./pkg/clustermanager/ -run=NONE \
  -bench=BenchmarkCheckEgressNodesReachabilityIterate -benchmem -benchtime=100x -count=6
```

Results (one run, 11th Gen Intel i7-11850H @ 2.50 GHz, `-benchtime=100x -count=6`,
benchstat median per poll; absolute µs are hardware-dependent). Each
value is the median time for one health-check poll in microseconds (µs = 10⁻⁶ s;
1000 µs = 1 ms); `allocs/op` is identical for both selector variants:

| total nodes | EIPs | custom µs | default µs | allocs/op |
|------:|-----:|----------:|-----------:|----------:|
| 50  | 0   | 1.2   | 1.1   | 0   |
| 50  | 10  | 33.0  | 24.6  | 251 |
| 50  | 50  | 52.0  | 25.0  | 251 |
| 50  | 100 | 72.1  | 26.6  | 251 |
| 50  | 250 | 131.2 | 30.4  | 251 |
| 120 | 0   | 2.6   | 2.5   | 0   |
| 120 | 10  | 39.8  | 33.8  | 251 |
| 120 | 50  | 84.1  | 55.6  | 251 |
| 120 | 100 | 128.3 | 82.2  | 251 |
| 120 | 250 | 266.2 | 166.3 | 251 |
| 250 | 0   | 5.1   | 5.4   | 0   |
| 250 | 10  | 49.3  | 48.6  | 251 |
| 250 | 50  | 127.4 | 116.2 | 251 |
| 250 | 100 | 224.4 | 199.6 | 251 |
| 250 | 250 | 513.1 | 541.7 | 251 |

Reading the sweep:
- Baseline (`EIPs = 0`): 1–5 µs and 0 allocations. No selectors are cached, so nothing
  matches and nothing is probed; the cost is just walking the node cache.
- default: eligible nodes short-circuit on the first selector, so the 50-node rows (all
  eligible, none non-matching) stay flat across EIP count (~25–30 µs); at 120/250 nodes
  the unlabeled non-matching nodes scan the full snapshot, adding the same
  O(non-matching × EIPs) term as custom, so those rows grow.
- custom is the worst case: nodes scan the cached selectors, so cost grows with
  `nodes × EIPs`. Even the largest point (250 nodes × 250 EIPs) is ~0.5 ms per poll
  against the 5 s interval.
- custom and default converge as node count grows (custom is 4.3× default at 50 nodes,
  ~1× at 250): the only real difference is the 50 labeled nodes (default short-circuits
  on the first selector, custom scans ~half the snapshot), and at high node counts the
  unlabeled nodes, which scan all selectors in both variants, dominate and swamp that
  difference. The 250/250 custom-below-default reading is within run noise (that default
  cell's 95% CI was ±31%); the mechanism still has default ≤ custom.
- allocs/op is 251/poll for any nonzero EIP count (0 at EIPs = 0) and does not vary with
  node count: there is no per-poll `List` deep-copy. B/op does grow with EIP count
  (≈13.5 KiB at 10 EIPs to ≈17.3 KiB at 250), from the O(EIPs) selector snapshot slice,
  and does not vary with node count. Laptop variance is high, so treat the µs as
  approximate.

`-count=6` runs each scenario 6 times; pipe the output to
[`benchstat`](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat) (e.g. `... -count=6 |
tee out.txt && benchstat out.txt`) to collapse the repeats into a per-scenario median and
95% confidence interval.

> NOTE: No CI lane runs benchmarks (Go runs `Benchmark*` only under `go test -bench`,
> which no lane invokes), so these numbers are produced by running the benchmark locally
> on a fresh branch off `main`. A full benchmark CI lane (stored baselines, automated
> before/after comparison on stable hardware, to catch regressions) is out of scope
> here: it needs a separate effort and community discussion, and is a goal for the
> future. On its own this benchmark is a one-time analysis and an on-demand harness, not
> a regression guard.

#### 6.1.3.1 Feature-benchmark harness

The harness lives in [openshift/ovn-kubernetes#3693](https://github.com/openshift/ovn-kubernetes/pull/3693).
`newBenchController` prepopulates the selector cache (`egressIPNodeSelectors`) the way
`reconcileEgressIP` / `initEgressNodeReachability` do, so the measured loop does only the
per-tick match against pre-compiled selectors, with no `List` and no compile. The candidate
gate is `isHostCIDRsReady` and reachability is the three-state `isReachable *bool`, matching
the merged `egressNode`. The `BenchmarkCheckEgressNodesReachabilityIterate` driver loops it
over the sweep; see the PR for the code.

#### 6.1.4 Why the benchmark is enough: no elaborate perf/scale run needed

The added code is pure, in-memory control-plane CPU. On a real cluster the loop's
wall-clock is dominated by the reachability probe to each node (a gRPC round-trip over the
underlay network), not by the selector match, which is well under a millisecond of CPU for
the whole 120 nodes × 250 EIPs sweep. The per-probe cost is unchanged by this feature; the
feature only changes which nodes are probed: the default selector probes the same set as
before, and a custom selector probes whatever host-cidrs-ready nodes match it, which may be
a larger or smaller set than the legacy `egress-assignable` nodes.

That means a large-scale cluster run cannot usefully measure this change: the signal
we care about is buried under the underlay probe time and its variance. A 120-node
cluster run would require significant cluster resources and a perf-team intake to
produce a before/after number that is within measurement noise. The benchmark removes
the probe from the measurement.

#### 6.1.5 No extra instrumentation needed

No `klog` timing, metrics wiring, or cluster is needed: `go test -bench` reports `ns/op`
directly and the `benchstat` output is the artifact. Log-based timing would only be
needed to measure on a live cluster, where the call can't be invoked directly.
