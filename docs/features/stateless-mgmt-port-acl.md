# Stateless Management-Port ACLs

The `enable-stateless-mgmt-port-acl` feature gate provisions the per-node
management-port ACLs statelessly, removing the per-packet conntrack cost that
a stateful management-port ACL imposes on every IP packet crossing a node
switch — even when no NetworkPolicies exist.

## Enabling the gate

The gate is **off by default**. Enable it with:

- the command-line flag on the components that run a network controller
  (`--enable-stateless-mgmt-port-acl`), or
- the `[ovnkubernetesfeature]` section of the ovnkube configuration file
  (`enable-stateless-mgmt-port-acl = true`), or
- the deployment environment: `OVN_STATELESS_MGMT_PORT_ACL_ENABLE=true`
  (wired through `dist/images/ovnkube.sh`, the Helm charts' `global.
  enableStatelessMgmtPortACL` value, and `contrib/kind.sh
  --enable-stateless-mgmt-acl`).

## What changes

With the gate off, every node logical switch carries a stateful
`allow-related` management-port ACL (allow-from-node). A stateful ACL makes
OVN northd treat the whole switch as stateful: every IP packet on the switch
traverses conntrack (per-port zones) plus recirculated re-lookups, whether or
not it has anything to do with the management port.

With the gate on, the controller provisions:

1. the `allow-from-node` ACL with `allow-stateless` instead of
   `allow-related`; and
2. a **companion `allow-to-node` ACL** (`from-lport`, `ip.dst ==
   <management-port IP>`, `allow-stateless`) so pod-to-node replies — kubelet
   health probes, node access — remain permitted without conntrack.

The UDN isolation from-host ACL pair (`AllowHostPrimaryUDN` plus a tier-0
`AllowHostPrimaryUDNReply` companion) receives the same treatment, because
the tier-0 UDN deny would otherwise drop the replies before the node switch's
tier-2 companion applies.

**The companion is not optional.** Replacing `allow-related` with
`allow-stateless` alone silently drops pod-to-node replies: kubelet liveness
probes time out (`context deadline exceeded`) and probe-dependent workloads —
CoreDNS first — crash-loop cluster-wide within minutes. This was reproduced
on a live cluster and is the reason the two ACLs are always provisioned and
removed together.

## Semantics and trade-offs

- The companion ACL permits **all** pod-to-node traffic addressed to the
  management-port IP, not only replies to established flows. This is a
  deliberate, minimal widening scoped to the management port: conntrack
  implicitly permitted such replies under `allow-related`, and kubelet probes
  depend on them.
- Service VIP translation is unaffected: un-NAT for load-balanced replies
  happens in OVN's pre-LB/pre-stateful conntrack stage (`ct_lb_mark`), which
  runs before ACL evaluation and commits service flows independently of the
  ACL verb. Switches without service LoadBalancers carry no VIP traffic by
  definition.
- **Default-deny egress NetworkPolicies** that previously relied on
  conntrack-permitted pod-to-node replies must now explicitly allow the
  management port (for example `ipBlock` covering the node's
  `k8s.ovn.org/node-primary-ifaddr`).

## Limitations

- Switches that carry other stateful ACLs — hairpin allow ACLs (their return
  traffic is NAT'd through the masquerade IP and requires conntrack) or
  NetworkPolicy ACLs (statefulness is part of their semantics) — remain
  stateful while the gate is on. The gate only changes the management-port
  ACLs and the UDN from-host pair.
- On switches with service LoadBalancers, OVN northd's pre-LB conntrack hint
  still routes all IP packets through `ct_lb_mark`; the per-packet conntrack
  cost for those switches needs an OVN-level remedy and is not addressed by
  this gate.

## Rollback

Turn the gate off (or redeploy with the default). On the next
reconciliation, `addAllowACLFromNode` restores `allow-related` and removes
the companion `allow-to-node` ACL in the same transaction — a partial
failure leaves the existing pair intact. The UDN pair follows the same
pattern on its port group.

## Design notes

The management-port ACL has been `allow-related` since it was introduced
(2020) to allow node-to-pod traffic with implicit reply tracking. That verb
makes the whole node switch stateful as a side effect, which became a
per-packet tax for high-rate workloads (a single-threaded UDP sender
saturates its own CPU in softirq at ~150k pps while the pod reports a
fraction of its CPU limit). Following the verb-selection pattern of the
netpol gress ACLs (`gress_policy.go`), the gate selects the stateless verb
while an explicit companion preserves the reply path that conntrack used to
provide — turning an implicit, switch-wide statefulness into an explicit,
scoped pair of stateless rules. The companion ACLs carry their own
`NetpolNodeReply` / `UDNIsolation` db-object IDs (sampled under the
network-policy feature), so they are idempotently created, updated, and
garbage-collected like every other controller-owned ACL.
