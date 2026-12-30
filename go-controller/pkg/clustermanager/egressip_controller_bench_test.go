// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package clustermanager

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/utils/ptr"
)

// BenchmarkCheckEgressNodesReachabilityIterate measures the per-tick CPU cost of the
// cluster-manager EgressIP health-check loop (checkEgressNodesReachabilityIterate),
// which runs every egressIPReachabilityCheckInterval (5s) in production.
//
// It runs against the merged egressNodeSelector implementation: compiled selectors are
// cached on the controller (egressIPNodeSelectors), so the loop does no per-poll List
// and no per-poll LabelSelectorAsSelector; its added cost is the O(nodes x EIPs) match
// of cached selectors against node labels. The gRPC probe is faked
// (fakeEgressIPHealthClient returns instantly), so ns/op is the loop's pure CPU cost.
//
// The EIPs=0 rows are the internal baseline: with no EgressIP selectors cached, no node
// matches, so the loop probes nothing and does no selector work.
//
//	go test ./pkg/clustermanager/ -run=NONE \
//	  -bench=BenchmarkCheckEgressNodesReachabilityIterate -benchmem -benchtime=100x -count=6
func BenchmarkCheckEgressNodesReachabilityIterate(b *testing.B) {
	for _, useDefault := range []bool{false, true} {
		selKind := "custom"
		if useDefault {
			selKind = "default"
		}
		for _, nodes := range []int{50, 120, 250} {
			for _, eips := range []int{0, 10, 50, 100, 250} {
				b.Run(fmt.Sprintf("sel=%s/nodes=%d/eips=%d", selKind, nodes, eips), func(b *testing.B) {
					eIPC := newBenchController(b, nodes, eips, useDefault)
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						checkEgressNodesReachabilityIterate(eIPC)
					}
				})
			}
		}
	}
}

const egressAssignableLabel = "k8s.ovn.org/egress-assignable"

// newBenchController builds a minimal egressIPClusterController wired for the
// health-check loop only, matching the merged implementation: the compiled-selector
// cache (egressIPNodeSelectors) is prepopulated exactly as reconcileEgressIP /
// initEgressNodeReachability would, so the measured loop does only the per-tick match
// against pre-compiled selectors. No fake EIPClient / clientset List is needed.
//
// The first min(numNodes, 50) nodes are egress candidates (host-cidrs ready, labeled
// egress-assignable and egress-pool=pool-0); the rest carry no labels and exercise the
// worst-case "evaluate every selector then Disconnect" path. Health probes are faked and
// every node starts reachable, so no reachability transition (deleteEgressNode / retry
// path) is triggered.
func newBenchController(b *testing.B, numNodes, numEIPs int, useDefaultSelector bool) *egressIPClusterController {
	b.Helper()

	// Route health checks through the in-package fakes (egressip_controller_test.go).
	hccAllocator = &fakeEgressIPHealthClientAllocator{}
	dialer = fakeEgressIPDialer{}

	const maxEgressNodes = 50
	numEgressNodes := min(numNodes, maxEgressNodes)

	eIPC := &egressIPClusterController{
		nodeAllocator:               nodeAllocator{&sync.Mutex{}, make(map[string]*egressNode, numNodes)},
		egressIPTotalTimeout:        1,
		egressIPNodeHealthCheckPort: 9107, // non-zero => gRPC path => fake health client
		reachabilityCheckInterval:   time.Hour,
		egressIPNodeSelectors:       make(map[string]labels.Selector, numEIPs),
	}

	// Prepopulate the compiled-selector cache. In production this is filled once per
	// EgressIP event and at startup, never per poll.
	for i := 0; i < numEIPs; i++ {
		spec := DefaultEgressNodeSelector // default: every EIP matches the legacy label
		if !useDefaultSelector {
			// custom worst case: EIP i selects its own pool; only eip-0 matches any node.
			spec = &metav1.LabelSelector{MatchLabels: map[string]string{"egress-pool": fmt.Sprintf("pool-%d", i)}}
		}
		sel, err := metav1.LabelSelectorAsSelector(spec)
		if err != nil {
			b.Fatalf("compiling selector for eip-%d: %v", i, err)
		}
		eIPC.egressIPNodeSelectors[fmt.Sprintf("eip-%d", i)] = sel
	}

	for i := 0; i < numNodes; i++ {
		name := fmt.Sprintf("node-%d", i)
		nodeLabels := labels.Set{}
		if i < numEgressNodes {
			nodeLabels[egressAssignableLabel] = ""
			nodeLabels["egress-pool"] = "pool-0" // matches eip-0's custom selector; short-circuits
		}
		eIPC.nodeAllocator.cache[name] = &egressNode{
			name:             name,
			mgmtIPs:          []net.IP{net.ParseIP(fmt.Sprintf("10.0.%d.%d", i/256, i%256))},
			allocations:      map[string]string{},
			healthClient:     hccAllocator.allocate(name),
			labels:           nodeLabels,
			isReady:          true,
			isReachable:      ptr.To(true),
			isHostCIDRsReady: true,
		}
	}
	return eIPC
}
