// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package controllermanager

import (
	"context"
	"sync"

	nadv1 "github.com/k8snetworkplumbingwg/network-attachment-definition-client/pkg/apis/k8s.cni.cncf.io/v1"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"

	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/config"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/factory"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/nbdb"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/sbdb"
	libovsdbtest "github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/testing/libovsdb"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/types"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/util"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// The controller picks the primary Layer2 topology once at startup. A node
// that already uses the transit router keeps it, and a node without legacy
// primary Layer2 workloads switches to it. A node whose legacy primary Layer2
// switch still has local pods keeps the old topology so that running
// workloads are not disrupted, and switches on a later startup once the pods
// are gone and cluster-manager assigns network tunnel keys.
var _ = Describe("ControllerManager Layer2 topology selection at startup", func() {
	const (
		nodeName    = "worker1"
		networkName = "legacynet"
		switchName  = "legacynet_ovn_layer2_switch"
		podPortUUID = "legacy-pod-port-UUID"
	)

	type topologyCase struct {
		nodeMigrated      bool
		hasLayer2Switch   bool
		hasLocalPods      bool
		tunnelKeysPresent bool
		wantTransitRouter bool
	}

	var (
		nbsbCleanup *libovsdbtest.Context
		wf          *factory.WatchFactory
		prevValue   bool
	)

	BeforeEach(func() {
		Expect(config.PrepareTestConfig()).To(Succeed())
		config.IPv4Mode = true
		config.OVNKubernetesFeature.EnableMultiNetwork = true
		config.OVNKubernetesFeature.EnableNetworkSegmentation = true
		prevValue = config.Layer2UsesTransitRouter
		config.Layer2UsesTransitRouter = false
	})

	AfterEach(func() {
		if wf != nil {
			wf.Shutdown()
			wf = nil
		}
		if nbsbCleanup != nil {
			nbsbCleanup.Cleanup()
			nbsbCleanup = nil
		}
		config.Layer2UsesTransitRouter = prevValue
	})

	DescribeTable("selects the Layer2 topology",
		func(tc topologyCase) {
			nbData := []libovsdbtest.TestData{
				&nbdb.NBGlobal{UUID: "nbglobal-UUID", Options: map[string]string{}},
			}
			if tc.hasLayer2Switch {
				legacySwitch := &nbdb.LogicalSwitch{
					UUID: switchName + "-UUID",
					Name: switchName,
					ExternalIDs: map[string]string{
						types.NetworkExternalID:     networkName,
						types.TopologyExternalID:    types.Layer2Topology,
						types.NetworkRoleExternalID: types.NetworkRolePrimary,
					},
				}
				if tc.hasLocalPods {
					nbData = append(nbData, &nbdb.LogicalSwitchPort{
						UUID:        podPortUUID,
						Name:        "ns1_legacy-pod",
						ExternalIDs: map[string]string{"pod": "true"},
					})
					legacySwitch.Ports = []string{podPortUUID}
				}
				nbData = append(nbData, legacySwitch)
			}
			nbClient, sbClient, cleanup, err := libovsdbtest.NewNBSBTestHarness(libovsdbtest.TestSetup{
				NBData: nbData,
				SBData: []libovsdbtest.TestData{
					&sbdb.SBGlobal{UUID: "sbglobal-UUID", Options: map[string]string{}},
				},
			})
			Expect(err).NotTo(HaveOccurred())
			nbsbCleanup = cleanup

			// testNode describes a node that already publishes the transit
			// router topology version; drop it to model a legacy node.
			node := testNode(nodeName)
			if tc.nodeMigrated {
				node.Annotations[util.Layer2TopologyVersion] = util.TransitRouterTopoVersion
			} else {
				delete(node.Annotations, util.Layer2TopologyVersion)
			}
			nad := &nadv1.NetworkAttachmentDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: networkName, Namespace: "ns1"},
			}
			if tc.tunnelKeysPresent {
				nad.Annotations = map[string]string{types.OvnNetworkTunnelKeysAnnotation: "[16711685]"}
			}
			ovnClient := util.GetOVNClientset(node, nad)
			wf, err = factory.NewOVNKubeControllerWatchFactory(ovnClient.GetOVNKubeControllerClientset(), nodeName)
			Expect(err).NotTo(HaveOccurred())
			Expect(wf.Start()).To(Succeed())
			cm, err := NewControllerManager(nodeName, ovnClient, wf, nbClient, sbClient, record.NewFakeRecorder(10), &sync.WaitGroup{})
			Expect(err).NotTo(HaveOccurred())

			Expect(cm.setTopologyType()).To(Succeed())

			Expect(config.Layer2UsesTransitRouter).To(Equal(tc.wantTransitRouter))
			updated, err := ovnClient.KubeClient.CoreV1().Nodes().Get(context.TODO(), nodeName, metav1.GetOptions{})
			Expect(err).NotTo(HaveOccurred())
			if tc.wantTransitRouter {
				Expect(updated.Annotations).To(HaveKeyWithValue(util.Layer2TopologyVersion, util.TransitRouterTopoVersion))
			} else {
				Expect(updated.Annotations).NotTo(HaveKey(util.Layer2TopologyVersion))
			}
		},
		Entry("keeps the transit router on an already migrated node with running pods",
			topologyCase{nodeMigrated: true, hasLayer2Switch: true, hasLocalPods: true, tunnelKeysPresent: true, wantTransitRouter: true}),
		Entry("uses the transit router on a node without primary Layer2 networks",
			topologyCase{wantTransitRouter: true}),
		Entry("defers the switch while a legacy primary Layer2 network has local pods",
			topologyCase{hasLayer2Switch: true, hasLocalPods: true, tunnelKeysPresent: true, wantTransitRouter: false}),
		Entry("switches a legacy network once its pods are gone and tunnel keys are assigned",
			topologyCase{hasLayer2Switch: true, tunnelKeysPresent: true, wantTransitRouter: true}),
		Entry("waits for cluster-manager tunnel keys before switching a legacy network",
			topologyCase{hasLayer2Switch: true, wantTransitRouter: false}),
	)
})
