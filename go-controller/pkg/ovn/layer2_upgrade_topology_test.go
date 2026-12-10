// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package ovn

import (
	cnitypes "github.com/containernetworking/cni/pkg/types"

	corev1 "k8s.io/api/core/v1"

	libovsdbclient "github.com/ovn-kubernetes/libovsdb/client"

	ovncnitypes "github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/cni/types"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/config"
	nodecontroller "github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/controllers/node"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/generator/udn"
	libovsdbops "github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/libovsdb/ops"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/nbdb"
	libovsdbtest "github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/testing/libovsdb"
	ovntypes "github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/types"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/util"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// While a primary Layer2 network migrates to the transit router topology,
// nodes that still run the legacy topology are tracked, and the local node
// keeps an upgrade-only connection between the network switch and the
// transit router: a switch port with the node tunnel key, a router port with
// the gateway router MAC and dummy join IPs, and the management port
// masquerade IPs on the transit router switch port. Once no legacy node is
// left, that connection is removed and the transit router port keeps only its
// own networks.
var _ = Describe("Layer2 UDN mixed topology upgrade reconciliation", func() {
	const (
		localNodeName    = "node1"
		legacyNodeName   = "node2"
		migratedNodeName = "node3"
		networkName      = "l2net"
		networkID        = 2
		tunnelID         = "16"
		trPortNetwork    = "10.128.0.1/16"
	)

	var fakeOvn *FakeOVN

	BeforeEach(func() {
		Expect(config.PrepareTestConfig()).To(Succeed())
		config.IPv4Mode = true
		config.IPv6Mode = false
		config.Gateway.V4MasqueradeSubnet = dummyMasqueradeSubnet().String()
		config.OVNKubernetesFeature.EnableMultiNetwork = true
		config.OVNKubernetesFeature.EnableNetworkSegmentation = true
		config.Layer2UsesTransitRouter = true
		fakeOvn = NewFakeOVN(true, localNodeName)
	})

	AfterEach(func() {
		fakeOvn.shutdown()
		Expect(config.PrepareTestConfig()).To(Succeed())
	})

	It("tracks legacy remote nodes, keeps the upgrade connection and removes it after migration", func() {
		netInfo, err := util.NewNetInfo(&ovncnitypes.NetConf{
			NetConf:       cnitypes.NetConf{Name: networkName},
			Role:          ovntypes.NetworkRolePrimary,
			Topology:      ovntypes.Layer2Topology,
			Subnets:       "10.128.0.0/16",
			JoinSubnet:    "100.65.0.0/16",
			TransitSubnet: "100.88.0.0/16",
		})
		Expect(err).NotTo(HaveOccurred())
		mutableNetInfo := util.NewMutableNetInfo(netInfo)
		mutableNetInfo.SetNetworkID(networkID)

		controller := &Layer2UserDefinedNetworkController{}
		controller.ReconcilableNetInfo = util.NewReconcilableNetInfo(mutableNetInfo)
		switchName := controller.GetNetworkScopedSwitchName("")
		routerName := controller.GetNetworkScopedClusterRouterName()
		trSwitchPortName := controller.GetNetworkScopedRouterToSwitchPortName("")
		upgradeSwitchPortName := ovntypes.SwitchToTransitRouterPrefix + switchName + "-upgrade"
		upgradeRouterPortName := ovntypes.TransitRouterToSwitchPrefix + switchName + "-upgrade"

		localNode := getNodeObj(localNodeName, map[string]string{
			util.OvnNodeID:                                "1",
			util.Layer2TopologyVersion:                    util.TransitRouterTopoVersion,
			ovntypes.UDNLayer2NodeGRLRPTunnelIDAnnotation: `{"` + networkName + `":"` + tunnelID + `"}`,
		}, nil)
		legacyNode := getNodeObj(legacyNodeName, map[string]string{util.OvnNodeID: "2"}, nil)
		migratedNode := getNodeObj(migratedNodeName, map[string]string{
			util.OvnNodeID:             "3",
			util.Layer2TopologyVersion: util.TransitRouterTopoVersion,
		}, nil)

		fakeOvn.startWithDBSetup(libovsdbtest.TestSetup{NBData: []libovsdbtest.TestData{
			&nbdb.LogicalSwitch{UUID: switchName + "-UUID", Name: switchName},
			&nbdb.LogicalRouterPort{
				UUID:     trSwitchPortName + "-UUID",
				Name:     trSwitchPortName,
				MAC:      "0a:58:0a:80:00:01",
				Networks: []string{trPortNetwork},
			},
			&nbdb.LogicalRouter{UUID: routerName + "-UUID", Name: routerName, Ports: []string{trSwitchPortName + "-UUID"}},
		}}, &corev1.NodeList{Items: []corev1.Node{localNode, legacyNode, migratedNode}})
		controller.nbClient = fakeOvn.nbClient
		controller.watchFactory = fakeOvn.watcher
		controller.nodeName = localNodeName

		By("tracking only the remote node that still runs the legacy topology")
		controller.setRemoteNodesNoTransitRouter([]*corev1.Node{&localNode, &legacyNode, &migratedNode})
		_, tracked := controller.remoteNodesNoRouter.Load(legacyNodeName)
		Expect(tracked).To(BeTrue())
		_, tracked = controller.remoteNodesNoRouter.Load(localNodeName)
		Expect(tracked).To(BeFalse())
		_, tracked = controller.remoteNodesNoRouter.Load(migratedNodeName)
		Expect(tracked).To(BeFalse())

		By("creating the upgrade connection for the local node")
		state := nodecontroller.NewNodeAnnotationCache().UpdateNodeAnnotationState(&localNode, false)
		Expect(controller.ensureUpgradeTopology(&localNode, state)).To(Succeed())
		// a repeated reconciliation must not change the result
		Expect(controller.ensureUpgradeTopology(&localNode, state)).To(Succeed())

		upgradeSwitchPort, err := libovsdbops.GetLogicalSwitchPort(fakeOvn.nbClient, &nbdb.LogicalSwitchPort{Name: upgradeSwitchPortName})
		Expect(err).NotTo(HaveOccurred())
		Expect(upgradeSwitchPort.Type).To(Equal("router"))
		Expect(upgradeSwitchPort.Options).To(HaveKeyWithValue(libovsdbops.RouterPort, upgradeRouterPortName))
		Expect(upgradeSwitchPort.Options).To(HaveKeyWithValue(libovsdbops.RequestedTnlKey, tunnelID))
		sw, err := libovsdbops.GetLogicalSwitch(fakeOvn.nbClient, &nbdb.LogicalSwitch{Name: switchName})
		Expect(err).NotTo(HaveOccurred())
		Expect(sw.Ports).To(ContainElement(upgradeSwitchPort.UUID))

		gwRouterIPs, err := udn.GetGWRouterIPs(&localNode, netInfo)
		Expect(err).NotTo(HaveOccurred())
		lastJoinIPs, err := controller.getLastJoinIPs()
		Expect(err).NotTo(HaveOccurred())
		upgradeRouterPort, err := libovsdbops.GetLogicalRouterPort(fakeOvn.nbClient, &nbdb.LogicalRouterPort{Name: upgradeRouterPortName})
		Expect(err).NotTo(HaveOccurred())
		Expect(upgradeRouterPort.MAC).To(Equal(util.IPAddrToHWAddr(gwRouterIPs[0].IP).String()))
		Expect(upgradeRouterPort.Networks).To(ConsistOf(util.IPNetsToStringSlice(lastJoinIPs)))
		router, err := libovsdbops.GetLogicalRouter(fakeOvn.nbClient, &nbdb.LogicalRouter{Name: routerName})
		Expect(err).NotTo(HaveOccurred())
		Expect(router.Ports).To(ContainElement(upgradeRouterPort.UUID))

		masqIPs, err := udn.GetUDNMgmtPortMasqueradeIPs(networkID)
		Expect(err).NotTo(HaveOccurred())
		trSwitchPort, err := libovsdbops.GetLogicalRouterPort(fakeOvn.nbClient, &nbdb.LogicalRouterPort{Name: trSwitchPortName})
		Expect(err).NotTo(HaveOccurred())
		Expect(trSwitchPort.Networks).To(ConsistOf(append([]string{trPortNetwork}, util.IPNetsToStringSlice(masqIPs)...)))

		By("removing the upgrade connection once the last legacy node has migrated")
		controller.remoteNodesNoRouter.Delete(legacyNodeName)
		Expect(controller.cleanupUpgradeTopology()).To(Succeed())

		_, err = libovsdbops.GetLogicalSwitchPort(fakeOvn.nbClient, &nbdb.LogicalSwitchPort{Name: upgradeSwitchPortName})
		Expect(err).To(MatchError(libovsdbclient.ErrNotFound))
		_, err = libovsdbops.GetLogicalRouterPort(fakeOvn.nbClient, &nbdb.LogicalRouterPort{Name: upgradeRouterPortName})
		Expect(err).To(MatchError(libovsdbclient.ErrNotFound))
		trSwitchPort, err = libovsdbops.GetLogicalRouterPort(fakeOvn.nbClient, &nbdb.LogicalRouterPort{Name: trSwitchPortName})
		Expect(err).NotTo(HaveOccurred())
		Expect(trSwitchPort.Networks).To(ConsistOf(trPortNetwork))
		// cleanup is safe to repeat when nothing is left
		Expect(controller.cleanupUpgradeTopology()).To(Succeed())
	})
})
