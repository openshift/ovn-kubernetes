// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux
// +build linux

package node

// OCP HACK: tests for the OpenShift-only local-with-fallback Service annotation in the
// node gateway nftables rules. They live in their own file so that upstream test files
// do not carry downstream changes.

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	nadfake "github.com/k8snetworkplumbingwg/network-attachment-definition-client/pkg/client/clientset/versioned/fake"
	"github.com/stretchr/testify/mock"

	corev1 "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	utilnet "k8s.io/utils/net"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/knftables"

	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/config"
	adminpolicybasedrouteclient "github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/crd/adminpolicybasedroute/v1/apis/clientset/versioned/fake"
	udnfakeclient "github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/crd/userdefinednetwork/v1/apis/clientset/versioned/fake"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/factory"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/kube"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/networkmanager"
	nodenft "github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/node/nftables"
	ovntest "github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/testing"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/types"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/util"
	utilMocks "github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/util/mocks"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const (
	// The annotation key is spelled out here so that these tests also pin the
	// public key used by OpenShift components.
	lwfTestAnnotation = "traffic-policy.network.alpha.openshift.io/local-with-fallback"
	lwfTestNode       = "test-node"
	lwfTestOtherNode  = "other-node"
	lwfTestNamespace  = "test-namespace"
	lwfTestService    = "test-service"
	lwfTestPortName   = "http"
	lwfTestPort       = int32(80)
	lwfTestTarget     = int32(8080)
	lwfTestNodePort   = int32(32001)
	lwfTestClusterV4  = "10.96.0.2"
	lwfTestClusterV6  = "fd00:10:96::2"
	lwfTestIngressV4  = "192.0.2.20"
	lwfTestIngressV6  = "2001:db8::20"
	lwfTestExternalV4 = "192.0.2.10"
	lwfTestPodV4      = "10.244.0.2"
	lwfTestPodV6      = "fd00:10:244::2"
	lwfTestHostV4     = "192.168.18.15"
	lwfTestHostV6     = "fd00::15"
)

var (
	lwfTestPortStr     = strconv.Itoa(int(lwfTestPort))
	lwfTestNodePortStr = strconv.Itoa(int(lwfTestNodePort))
)

// lwfRules records which ETP=Local host objects exist for the test Service's
// NodePort and LoadBalancer ingress IPs.
type lwfRules struct {
	nodePortETPV4  bool // nodeports-etp-local-v4: DNAT to the ETP masquerade VIP
	nodePortETPV6  bool // nodeports-etp-local-v6
	noSNATNodePort bool // mgmtport-no-snat-nodeports: keep the client IP on mp0
	ingressETPV4   bool // external-ips-etp-local-v4
	ingressETPV6   bool // external-ips-etp-local-v6
}

var (
	lwfNoETPRules  = lwfRules{}
	lwfAllETPRules = lwfRules{nodePortETPV4: true, nodePortETPV6: true, noSNATNodePort: true, ingressETPV4: true, ingressETPV6: true}
	lwfV4ETPRules  = lwfRules{nodePortETPV4: true, noSNATNodePort: true, ingressETPV4: true}
	lwfV6ETPRules  = lwfRules{nodePortETPV6: true, noSNATNodePort: true, ingressETPV6: true}
	// Shared gateway never DNATs NodePorts to the ETP masquerade VIP on the host,
	// but keeps its other ETP=Local objects whatever the local endpoints are.
	lwfSGWETPRules = lwfRules{noSNATNodePort: true, ingressETPV4: true, ingressETPV6: true}
)

// lwfHasElement reports whether the set or map has an element with the key and, if
// value is not nil, with that value.
func lwfHasElement(nft knftables.Interface, kind, name string, key, value []string) bool {
	elements, err := nft.ListElements(context.Background(), kind, name)
	Expect(err).NotTo(HaveOccurred())
	for _, element := range elements {
		if slices.Equal(element.Key, key) && (value == nil || slices.Equal(element.Value, value)) {
			return true
		}
	}
	return false
}

func lwfObserve(nft knftables.Interface) lwfRules {
	nodePort := []string{"tcp", lwfTestNodePortStr}
	return lwfRules{
		nodePortETPV4:  lwfHasElement(nft, "map", nftablesETPNodePortsV4, nodePort, nil),
		nodePortETPV6:  lwfHasElement(nft, "map", nftablesETPNodePortsV6, nodePort, nil),
		noSNATNodePort: lwfHasElement(nft, "set", types.NFTMgmtPortNoSNATNodePorts, nodePort, nil),
		ingressETPV4:   lwfHasElement(nft, "map", nftablesETPExternalIPsV4, []string{lwfTestIngressV4, "tcp", lwfTestPortStr}, nil),
		ingressETPV6:   lwfHasElement(nft, "map", nftablesETPExternalIPsV6, []string{lwfTestIngressV6, "tcp", lwfTestPortStr}, nil),
	}
}

// lwfExpectClusterRules checks the DNAT-to-clusterIP rules that every Service with
// NodePorts keeps, whatever its traffic policy.
func lwfExpectClusterRules(nft knftables.Interface, ipv4, ipv6 bool) {
	nodePort := []string{"tcp", lwfTestNodePortStr}
	Expect(lwfHasElement(nft, "map", nftablesNodePortsV4, nodePort, []string{lwfTestClusterV4, lwfTestPortStr})).To(Equal(ipv4))
	Expect(lwfHasElement(nft, "map", nftablesNodePortsV6, nodePort, []string{lwfTestClusterV6, lwfTestPortStr})).To(Equal(ipv6))
	Expect(lwfHasElement(nft, "map", nftablesExternalIPsV4, []string{lwfTestIngressV4, "tcp", lwfTestPortStr},
		[]string{lwfTestClusterV4, lwfTestPortStr})).To(Equal(ipv4))
	Expect(lwfHasElement(nft, "map", nftablesExternalIPsV6, []string{lwfTestIngressV6, "tcp", lwfTestPortStr},
		[]string{lwfTestClusterV6, lwfTestPortStr})).To(Equal(ipv6))
}

// lwfNewService returns an ETP=Local LoadBalancer Service with NodePorts. Its
// ingress IPs and clusterIPs follow the requested families.
func lwfNewService(ipv4, ipv6, annotated bool) *corev1.Service {
	var clusterIPs []string
	var ingress []corev1.LoadBalancerIngress
	if ipv4 {
		clusterIPs = append(clusterIPs, lwfTestClusterV4)
		ingress = append(ingress, corev1.LoadBalancerIngress{IP: lwfTestIngressV4})
	}
	if ipv6 {
		clusterIPs = append(clusterIPs, lwfTestClusterV6)
		ingress = append(ingress, corev1.LoadBalancerIngress{IP: lwfTestIngressV6})
	}
	svc := newService(lwfTestService, lwfTestNamespace, clusterIPs[0],
		[]corev1.ServicePort{{Name: lwfTestPortName, Protocol: corev1.ProtocolTCP, Port: lwfTestPort,
			TargetPort: intstr.FromInt32(lwfTestTarget), NodePort: lwfTestNodePort}},
		corev1.ServiceTypeLoadBalancer, nil,
		corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: ingress}}, true, false)
	svc.Spec.ClusterIPs = clusterIPs
	if annotated {
		svc.Annotations[lwfTestAnnotation] = ""
	}
	return svc
}

func lwfWithoutAnnotation(svc *corev1.Service) *corev1.Service {
	plain := svc.DeepCopy()
	delete(plain.Annotations, lwfTestAnnotation)
	return plain
}

func lwfWithoutNodePorts(svc *corev1.Service) {
	svc.Spec.Ports[0].NodePort = 0
	svc.Spec.AllocateLoadBalancerNodePorts = ptr.To(false)
}

func lwfClusterIPWithExternalIP(svc *corev1.Service) {
	svc.Spec.Type = corev1.ServiceTypeClusterIP
	svc.Spec.Ports[0].NodePort = 0
	svc.Spec.ExternalIPs = []string{lwfTestExternalV4}
	svc.Status = corev1.ServiceStatus{}
}

func lwfLocalEndpoints(v4, v6 []string) util.PortToLBEndpoints {
	if len(v4) == 0 && len(v6) == 0 {
		return util.PortToLBEndpoints{}
	}
	return util.PortToLBEndpoints{
		util.GetServicePortKey(corev1.ProtocolTCP, lwfTestPortName): {{Port: lwfTestTarget, V4IPs: v4, V6IPs: v6}},
	}
}

// lwfNewSlice returns a one-endpoint EndpointSlice of the address's family.
func lwfNewSlice(name, address, node string, ready bool) *discovery.EndpointSlice {
	slice := newEndpointSlice(lwfTestService, lwfTestNamespace,
		[]discovery.Endpoint{{
			Addresses: []string{address},
			NodeName:  ptr.To(node),
			Conditions: discovery.EndpointConditions{
				Ready:       ptr.To(ready),
				Serving:     ptr.To(ready),
				Terminating: ptr.To(false),
			},
		}},
		[]discovery.EndpointPort{{Name: ptr.To(lwfTestPortName), Protocol: ptr.To(corev1.ProtocolTCP), Port: ptr.To(lwfTestTarget)}})
	slice.Name = name
	if utilnet.IsIPv6String(address) {
		slice.AddressType = discovery.AddressTypeIPv6
	}
	return slice
}

var _ = Describe("OCP HACK local-with-fallback gateway rules", func() {
	BeforeEach(func() {
		Expect(config.PrepareTestConfig()).To(Succeed())
		config.IPv4Mode = true
		config.IPv6Mode = true
	})

	// installed applies the generated objects to a fresh fake table so that the
	// same observer is used for generated and installed rules.
	installed := func(objs []knftables.Object) knftables.Interface {
		nft := nodenft.SetFakeNFTablesHelper()
		// The management port owns the no-SNAT sets; the base fixture creates them.
		Expect(nft.ParseDump(nftablesRulesBase)).To(Succeed())
		Expect(initGatewayNFTables()).To(Succeed())
		Expect(nodenft.AddObjects(objs)).To(Succeed())
		return nft
	}

	Context("getGatewayNFTRules in local gateway mode", func() {
		BeforeEach(func() {
			config.Gateway.Mode = config.GatewayModeLocal
		})

		DescribeTable("uses cluster rules for each IP family without a local endpoint",
			func(ipv4, ipv6 bool, localV4, localV6 []string, expected lwfRules) {
				svc := lwfNewService(ipv4, ipv6, true)
				nft := installed(getGatewayNFTRules(svc, lwfLocalEndpoints(localV4, localV6), false))
				Expect(lwfObserve(nft)).To(Equal(expected))
				lwfExpectClusterRules(nft, ipv4, ipv6)
			},
			Entry("dual-stack, no local endpoint", true, true, nil, nil, lwfNoETPRules),
			Entry("dual-stack, local IPv4 endpoint only", true, true, []string{lwfTestPodV4}, nil, lwfV4ETPRules),
			Entry("dual-stack, local IPv6 endpoint only", true, true, nil, []string{lwfTestPodV6}, lwfV6ETPRules),
			Entry("dual-stack, local endpoints in both families", true, true, []string{lwfTestPodV4}, []string{lwfTestPodV6}, lwfAllETPRules),
			Entry("IPv4, no local endpoint", true, false, nil, nil, lwfNoETPRules),
			Entry("IPv4, local endpoint", true, false, []string{lwfTestPodV4}, nil, lwfV4ETPRules),
			Entry("IPv6, no local endpoint", false, true, nil, nil, lwfNoETPRules),
			Entry("IPv6, local endpoint", false, true, nil, []string{lwfTestPodV6}, lwfV6ETPRules),
		)

		DescribeTable("generates exactly the externalTrafficPolicy=Cluster rules without a local endpoint",
			func(ipv4, ipv6, itpLocal bool, localEndpoints util.PortToLBEndpoints) {
				annotated := lwfNewService(ipv4, ipv6, true)
				if itpLocal {
					annotated.Spec.InternalTrafficPolicy = ptr.To(corev1.ServiceInternalTrafficPolicyLocal)
				}
				cluster := lwfWithoutAnnotation(annotated)
				cluster.Spec.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyTypeCluster
				Expect(getGatewayNFTRules(annotated, localEndpoints, false)).To(
					Equal(getGatewayNFTRules(cluster, localEndpoints, false)))
			},
			Entry("dual-stack", true, true, false, lwfLocalEndpoints(nil, nil)),
			Entry("dual-stack with internalTrafficPolicy=Local", true, true, true, lwfLocalEndpoints(nil, nil)),
			Entry("IPv6 with internalTrafficPolicy=Local", false, true, true, lwfLocalEndpoints(nil, nil)),
			Entry("IPv4 Service with only an IPv6 local endpoint", true, false, false, lwfLocalEndpoints(nil, []string{lwfTestPodV6})),
		)

		It("keeps the upstream ETP=Local rules for a Service without the annotation", func() {
			nft := installed(getGatewayNFTRules(lwfNewService(true, true, false), lwfLocalEndpoints(nil, nil), false))
			Expect(lwfObserve(nft)).To(Equal(lwfAllETPRules))
			lwfExpectClusterRules(nft, true, true)
		})

		It("only checks for the annotation key, not its value", func() {
			svc := lwfNewService(true, true, false)
			svc.Annotations[lwfTestAnnotation] = "false"
			nft := installed(getGatewayNFTRules(svc, lwfLocalEndpoints(nil, nil), false))
			Expect(lwfObserve(nft)).To(Equal(lwfNoETPRules))
		})

		It("evaluates each Service port separately", func() {
			svc := lwfNewService(true, false, true)
			svc.Spec.Ports = append(svc.Spec.Ports, corev1.ServicePort{Name: "metrics", Protocol: corev1.ProtocolTCP,
				Port: 9100, TargetPort: intstr.FromInt32(9100), NodePort: 32002})
			// Only the "http" port has a local endpoint.
			nft := installed(getGatewayNFTRules(svc, lwfLocalEndpoints([]string{lwfTestPodV4}, nil), false))
			Expect(lwfObserve(nft)).To(Equal(lwfV4ETPRules))
			metrics := []string{"tcp", "32002"}
			Expect(lwfHasElement(nft, "map", nftablesETPNodePortsV4, metrics, nil)).To(BeFalse())
			Expect(lwfHasElement(nft, "set", types.NFTMgmtPortNoSNATNodePorts, metrics, nil)).To(BeFalse())
			Expect(lwfHasElement(nft, "map", nftablesNodePortsV4, metrics, []string{lwfTestClusterV4, "9100"})).To(BeTrue())
		})
	})

	DescribeTable("generates the same rules as for the Service without the annotation",
		func(mode config.GatewayMode, mutate func(*corev1.Service), localEndpoints util.PortToLBEndpoints, hasLocalHostNetworkEp bool) {
			config.Gateway.Mode = mode
			annotated := lwfNewService(true, true, true)
			mutate(annotated)
			Expect(getGatewayNFTRules(annotated, localEndpoints, hasLocalHostNetworkEp)).To(
				Equal(getGatewayNFTRules(lwfWithoutAnnotation(annotated), localEndpoints, hasLocalHostNetworkEp)))
		},
		Entry("shared gateway, no local endpoint", config.GatewayModeShared, func(*corev1.Service) {},
			lwfLocalEndpoints(nil, nil), false),
		Entry("shared gateway, local endpoints", config.GatewayModeShared, func(*corev1.Service) {},
			lwfLocalEndpoints([]string{lwfTestPodV4}, []string{lwfTestPodV6}), false),
		Entry("local gateway, local endpoints in both families", config.GatewayModeLocal, func(*corev1.Service) {},
			lwfLocalEndpoints([]string{lwfTestPodV4}, []string{lwfTestPodV6}), false),
		Entry("local gateway, local host-network endpoint", config.GatewayModeLocal, func(*corev1.Service) {},
			lwfLocalEndpoints([]string{lwfTestHostV4}, []string{lwfTestHostV6}), true),
		Entry("local gateway, externalTrafficPolicy=Cluster", config.GatewayModeLocal, func(svc *corev1.Service) {
			svc.Spec.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyTypeCluster
		}, lwfLocalEndpoints(nil, nil), false),
		Entry("local gateway, LoadBalancer without NodePorts, no local endpoint", config.GatewayModeLocal,
			lwfWithoutNodePorts, lwfLocalEndpoints(nil, nil), false),
		Entry("local gateway, LoadBalancer without NodePorts, local endpoints", config.GatewayModeLocal,
			lwfWithoutNodePorts, lwfLocalEndpoints([]string{lwfTestPodV4}, []string{lwfTestPodV6}), false),
		Entry("local gateway, ClusterIP with externalIPs, no local endpoint", config.GatewayModeLocal,
			lwfClusterIPWithExternalIP, lwfLocalEndpoints(nil, nil), false),
		Entry("local gateway, ClusterIP with externalIPs, local endpoint", config.GatewayModeLocal,
			lwfClusterIPWithExternalIP, lwfLocalEndpoints([]string{lwfTestPodV4}, nil), false),
	)

	DescribeTable("decides whether a Service update needs reconciliation",
		func(mode config.GatewayMode, etp corev1.ServiceExternalTrafficPolicy, oldValue, newValue *string, notNeeded bool) {
			config.Gateway.Mode = mode
			withValue := func(value *string) *corev1.Service {
				svc := lwfNewService(true, true, false)
				svc.Spec.ExternalTrafficPolicy = etp
				if value != nil {
					svc.Annotations[lwfTestAnnotation] = *value
				}
				return svc
			}
			Expect(serviceUpdateNotNeeded(withValue(oldValue), withValue(newValue))).To(Equal(notNeeded))
		},
		Entry("local gateway, annotation added", config.GatewayModeLocal, corev1.ServiceExternalTrafficPolicyTypeLocal,
			nil, ptr.To(""), false),
		Entry("local gateway, annotation removed", config.GatewayModeLocal, corev1.ServiceExternalTrafficPolicyTypeLocal,
			ptr.To(""), nil, false),
		Entry("local gateway, only the value changed", config.GatewayModeLocal, corev1.ServiceExternalTrafficPolicyTypeLocal,
			ptr.To(""), ptr.To("true"), true),
		Entry("local gateway, externalTrafficPolicy=Cluster", config.GatewayModeLocal, corev1.ServiceExternalTrafficPolicyTypeCluster,
			nil, ptr.To(""), true),
		Entry("shared gateway, annotation added", config.GatewayModeShared, corev1.ServiceExternalTrafficPolicyTypeLocal,
			nil, ptr.To(""), true),
		Entry("shared gateway, annotation removed", config.GatewayModeShared, corev1.ServiceExternalTrafficPolicyTypeLocal,
			ptr.To(""), nil, true),
	)

	It("ignores unrelated annotation changes", func() {
		config.Gateway.Mode = config.GatewayModeLocal
		plain := lwfNewService(true, true, false)
		unrelated := plain.DeepCopy()
		unrelated.Annotations["example.com/unrelated"] = "x"
		Expect(serviceUpdateNotNeeded(plain, unrelated)).To(BeTrue())
	})

	Context("nodePortWatcher", func() {
		var (
			fakeClient *util.OVNNodeClientset
			watcher    *factory.WatchFactory
			npw        *nodePortWatcher
			nft        *knftables.Fake
			// onBridgeQuery runs whenever the watcher lists the gateway bridge
			// ports. addServiceRules does that while installing the OpenFlow
			// rules of a Service with ingress IPs, before its nftables rules.
			onBridgeQuery atomic.Pointer[func()]
		)

		BeforeEach(func() {
			var err error
			config.Gateway.Mode = config.GatewayModeLocal
			fakeClient = &util.OVNNodeClientset{KubeClient: fake.NewSimpleClientset()}
			fakeClient.AdminPolicyRouteClient = adminpolicybasedrouteclient.NewSimpleClientset()
			fakeClient.NetworkAttchDefClient = nadfake.NewSimpleClientset()
			fakeClient.UserDefinedNetworkClient = udnfakeclient.NewSimpleClientset()
			watcher, err = factory.NewNodeWatchFactory(fakeClient, lwfTestNode)
			Expect(err).NotTo(HaveOccurred())
			Expect(watcher.Start()).To(Succeed())

			nft = nodenft.SetFakeNFTablesHelper()
			Expect(nft.ParseDump(nftablesRulesBase)).To(Succeed())
			Expect(initGatewayNFTables()).To(Succeed())
			npw = initFakeNodePortWatcher()
			npw.watchFactory = watcher
			npw.networkManager = networkmanager.Default().Interface()
			npw.nodeIPManager = newAddressManagerInternal(lwfTestNode, &kube.Kube{KClient: fakeClient.KubeClient}, nil, watcher, nil, nil, false)
			npw.nodeIPManager.cidrs.Insert(lwfTestHostV4+"/32", lwfTestHostV6+"/128")
			npw.ofm.flowChan = make(chan struct{}, 100)

			noop := func() {}
			onBridgeQuery.Store(&noop)
			fexec := ovntest.NewFakeExec()
			fexec.AddRepeatedFakeCmd(&ovntest.ExpectedCmd{Cmd: "ovs-ofctl show breth0", Action: func() error {
				(*onBridgeQuery.Load())()
				return nil
			}}, 1000)
			Expect(util.SetExec(fexec)).To(Succeed())

			// Service deletion also flushes conntrack, which needs privileges.
			netlinkMock := &utilMocks.NetLinkOps{}
			netlinkMock.On("ConntrackDeleteFilters", mock.Anything, mock.Anything, mock.Anything).Return(uint(0), nil)
			util.SetNetLinkOpMockInst(netlinkMock)
		})

		AfterEach(func() {
			watcher.Shutdown()
			util.ResetNetLinkOpMockInst()
		})

		drainFlowSyncs := func() {
			for len(npw.ofm.flowChan) > 0 {
				<-npw.ofm.flowChan
			}
		}

		// Reconciling a Service requests an OpenFlow sync, so an empty channel
		// shows that an update was skipped.
		expectReconciled := func(reconciled bool) {
			if reconciled {
				Expect(npw.ofm.flowChan).NotTo(BeEmpty())
			} else {
				Expect(npw.ofm.flowChan).To(BeEmpty())
			}
			drainFlowSyncs()
		}

		createService := func(svc *corev1.Service) {
			_, err := fakeClient.KubeClient.CoreV1().Services(lwfTestNamespace).Create(context.Background(), svc, metav1.CreateOptions{})
			Expect(err).NotTo(HaveOccurred())
			Eventually(func() error {
				_, err := watcher.GetService(lwfTestNamespace, lwfTestService)
				return err
			}).Should(Succeed())
		}

		updateService := func(svc *corev1.Service) {
			_, err := fakeClient.KubeClient.CoreV1().Services(lwfTestNamespace).Update(context.Background(), svc, metav1.UpdateOptions{})
			Expect(err).NotTo(HaveOccurred())
			Eventually(func(g Gomega) {
				cached, err := watcher.GetService(lwfTestNamespace, lwfTestService)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(cached.Annotations).To(Equal(svc.Annotations))
			}).Should(Succeed())
		}

		// waitForSlice waits until the informer has the slice with its current
		// endpoints, or, with present=false, no longer has it.
		waitForSlice := func(slice *discovery.EndpointSlice, present bool) {
			Eventually(func(g Gomega) {
				cachedSlices, err := watcher.GetServiceEndpointSlices(lwfTestNamespace, lwfTestService, types.DefaultNetworkName)
				g.Expect(err).NotTo(HaveOccurred())
				var cached *discovery.EndpointSlice
				for _, s := range cachedSlices {
					if s.Name == slice.Name {
						cached = s
					}
				}
				if !present {
					g.Expect(cached).To(BeNil())
					return
				}
				g.Expect(cached).NotTo(BeNil())
				g.Expect(cached.Endpoints).To(Equal(slice.Endpoints))
			}).Should(Succeed())
		}

		createSlice := func(slice *discovery.EndpointSlice) {
			_, err := fakeClient.KubeClient.DiscoveryV1().EndpointSlices(lwfTestNamespace).Create(context.Background(), slice, metav1.CreateOptions{})
			Expect(err).NotTo(HaveOccurred())
			waitForSlice(slice, true)
		}

		addSlice := func(slice *discovery.EndpointSlice) {
			createSlice(slice)
			Expect(npw.AddEndpointSlice(slice)).To(Succeed())
		}

		storeSlice := func(slice *discovery.EndpointSlice) {
			_, err := fakeClient.KubeClient.DiscoveryV1().EndpointSlices(lwfTestNamespace).Update(context.Background(), slice, metav1.UpdateOptions{})
			Expect(err).NotTo(HaveOccurred())
			waitForSlice(slice, true)
		}

		updateSlice := func(old, updated *discovery.EndpointSlice) {
			storeSlice(updated)
			Expect(npw.UpdateEndpointSlice(old, updated)).To(Succeed())
		}

		deleteSlice := func(slice *discovery.EndpointSlice) {
			Expect(fakeClient.KubeClient.DiscoveryV1().EndpointSlices(lwfTestNamespace).Delete(context.Background(), slice.Name, metav1.DeleteOptions{})).To(Succeed())
			waitForSlice(slice, false)
			Expect(npw.DeleteEndpointSlice(slice)).To(Succeed())
		}

		// interleave runs handler, as the EndpointSlice handler would, from inside
		// the next bridge port query, i.e. while a Service handler is installing
		// rules, and waits up to 500ms for it. A Service handler that holds
		// serviceInfoLock until its rules are installed makes handler wait, so the
		// timeout only expires in that case; otherwise handler completes in
		// between. The timeout can only hide a missing lock, never fail a correct
		// handler: on a very slow machine a handler that is not blocked might
		// still be running when it expires. The returned channel receives
		// handler's result.
		interleave := func(handler func() error) (<-chan error, *atomic.Bool) {
			done := make(chan error, 1)
			started := &atomic.Bool{}
			hook := func() {
				if !started.CompareAndSwap(false, true) {
					return
				}
				result := make(chan error, 1)
				go func() {
					// Report a result even if handler fails an assertion.
					err := errors.New("EndpointSlice handler did not return")
					defer func() { result <- err }()
					defer GinkgoRecover()
					err = handler()
				}()
				select {
				case err := <-result:
					done <- err
				case <-time.After(500 * time.Millisecond):
					go func() { done <- <-result }()
				}
			}
			onBridgeQuery.Store(&hook)
			return done, started
		}

		DescribeTable("follows local endpoint changes in both directions",
			func(mode config.GatewayMode, withoutLocal, localV4, localV6, localBoth lwfRules) {
				config.Gateway.Mode = mode
				emptyTable := nft.Dump()
				svc := lwfNewService(true, true, true)
				createService(svc)
				Expect(npw.AddService(svc)).To(Succeed())
				Expect(lwfObserve(nft)).To(Equal(withoutLocal))
				lwfExpectClusterRules(nft, true, true)
				noLocalTable := nft.Dump()
				drainFlowSyncs()

				v4 := lwfNewSlice("lwf-v4", lwfTestPodV4, lwfTestNode, true)
				v6 := lwfNewSlice("lwf-v6", lwfTestPodV6, lwfTestNode, true)
				addSlice(v4)
				Expect(lwfObserve(nft)).To(Equal(localV4), "first local IPv4 endpoint")
				addSlice(v6)
				Expect(lwfObserve(nft)).To(Equal(localBoth), "local endpoints in both families")
				bothTable := nft.Dump()

				notReady := v4.DeepCopy()
				notReady.Endpoints[0].Conditions = discovery.EndpointConditions{Ready: ptr.To(false), Serving: ptr.To(false), Terminating: ptr.To(false)}
				updateSlice(v4, notReady)
				Expect(lwfObserve(nft)).To(Equal(localV6), "IPv4 endpoint not ready")

				moved := v6.DeepCopy()
				moved.Endpoints[0].NodeName = ptr.To(lwfTestOtherNode)
				updateSlice(v6, moved)
				Expect(lwfObserve(nft)).To(Equal(withoutLocal), "last local endpoint moved to another node")
				Expect(nft.Dump()).To(Equal(noLocalTable))

				ready := notReady.DeepCopy()
				ready.Endpoints[0].Conditions = v4.Endpoints[0].Conditions
				updateSlice(notReady, ready)
				Expect(lwfObserve(nft)).To(Equal(localV4), "IPv4 endpoint ready again")

				empty := ready.DeepCopy()
				empty.Endpoints = nil
				updateSlice(ready, empty)
				Expect(lwfObserve(nft)).To(Equal(withoutLocal), "local endpoint removed from its slice")
				Expect(nft.Dump()).To(Equal(noLocalTable))

				deleteSlice(empty)
				deleteSlice(moved)
				Expect(lwfObserve(nft)).To(Equal(withoutLocal), "all slices deleted")
				lwfExpectClusterRules(nft, true, true)
				Expect(nft.Dump()).To(Equal(noLocalTable))

				v4.ResourceVersion, v6.ResourceVersion = "", ""
				addSlice(v4)
				addSlice(v6)
				Expect(lwfObserve(nft)).To(Equal(localBoth), "local endpoints recreated")
				Expect(nft.Dump()).To(Equal(bothTable))

				// Endpoint changes only replace nftables rules; without local
				// host-network endpoints no OpenFlow rule is rebuilt.
				Expect(npw.ofm.flowChan).To(BeEmpty())

				Expect(npw.DeleteService(svc)).To(Succeed())
				Expect(nft.Dump()).To(Equal(emptyTable))
			},
			Entry("local gateway", config.GatewayModeLocal, lwfNoETPRules, lwfV4ETPRules, lwfV6ETPRules, lwfAllETPRules),
			Entry("shared gateway", config.GatewayModeShared, lwfSGWETPRules, lwfSGWETPRules, lwfSGWETPRules, lwfSGWETPRules),
		)

		DescribeTable("handles annotation-only Service updates",
			func(mode config.GatewayMode, annotatedRules lwfRules, reconciles bool) {
				config.Gateway.Mode = mode
				plain := lwfNewService(true, true, false)
				createService(plain)
				// One endpoint on another node: this node has no local endpoint.
				addSlice(lwfNewSlice("lwf-v4", lwfTestPodV4, lwfTestOtherNode, true))
				Expect(npw.AddService(plain)).To(Succeed())
				plainRules := lwfObserve(nft)
				lwfExpectClusterRules(nft, true, true)
				drainFlowSyncs()

				annotated := plain.DeepCopy()
				annotated.Annotations[lwfTestAnnotation] = ""
				updateService(annotated)
				Expect(npw.UpdateService(plain, annotated)).To(Succeed())
				Expect(lwfObserve(nft)).To(Equal(annotatedRules))
				lwfExpectClusterRules(nft, true, true)
				expectReconciled(reconciles)

				// A value change keeps the annotation and is skipped.
				changedValue := annotated.DeepCopy()
				changedValue.Annotations[lwfTestAnnotation] = "true"
				updateService(changedValue)
				Expect(npw.UpdateService(annotated, changedValue)).To(Succeed())
				Expect(lwfObserve(nft)).To(Equal(annotatedRules))
				expectReconciled(false)

				updateService(plain)
				Expect(npw.UpdateService(changedValue, plain)).To(Succeed())
				Expect(lwfObserve(nft)).To(Equal(plainRules))
				expectReconciled(reconciles)
			},
			Entry("local gateway", config.GatewayModeLocal, lwfNoETPRules, true),
			Entry("shared gateway", config.GatewayModeShared, lwfSGWETPRules, false),
		)

		It("does not let a concurrent EndpointSlice update during a Service update leave rules for the old endpoints", func() {
			plain := lwfNewService(true, true, false)
			createService(plain)
			local := lwfNewSlice("lwf-v4", lwfTestPodV4, lwfTestNode, true)
			addSlice(local)
			Expect(npw.AddService(plain)).To(Succeed())
			Expect(lwfObserve(nft)).To(Equal(lwfAllETPRules))

			// The annotation is added while the only local endpoint moves away.
			annotated := plain.DeepCopy()
			annotated.Annotations[lwfTestAnnotation] = ""
			updateService(annotated)
			moved := local.DeepCopy()
			moved.Endpoints[0].NodeName = ptr.To(lwfTestOtherNode)
			storeSlice(moved)

			// If the EndpointSlice event could run before UpdateService installs
			// its rules, UpdateService would install rules for the endpoints it
			// read when it started, after the endpoint handler replaced them.
			sliceDone, started := interleave(func() error { return npw.UpdateEndpointSlice(local, moved) })
			Expect(npw.UpdateService(plain, annotated)).To(Succeed())
			Expect(started.Load()).To(BeTrue())
			Eventually(sliceDone, "5s").Should(Receive(Succeed()))

			Expect(lwfObserve(nft)).To(Equal(lwfNoETPRules))
			lwfExpectClusterRules(nft, true, true)
		})

		It("does not let a concurrent EndpointSlice update during a Service add leave rules for the old endpoints", func() {
			annotated := lwfNewService(true, true, true)
			createService(annotated)
			local := lwfNewSlice("lwf-v4", lwfTestPodV4, lwfTestNode, true)
			createSlice(local)

			// AddService has read the local endpoint when the EndpointSlice event
			// moving it to another node arrives.
			moved := local.DeepCopy()
			moved.Endpoints[0].NodeName = ptr.To(lwfTestOtherNode)
			sliceDone, started := interleave(func() error {
				storeSlice(moved)
				return npw.UpdateEndpointSlice(local, moved)
			})
			Expect(npw.AddService(annotated)).To(Succeed())
			Expect(started.Load()).To(BeTrue())
			Eventually(sliceDone, "5s").Should(Receive(Succeed()))

			Expect(lwfObserve(nft)).To(Equal(lwfNoETPRules))
			lwfExpectClusterRules(nft, true, true)
		})

		It("deletes the ETP=Local rules of a Service whose cached copy already has the annotation", func() {
			emptyTable := nft.Dump()
			plain := lwfNewService(true, true, false)
			createService(plain)
			remote := lwfNewSlice("lwf-v4", lwfTestPodV4, lwfTestOtherNode, true)
			addSlice(remote)
			Expect(npw.AddService(plain)).To(Succeed())
			Expect(lwfObserve(nft)).To(Equal(lwfAllETPRules))

			// The annotation reaches the informer, and an EndpointSlice event
			// caches the annotated Service before the Service update is
			// handled. The installed rules still belong to the plain Service.
			annotated := plain.DeepCopy()
			annotated.Annotations[lwfTestAnnotation] = ""
			updateService(annotated)
			touched := remote.DeepCopy()
			touched.Endpoints[0].Hostname = ptr.To("backend")
			updateSlice(remote, touched)
			Expect(lwfObserve(nft)).To(Equal(lwfAllETPRules))

			Expect(npw.DeleteService(annotated)).To(Succeed())
			Expect(lwfObserve(nft)).To(Equal(lwfNoETPRules), "ETP=Local objects of the plain Service")
			Expect(nft.Dump()).To(Equal(emptyTable))
		})

		DescribeTable("removes stale ETP=Local rules on startup",
			func(annotated bool, expected lwfRules) {
				svc := lwfNewService(true, true, annotated)
				createService(svc)
				createSlice(lwfNewSlice("lwf-v4", lwfTestPodV4, lwfTestOtherNode, true))
				// Rules left behind by a binary that ignored the annotation.
				Expect(nodenft.AddObjects(getGatewayNFTRules(lwfNewService(true, true, false), nil, false))).To(Succeed())

				Expect(npw.SyncServices([]interface{}{svc})).To(Succeed())
				Expect(lwfObserve(nft)).To(Equal(expected))
				lwfExpectClusterRules(nft, true, true)
			},
			Entry("annotated Service", true, lwfNoETPRules),
			Entry("Service without the annotation", false, lwfAllETPRules),
		)
	})
})
