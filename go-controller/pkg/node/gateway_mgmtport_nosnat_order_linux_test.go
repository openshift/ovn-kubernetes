package node

import (
	"context"
	"fmt"
	"slices"

	"github.com/coreos/go-iptables/iptables"

	corev1 "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/knftables"

	"github.com/ovn-org/ovn-kubernetes/go-controller/pkg/config"
	"github.com/ovn-org/ovn-kubernetes/go-controller/pkg/factory"
	"github.com/ovn-org/ovn-kubernetes/go-controller/pkg/kube"
	"github.com/ovn-org/ovn-kubernetes/go-controller/pkg/networkmanager"
	"github.com/ovn-org/ovn-kubernetes/go-controller/pkg/node/managementport"
	nodenft "github.com/ovn-org/ovn-kubernetes/go-controller/pkg/node/nftables"
	"github.com/ovn-org/ovn-kubernetes/go-controller/pkg/types"
	"github.com/ovn-org/ovn-kubernetes/go-controller/pkg/util"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// etpDNATOrderRecorder wraps the fake IPv4 iptables helper. Whenever rules are
// written to the eTP=Local DNAT chain it records whether the expected management
// port no-SNAT exemption is already present in nftables at that moment.
type etpDNATOrderRecorder struct {
	util.IPTablesHelper
	nft *knftables.Fake
	// set and key identify the exemption element that must precede the DNAT.
	set      string
	key      []string
	observed []bool
}

func (r *etpDNATOrderRecorder) exemptionPresent() bool {
	elems, err := r.nft.ListElements(context.TODO(), "set", r.set)
	Expect(err).NotTo(HaveOccurred())
	for _, elem := range elems {
		if slices.Equal(elem.Key, r.key) {
			return true
		}
	}
	return false
}

func (r *etpDNATOrderRecorder) Insert(table, chain string, pos int, rulespec ...string) error {
	if table == "nat" && chain == iptableETPChain {
		r.observed = append(r.observed, r.exemptionPresent())
	}
	return r.IPTablesHelper.Insert(table, chain, pos, rulespec...)
}

func (r *etpDNATOrderRecorder) Restore(table string, rulesMap map[string][][]string) error {
	if table == "nat" && len(rulesMap[iptableETPChain]) > 0 {
		r.observed = append(r.observed, r.exemptionPresent())
	}
	return r.IPTablesHelper.Restore(table, rulesMap)
}

var _ = Describe("Management port no-SNAT exemption ordering for eTP=Local services", func() {
	const (
		nodeName   = "test-node"
		namespace  = "test-namespace"
		svcName    = "etp-local-svc"
		clusterIP  = "10.96.0.50"
		lbIP       = "192.0.2.200"
		endpointIP = "10.244.0.9"
		svcPort    = int32(9999)
		nodePort   = int32(30148)
	)

	var (
		fakeNFT      *knftables.Fake
		iptV4, iptV6 util.IPTablesHelper
		recorder     *etpDNATOrderRecorder
	)

	newETPLocalLBService := func(nodePort int32) *corev1.Service {
		return newService(svcName, namespace, clusterIP,
			[]corev1.ServicePort{{
				Name:       "tcp",
				Protocol:   corev1.ProtocolTCP,
				Port:       svcPort,
				TargetPort: intstr.FromInt32(svcPort),
				NodePort:   nodePort,
			}},
			corev1.ServiceTypeLoadBalancer, nil,
			corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{
				Ingress: []corev1.LoadBalancerIngress{{IP: lbIP}},
			}},
			true, false)
	}

	BeforeEach(func() {
		Expect(config.PrepareTestConfig()).To(Succeed())
		config.Gateway.Mode = config.GatewayModeLocal
		config.IPv4Mode = true
		config.IPv6Mode = false

		fakeNFT = nodenft.SetFakeNFTablesHelper()
		Expect(managementport.SetupManagementPortNFTSets()).To(Succeed())

		iptV4, iptV6 = util.SetFakeIPTablesHelpers()
		recorder = &etpDNATOrderRecorder{IPTablesHelper: iptV4, nft: fakeNFT}
		util.SetIPTablesHelper(iptables.ProtocolIPv4, recorder)
	})

	expectExemptionBeforeEveryDNAT := func() {
		Expect(recorder.observed).NotTo(BeEmpty(), "expected eTP=Local DNAT rules to be written")
		Expect(recorder.observed).To(HaveEach(BeTrue()),
			"an eTP=Local DNAT rule was written while the management port no-SNAT exemption was missing")
		Expect(recorder.exemptionPresent()).To(BeTrue())
	}

	It("addServiceRules adds the NodePort exemption before the eTP=Local DNAT rules", func() {
		recorder.set = types.NFTMgmtPortNoSNATNodePorts
		recorder.key = []string{"tcp", fmt.Sprintf("%d", nodePort)}

		Expect(addServiceRules(newETPLocalLBService(nodePort), &util.DefaultNetInfo{}, nil, false, nil)).To(Succeed())
		expectExemptionBeforeEveryDNAT()
	})

	It("addServiceRules adds the LoadBalancer exemption before the eTP=Local DNAT rules when NodePorts are not allocated", func() {
		recorder.set = types.NFTMgmtPortNoSNATServicesV4
		recorder.key = []string{endpointIP, "tcp", fmt.Sprintf("%d", svcPort)}

		service := newETPLocalLBService(0)
		service.Spec.AllocateLoadBalancerNodePorts = ptr.To(false)
		localEndpoints := util.PortToLBEndpoints{
			util.GetServicePortKey(corev1.ProtocolTCP, "tcp"): {Port: svcPort, V4IPs: []string{endpointIP}},
		}

		Expect(addServiceRules(service, &util.DefaultNetInfo{}, localEndpoints, false, nil)).To(Succeed())
		expectExemptionBeforeEveryDNAT()
	})

	It("SyncServices adds the NodePort exemption before the eTP=Local DNAT rules", func() {
		recorder.set = types.NFTMgmtPortNoSNATNodePorts
		recorder.key = []string{"tcp", fmt.Sprintf("%d", nodePort)}

		fakeClient := &util.OVNNodeClientset{KubeClient: fake.NewSimpleClientset()}
		watcher, err := factory.NewNodeWatchFactory(fakeClient, nodeName)
		Expect(err).NotTo(HaveOccurred())
		Expect(watcher.Start()).To(Succeed())
		defer watcher.Shutdown()

		npw := initFakeNodePortWatcher(iptV4, iptV6)
		npw.watchFactory = watcher
		npw.networkManager = networkmanager.Default().Interface()
		npw.nodeIPManager = newAddressManagerInternal(nodeName, &kube.Kube{KClient: fakeClient.KubeClient}, nil, watcher, nil, nil, false)
		// Avoid an OpenFlow dependency in this test.
		config.Gateway.AllowNoUplink = true
		npw.ofportPhys = ""

		epNodeName := nodeName
		epPortName := "tcp"
		epPort := svcPort
		epProtocol := corev1.ProtocolTCP
		Expect(watcher.EndpointSliceInformer().GetStore().Add(&discovery.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Name:      svcName + "-ab12",
				Namespace: namespace,
				Labels:    map[string]string{discovery.LabelServiceName: svcName},
			},
			AddressType: discovery.AddressTypeIPv4,
			Endpoints: []discovery.Endpoint{{
				Addresses: []string{endpointIP},
				NodeName:  &epNodeName,
			}},
			Ports: []discovery.EndpointPort{{Name: &epPortName, Protocol: &epProtocol, Port: &epPort}},
		})).To(Succeed())

		Expect(npw.SyncServices([]interface{}{newETPLocalLBService(nodePort)})).To(Succeed())
		expectExemptionBeforeEveryDNAT()
	})
})
