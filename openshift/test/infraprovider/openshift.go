// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package infraprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"time"

	configv1 "github.com/openshift/api/config/v1"
	apifeatures "github.com/openshift/api/features"
	operv1 "github.com/openshift/api/operator/v1"
	configclient "github.com/openshift/client-go/config/clientset/versioned"
	operatorv1client "github.com/openshift/client-go/operator/clientset/versioned"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/version"

	ovnkconfig "github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/config"
	"github.com/ovn-kubernetes/ovn-kubernetes/openshift/test/cnooverrides"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/allocators"
	deploymentconfigapi "github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/deploymentconfig/api"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/api"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/engine/testcontext"

	"github.com/onsi/ginkgo/v2"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/kubernetes/test/e2e/framework"
)

// platformInfra abstracts the platform-specific infrastructure (baremetal, AWS, etc.)
// for managing external containers and networks.
type platformInfra interface {
	api.ExternalContainerProvider
	PrimaryNetwork() (api.Network, error)
	GetExternalContainerContextProvider(context *testcontext.TestContext) api.ExternalContainerContextProvider
	InfrastructureNetworkExclusions() (ipv4, ipv6 sets.Set[string])
}

type OpenshiftInfraProvider struct {
	clusterVersion          *version.Version
	clusterFeatureGate      *configv1.FeatureGate
	operNetwork             *operv1.Network
	hasFRRExternalContainer bool
	arpFloodDisabled        bool
	clusterInfra            platformInfra
	kubeClient              kubernetes.Interface
	initialized             bool // true when New() was called with cluster access
	platformType            configv1.PlatformType
}

func New(config *rest.Config) (*OpenshiftInfraProvider, error) {
	ovnkconfig.Kubernetes.DNSServiceNamespace = "openshift-dns"
	ovnkconfig.Kubernetes.DNSServiceName = "dns-default"
	clusterInfra, platformType, err := initializePlatformInfra(config)
	if err != nil {
		return nil, err
	}
	o := &OpenshiftInfraProvider{
		clusterInfra: clusterInfra,
		initialized:  true,
		platformType: platformType,
	}
	if err = o.initClusterObjects(config); err != nil {
		return nil, err
	}
	return o, nil
}

func (o *OpenshiftInfraProvider) initClusterObjects(config *rest.Config) error {
	configClient, err := configclient.NewForConfig(config)
	if err != nil {
		return fmt.Errorf("failed to retrieve config client: %w", err)
	}
	o.kubeClient, err = kubernetes.NewForConfig(config)
	if err != nil {
		return fmt.Errorf("failed to retrieve kubernetes client: %w", err)
	}
	operatorClient, err := operatorv1client.NewForConfig(config)
	if err != nil {
		return fmt.Errorf("failed to retrieve operator client: %w", err)
	}
	kubeClient, err := kubernetes.NewForConfig(config)
	if err != nil {
		return fmt.Errorf("failed to retrieve kubernetes client: %w", err)
	}
	// Read once here: IsArpfloodDisabled is called during test selection at
	// process startup, and the answer does not change during a run.
	o.arpFloodDisabled, err = cnooverrides.IsUDNARPNDPFloodDisabled(kubeClient)
	if err != nil {
		return fmt.Errorf("failed to determine the UDN ARP/NDP flood override: %w", err)
	}
	o.operNetwork, err = operatorClient.OperatorV1().Networks().Get(context.Background(), "cluster", metav1.GetOptions{})
	if err != nil {
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("failed to retrieve network operator cluster object: %w", err)
		}
		o.operNetwork = nil
	}
	cv, err := configClient.ConfigV1().ClusterVersions().Get(context.Background(), "version", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("failed to retrieve cluster version: %w", err)
	}
	o.clusterVersion, err = version.ParseGeneric(cv.Status.Desired.Version)
	if err != nil {
		return fmt.Errorf("failed to parse cluster version %q: %w", cv.Status.Desired.Version, err)
	}
	o.clusterFeatureGate, err = configClient.ConfigV1().FeatureGates().Get(context.Background(), "cluster", metav1.GetOptions{})
	if err != nil {
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("failed to retrieve cluster feature gate: %w", err)
		}
		o.clusterFeatureGate = nil
	}
	// configure environment variables required by upstream E2E tests
	o.configureTestEnvs()
	if bm, ok := o.clusterInfra.(*baremetalInfra); ok {
		// check for frr external container availability
		frrContainer := api.ExternalContainer{Name: externalFRRContainerName}
		output, _ := bm.ExecExternalContainerCommand(frrContainer, []string{"hostname"})
		o.hasFRRExternalContainer = output != ""
	}
	return nil
}

// configureTestEnvs sets environment variables required by upstream E2E tests.
func (o *OpenshiftInfraProvider) configureTestEnvs() {
	if o.operNetwork != nil && isLocalGatewayMode(o.operNetwork) {
		// The E2E utility method isLocalGWModeEnabled depends on the
		// OVN_GATEWAY_MODE environment variable. All EVPN tests must
		// satisfy this condition; otherwise, they will be skipped.
		_ = os.Setenv("OVN_GATEWAY_MODE", "local")
	}
	if o.operNetwork != nil && (o.operNetwork.Spec.DisableMultiNetwork == nil ||
		!*o.operNetwork.Spec.DisableMultiNetwork) {
		// OpenShift supports network segmentation (UDN) by default. The EgressIP
		// E2Es check this env variable to decide whether to run UDN tests.
		_ = os.Setenv("ENABLE_NETWORK_SEGMENTATION", "true")
	}
	if featureGateEnabled(o.clusterFeatureGate, apifeatures.FeatureGateDNSNameResolver) {
		_ = os.Setenv("OVN_ENABLE_DNSNAMERESOLVER", "true")
	}
}

// IsArpfloodDisabled reports whether the CNO config override that disables
// UDN ARP/NDP flooding is set on this cluster, read once through the
// cnooverrides package shared with deploymentconfig (the same override
// ConfigMap the ovn-conf-disable-udn-arp-ndp-flood-verify CI step gates on).
// Reports false for the zero-value provider used during test listing
// without a kubeconfig.
func (o *OpenshiftInfraProvider) IsArpfloodDisabled() bool {
	return o.arpFloodDisabled
}

// HasClusterInfra returns true when the provider was fully initialized with
// cluster access via New(). Returns false for the zero-value provider used
// during test listing without a kubeconfig.
func (o *OpenshiftInfraProvider) HasClusterInfra() bool {
	return o.initialized
}

// HasExternalContainerInfra returns true when the platform provides the
// external containers and networks required by infrastructure-dependent tests.
func (o *OpenshiftInfraProvider) HasExternalContainerInfra() bool {
	return o.clusterInfra != nil
}

// HasSecondaryHostEIPSupport checks if the platform supports secondary-host-eip
// tests (i.e., has a pre-configured secondary network for EgressIP on secondary
// host interfaces). Currently only baremetal with a discovered secondary network.
func (o *OpenshiftInfraProvider) HasSecondaryHostEIPSupport() bool {
	if o.clusterInfra == nil {
		return false
	}
	bm, ok := o.clusterInfra.(*baremetalInfra)
	if !ok {
		return false
	}
	return bm.secondaryNetwork != nil
}

// EnableSecondaryForwarding enables IP forwarding on secondary network
// interfaces of baremetal cluster nodes. This is a no-op on non-baremetal
// platforms or when no secondary network is configured.
func (o *OpenshiftInfraProvider) EnableSecondaryForwarding(clientset kubernetes.Interface) error {
	if o.clusterInfra == nil {
		return nil
	}
	bm, ok := o.clusterInfra.(*baremetalInfra)
	if !ok || bm.secondaryNetwork == nil {
		return nil
	}
	nodes, err := clientset.CoreV1().Nodes().List(context.Background(), metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("failed to list cluster nodes: %w", err)
	}
	var nodeNames []string
	for _, node := range nodes.Items {
		nodeNames = append(nodeNames, node.Name)
	}
	return bm.enableSecondaryForwarding(nodeNames, o.ExecK8NodeCommand)
}

// IsGCPPlatform returns true if the cluster is running on GCP.
func (o *OpenshiftInfraProvider) IsGCPPlatform() bool {
	return o.platformType == configv1.GCPPlatformType
}

// IsCloudPlatform returns true for cloud platforms (AWS, GCP, Azure)
// where external containers run on a bastion host with host networking.
func (o *OpenshiftInfraProvider) IsCloudPlatform() bool {
	return o.platformType == configv1.AWSPlatformType ||
		o.platformType == configv1.AzurePlatformType ||
		o.platformType == configv1.GCPPlatformType
}

// CheckForEVPN checks all EVPN prerequisites
func (o *OpenshiftInfraProvider) CheckForEVPN() bool {
	if o.operNetwork == nil {
		return false
	}
	// feature-gate name is hardcoded because GA features eventually removed from github.com/openshift/api/features.
	// EVPN is enabled by default starting in 4.22.
	return (o.clusterVersion.AtLeast(version.MajorMinor(4, 22)) ||
		featureGateEnabled(o.clusterFeatureGate, "EVPN")) &&
		hasFRRRouteProvider(o.operNetwork) &&
		isLocalGatewayMode(o.operNetwork) &&
		o.hasFRRExternalContainer
}

func (o *OpenshiftInfraProvider) MACSecuritySupported() bool {
	// MACSecurity feature has been introduced in OpenShift 5.1
	return o.clusterVersion.AtLeast(version.MajorMinor(5, 1))
}

// featureGateEnabled checks if the feature gate is enabled in the cluster
func featureGateEnabled(clusterFeatureGate *configv1.FeatureGate, featureGateName configv1.FeatureGateName) bool {
	if clusterFeatureGate == nil {
		return false
	}
	for _, featureGate := range clusterFeatureGate.Status.FeatureGates {
		for _, feature := range featureGate.Enabled {
			if feature.Name == featureGateName {
				return true
			}
		}
	}
	return false
}

// hasFRRRouteProvider checks if FRR is configured as a routing capability provider.
func hasFRRRouteProvider(network *operv1.Network) bool {
	if network.Spec.AdditionalRoutingCapabilities == nil {
		return false
	}

	for _, raProvider := range network.Spec.AdditionalRoutingCapabilities.Providers {
		if raProvider == operv1.RoutingCapabilitiesProviderFRR {
			return true
		}
	}
	return false
}

// isLocalGatewayMode checks if OVN is configured with local gateway mode (routing via host).
func isLocalGatewayMode(network *operv1.Network) bool {
	if network.Spec.DefaultNetwork.OVNKubernetesConfig == nil {
		return false
	}

	return network.Spec.DefaultNetwork.OVNKubernetesConfig.GatewayConfig != nil &&
		network.Spec.DefaultNetwork.OVNKubernetesConfig.GatewayConfig.RoutingViaHost
}

func (o *OpenshiftInfraProvider) InfrastructureNetworkExclusions() (ipv4, ipv6 sets.Set[string]) {
	if o.clusterInfra == nil {
		return nil, nil
	}
	return o.clusterInfra.InfrastructureNetworkExclusions()
}

func (o *OpenshiftInfraProvider) GetExternalContainerNetworkInterface(container api.ExternalContainer, network api.Network) (api.NetworkInterface, error) {
	if o.clusterInfra == nil {
		panic("not implemented")
	}
	return o.clusterInfra.GetExternalContainerNetworkInterface(container, network)
}

func (o *OpenshiftInfraProvider) ShutdownNode(nodeName string) error {
	panic("not implemented")
}

func (o *OpenshiftInfraProvider) StartNode(nodeName string) error {
	panic("not implemented")
}

func (o *OpenshiftInfraProvider) GetDefaultTimeoutContext() *framework.TimeoutContext {
	timeouts := framework.NewTimeoutContext()
	timeouts.PodStart = 10 * time.Minute
	return timeouts
}

func (o OpenshiftInfraProvider) PreloadImages(images []deploymentconfigapi.ImageConfig) {
	// no-op: OpenShift clusters pull images at runtime
}

func (o *OpenshiftInfraProvider) Name() string {
	return "openshift"
}

func (o *OpenshiftInfraProvider) PrimaryNetwork() (api.Network, error) {
	if o.clusterInfra == nil {
		panic("not implemented")
	}
	return o.clusterInfra.PrimaryNetwork()
}

func (o *OpenshiftInfraProvider) GetNetwork(name string) (api.Network, error) {
	if o.clusterInfra == nil {
		panic("not implemented")
	}
	return o.clusterInfra.GetNetwork(name)

}

// hostPortRangeStart and hostPortRangeEnd bound the host ports tests may bind
// on cluster nodes. 9000-9999 is the only range besides NodePort
// (30000-32767) that the installer opens for node-to-node traffic, and unlike
// NodePort it cannot collide with service allocations. Node components already
// hold 15 ports in that range (9001 machine-config-daemon, 9099
// cluster-version-operator, 9100 node-exporter, 9103 and 9105 ovnkube-node,
// 9104 network-operator, 9108 ovnkube-control-plane, 9258-9260 and 9443
// cloud-controller-manager-operator, 9637 kube-rbac-proxy-crio, 9978-9980
// etcd), so only hand out the 9700-9899 window, which none of them use.
const (
	hostPortRangeStart = 9700
	hostPortRangeEnd   = 9899
)

func (o *OpenshiftInfraProvider) GetK8HostPort(f *framework.Framework, cleanup api.ContextCleanUp) uint16 {
	port, err := allocators.AllocateHostPort(f, cleanup, hostPortRangeStart, hostPortRangeEnd)
	framework.ExpectNoError(err)
	return port
}

// GetK8NodeNetworkInterface returns the network interface on the given node that
// belongs to the provided network. It inspects the node's links via
// "ip -json address show" (run through oc debug).
//
// For the primary network the interface is identified by the node's own
// InternalIP addresses instead of the network CIDRs. On cloud platforms the
// primary network is derived from the bastion host's interface prefix, which
// only covers the availability-zone subnet the bastion sits in, so nodes in
// any other zone never match. A node's InternalIP is always carried by its
// primary interface, which makes the lookup zone independent.
//
// Secondary networks keep matching on the network CIDRs.
func (o *OpenshiftInfraProvider) GetK8NodeNetworkInterface(instance string, network api.Network) (api.NetworkInterface, error) {
	if network == nil {
		return api.NetworkInterface{}, fmt.Errorf("network must not be nil")
	}

	result, err := o.ExecK8NodeCommand(instance, []string{"ip", "-json", "address", "show"})
	if err != nil {
		return api.NetworkInterface{}, fmt.Errorf("failed to retrieve network interfaces from node %s: %w", instance, err)
	}

	var links []linkInfo
	if err := json.Unmarshal([]byte(result), &links); err != nil {
		return api.NetworkInterface{}, fmt.Errorf("failed to parse network interfaces from node %s: %w", instance, err)
	}

	if o.isPrimaryNetwork(network) {
		nodeIPs, err := o.nodeInternalIPs(instance)
		if err != nil {
			return api.NetworkInterface{}, err
		}
		if nodeIPs.Len() > 0 {
			return findNetworkInterfaceForAddresses(links, nodeIPs)
		}
	}

	v4Subnet, v6Subnet, err := network.IPv4IPv6Subnets()
	if err != nil {
		return api.NetworkInterface{}, fmt.Errorf("failed to get subnets for network %s: %w", network.Name(), err)
	}

	return findNetworkInterfaceForSubnets(links, v4Subnet, v6Subnet)
}

// isPrimaryNetwork reports whether network is the platform's primary network.
func (o *OpenshiftInfraProvider) isPrimaryNetwork(network api.Network) bool {
	if o.clusterInfra == nil {
		return false
	}
	primary, err := o.clusterInfra.PrimaryNetwork()
	if err != nil || primary == nil {
		return false
	}
	return primary.Name() == network.Name()
}

// nodeInternalIPs returns the InternalIP addresses reported by the node object.
// An empty set is returned when the provider has no cluster access, which lets
// callers fall back to CIDR matching.
func (o *OpenshiftInfraProvider) nodeInternalIPs(nodeName string) (sets.Set[string], error) {
	addresses := sets.New[string]()
	if o.kubeClient == nil {
		return addresses, nil
	}
	node, err := o.kubeClient.CoreV1().Nodes().Get(context.Background(), nodeName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve node %s: %w", nodeName, err)
	}
	for _, address := range node.Status.Addresses {
		if address.Type == corev1.NodeInternalIP && address.Address != "" {
			addresses.Insert(address.Address)
		}
	}
	return addresses, nil
}

// findNetworkInterfaceForAddresses returns the link that carries any of the
// given addresses.
func findNetworkInterfaceForAddresses(links []linkInfo, addresses sets.Set[string]) (api.NetworkInterface, error) {
	for _, link := range links {
		netInterface := api.NetworkInterface{
			InfName: link.IfName,
			MAC:     link.Mac,
		}
		matched := false
		for _, addr := range link.AddrInfo {
			if !addresses.Has(addr.Local) {
				continue
			}
			matched = true
			switch addr.Family {
			case "inet":
				if netInterface.IPv4 == "" {
					netInterface.IPv4 = addr.Local
					netInterface.IPv4Prefix = strconv.Itoa(addr.PrefixLen)
				}
			case "inet6":
				if netInterface.IPv6 == "" {
					netInterface.IPv6 = addr.Local
					netInterface.IPv6Prefix = strconv.Itoa(addr.PrefixLen)
				}
			}
		}
		if matched {
			return netInterface, nil
		}
	}

	return api.NetworkInterface{}, fmt.Errorf("no node network interface found carrying addresses %v", sets.List(addresses))
}

func findNetworkInterfaceForSubnets(links []linkInfo, v4Subnet, v6Subnet string) (api.NetworkInterface, error) {
	for _, link := range links {
		netInterface := api.NetworkInterface{
			InfName: link.IfName,
			MAC:     link.Mac,
		}
		for _, addr := range link.AddrInfo {
			if v4Subnet != "" {
				match, err := ipInCIDR(addr.Local, v4Subnet)
				if err != nil {
					return api.NetworkInterface{}, fmt.Errorf("failed to match address %q against IPv4 subnet %q: %w", addr.Local, v4Subnet, err)
				}
				if match {
					netInterface.IPv4 = addr.Local
					netInterface.IPv4Prefix = strconv.Itoa(addr.PrefixLen)
				}
			}
			if v6Subnet != "" {
				match, err := ipInCIDR(addr.Local, v6Subnet)
				if err != nil {
					return api.NetworkInterface{}, fmt.Errorf("failed to match address %q against IPv6 subnet %q: %w", addr.Local, v6Subnet, err)
				}
				if match {
					netInterface.IPv6 = addr.Local
					netInterface.IPv6Prefix = strconv.Itoa(addr.PrefixLen)
				}
			}
		}

		hasV4Match := v4Subnet == "" || netInterface.IPv4 != ""
		hasV6Match := v6Subnet == "" || netInterface.IPv6 != ""
		if hasV4Match && hasV6Match {
			return netInterface, nil
		}
	}

	return api.NetworkInterface{}, fmt.Errorf("no node network interface found matching subnets v4=%s v6=%s", v4Subnet, v6Subnet)
}

func (o *OpenshiftInfraProvider) ExecK8NodeCommand(nodeName string, cmd []string) (string, error) {
	if len(cmd) == 0 {
		return "", fmt.Errorf("insufficient command arguments")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd = append([]string{"debug", fmt.Sprintf("node/%s", nodeName), "--to-namespace=default",
		"--", "chroot", "/host"}, cmd...)
	ocDebugCmd := exec.CommandContext(ctx, "oc", cmd...)
	var stdout, stderr bytes.Buffer
	ocDebugCmd.Stdout = &stdout
	ocDebugCmd.Stderr = &stderr

	if err := ocDebugCmd.Run(); err != nil {
		return "", fmt.Errorf("failed to run command %q on node %s: %v, stdout: %s, stderr: %s", ocDebugCmd.String(), nodeName, err, stdout.String(), stderr.String())
	}
	return stdout.String(), nil
}

const ErrExternalInfraNotAvailable = "external container infrastructure is not available"

func (o *OpenshiftInfraProvider) ExecExternalContainerCommand(container api.ExternalContainer, cmd []string) (string, error) {
	if o.clusterInfra == nil {
		return "", fmt.Errorf("%s", ErrExternalInfraNotAvailable)
	}
	out, err := o.clusterInfra.ExecExternalContainerCommand(container, cmd)
	if errors.Is(err, api.NotFound) {
		return "", fmt.Errorf("%s: %w", ErrExternalInfraNotAvailable, err)
	}
	return out, err
}

func (o *OpenshiftInfraProvider) ExternalContainerPrimaryInterfaceName() string {
	if o.clusterInfra == nil {
		panic("not implemented")
	}
	return o.clusterInfra.ExternalContainerPrimaryInterfaceName()
}

func (o *OpenshiftInfraProvider) GetExternalContainerLogs(container api.ExternalContainer) (string, error) {
	if o.clusterInfra == nil {
		panic("not implemented")
	}
	return o.clusterInfra.GetExternalContainerLogs(container)
}

func (o *OpenshiftInfraProvider) GetExternalContainerPort(f *framework.Framework, cleanup api.ContextCleanUp) uint16 {
	if o.clusterInfra == nil {
		panic("not implemented")
	}
	return o.clusterInfra.GetExternalContainerPort(f, cleanup)
}

func (o *OpenshiftInfraProvider) ListNetworks() ([]string, error) {
	if o.clusterInfra == nil {
		panic("not implemented")
	}
	return o.clusterInfra.ListNetworks()
}

func (o *OpenshiftInfraProvider) NewTestContext() api.Context {
	context := &testcontext.TestContext{}
	ginkgo.DeferCleanup(context.CleanUp)
	co := &contextOpenshift{
		TestContext: context,
	}
	if o.clusterInfra != nil {
		co.externalContainerContextProvider = o.clusterInfra.GetExternalContainerContextProvider(context)
	}
	return co
}

type contextOpenshift struct {
	*testcontext.TestContext
	externalContainerContextProvider api.ExternalContainerContextProvider
}

func (o *contextOpenshift) CreateExternalContainer(container api.ExternalContainer) (api.ExternalContainer, error) {
	if o.externalContainerContextProvider == nil {
		panic("not implemented")
	}
	return o.externalContainerContextProvider.CreateExternalContainer(container)
}

func (o *contextOpenshift) DeleteExternalContainer(container api.ExternalContainer) error {
	if o.externalContainerContextProvider == nil {
		panic("not implemented")
	}
	return o.externalContainerContextProvider.DeleteExternalContainer(container)
}

func (o *contextOpenshift) CreateNetwork(name string, subnets ...string) (api.Network, error) {
	if o.externalContainerContextProvider == nil {
		panic("not implemented")
	}
	return o.externalContainerContextProvider.CreateNetwork(name, subnets...)
}

func (o *contextOpenshift) AttachNetwork(network api.Network, container string) (api.NetworkInterface, error) {
	if o.externalContainerContextProvider == nil {
		panic("not implemented")
	}
	return o.externalContainerContextProvider.AttachNetwork(network, container)
}

func (o *contextOpenshift) DetachNetwork(network api.Network, container string) error {
	if o.externalContainerContextProvider == nil {
		panic("not implemented")
	}
	return o.externalContainerContextProvider.DetachNetwork(network, container)
}

func (o *contextOpenshift) DeleteNetwork(network api.Network) error {
	if o.externalContainerContextProvider == nil {
		panic("not implemented")
	}
	return o.externalContainerContextProvider.DeleteNetwork(network)
}

// initializePlatformInfra fetches the cluster infrastructure object, checks the
// platform type, and dispatches to the appropriate platform initializer.
// Returns nil when no platform-specific infra is needed.
func initializePlatformInfra(config *rest.Config) (platformInfra, configv1.PlatformType, error) {
	configClient, err := configclient.NewForConfig(config)
	if err != nil {
		return nil, "", fmt.Errorf("failed to retrieve config client: %w", err)
	}
	infra, err := configClient.ConfigV1().Infrastructures().Get(context.Background(), "cluster", metav1.GetOptions{})
	if err != nil {
		return nil, "", fmt.Errorf("failed to retrieve cluster infrastructure object: %w", err)
	}
	platformType := infra.Spec.PlatformSpec.Type
	switch platformType {
	case configv1.BareMetalPlatformType:
		bm, err := initializeBaremetalInfra(infra)
		if err != nil || bm == nil {
			return nil, platformType, err
		}
		return bm, platformType, nil
	case configv1.AWSPlatformType, configv1.AzurePlatformType, configv1.GCPPlatformType:
		bi, err := initializeCloudInfra()
		if err != nil || bi == nil {
			return nil, platformType, err
		}
		return bi, platformType, nil
	default:
		return nil, platformType, nil
	}
}
