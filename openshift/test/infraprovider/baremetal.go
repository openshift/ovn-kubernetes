// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package infraprovider

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"k8s.io/apimachinery/pkg/util/sets"

	configv1 "github.com/openshift/api/config/v1"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/api"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/engine/container"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/engine/container/network"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/engine/runner"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/engine/testcontext"
)

const (
	hypervisorNodeUser = "root"
	hypervisorSshport  = "22"
	// use network name created for attaching frr container with
	// cluster primary network as per changes in the link:
	// https://github.com/openshift/release/blob/db6697de61f4ae7e05c5a2db782a87c459e849bf/ci-operator/step-registry/baremetalds/e2e/ovn/bgp/pre/baremetalds-e2e-ovn-bgp-pre-commands.sh#L123-L124
	bmPrimaryNetworkName       = "ostestbm_net"
	frrContainerPrimaryNetIPv4 = "192.168.111.3"
	frrContainerPrimaryNetIPv6 = "fd2e:6f44:5dd8:c956::3"
	externalFRRContainerName   = "frr"

	bmSecondaryNetworkName = "secondarynetwork"
	// Secondary subnets must match the values in test/e2e/egressip.go
	// (secondaryIPV4Subnet / secondaryIPV6Subnet) because EgressIP tests
	// hardcode addresses from these ranges. The CI step that provisions
	// the baremetal secondary network must use the same subnets.
	bmSecondaryIPv4Subnet = "10.10.10.0/24"
	bmSecondaryIPv6Subnet = "2001:db8:abcd:1234::/64"

	// The external BGP server the upstream route advertisement E2Es expect is
	// created by contrib/kind.sh as a container named "bgpserver" on a network
	// named "bgpnet". Downstream the same role is filled by the agnhost container
	// deployed on its own macvlan network by the baremetalds-e2e-ovn-bgp-pre CI
	// step, so queries using the upstream names are redirected here.
	// ref: https://github.com/openshift/release/blob/master/ci-operator/step-registry/baremetalds/e2e/ovn/bgp/pre/baremetalds-e2e-ovn-bgp-pre-commands.sh
	upstreamBGPServerContainerName = "bgpserver"
	upstreamBGPServerNetworkName   = "bgpnet"
	bgpServerContainerName         = "agnhost"
	bgpServerNetworkName           = "agnhost_net"
	// agnhost_net is created with --ipam-driver=none and its addresses are
	// assigned by hand afterwards, so podman inspect reports nothing for them.
	// Spell them out explicitly, same as for the frr container.
	bgpServerNetSubnetIPv4 = "172.20.0.0/16"
	bgpServerNetSubnetIPv6 = "2001:db8:2::/64"
	bgpServerIPv4          = "172.20.0.100"
	bgpServerIPv6          = "2001:db8:2::100"
	// the external frr container is the default gateway of the agnhost container
	bgpServerNetFRRIPv4 = "172.20.0.2"
	bgpServerNetFRRIPv6 = "2001:db8:2::2"
)

// bgpServerNetwork describes the macvlan network the external BGP server is
// attached to on the hypervisor.
var bgpServerNetwork = &network.ContainerEngineNetwork{
	NetName: bgpServerNetworkName,
	Configs: []network.ContainerEngineNetworkConfig{
		{Subnet: bgpServerNetSubnetIPv4, Gateway: bgpServerNetFRRIPv4},
		{Subnet: bgpServerNetSubnetIPv6, Gateway: bgpServerNetFRRIPv6},
	},
}

// isBGPServerContainer reports whether name refers to the external BGP server,
// under either the upstream or the downstream name.
func isBGPServerContainer(name string) bool {
	return name == upstreamBGPServerContainerName || name == bgpServerContainerName
}

// isBGPServerNetwork reports whether name refers to the network the external
// BGP server is attached to, under either the upstream or the downstream name.
func isBGPServerNetwork(name string) bool {
	return name == upstreamBGPServerNetworkName || name == bgpServerNetworkName
}

type baremetalInfra struct {
	base                 *baseInfra
	secondaryNetwork     api.Network
	secondaryHostNetInfo *api.NetworkInterface
	// isolated creates primary-network containers with their own network
	// identity, see baremetal_isolated.go.
	isolated *isolatedContainers
}

// initializeBaremetalInfra sets up the hypervisor-backed provider.
func initializeBaremetalInfra(infra *configv1.Infrastructure) (*baremetalInfra, error) {
	// Initialize command runner for executing commands on hypervisor
	// (optional, may not be available)
	sshRunner, err := hypervisorSshCmdRunner()
	if err != nil {
		return nil, err
	}
	if sshRunner == nil {
		return nil, nil
	}

	// Verify SSH connectivity works
	if _, err := sshRunner.Run("echo", "connection test"); err != nil {
		return nil, fmt.Errorf("failed to check frr container status, connectivity check failed with hypervisor: %w", err)
	}

	h := &baseInfra{
		runner:             sshRunner,
		externalContainers: make(map[string]api.ExternalContainer),
		engine:             container.NewEngine("podman", sshRunner),
		primaryNetworkName: bmPrimaryNetworkName,
	}

	if infra.Spec.PlatformSpec.BareMetal == nil {
		return nil, fmt.Errorf("infrastructure platform type is BareMetal but BareMetal spec is nil")
	}

	// just mimic machine network with ContainerEngineNetwork to make it
	// compatibile with api.Network API.
	machineNetwork := &network.ContainerEngineNetwork{NetName: bmPrimaryNetworkName}
	var cidrs []network.ContainerEngineNetworkConfig
	for _, cidr := range infra.Spec.PlatformSpec.BareMetal.MachineNetworks {
		cidrs = append(cidrs, network.ContainerEngineNetworkConfig{Subnet: string(cidr)})
	}
	machineNetwork.Configs = cidrs
	h.machineNetwork = machineNetwork

	v4, v6, err := h.machineNetwork.IPv4IPv6Subnets()
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve primary network subnets: %w", err)
	}
	// Retrieve primary network interface from hypervisor instance
	h.hostNetworkInfo, err = findHypervisorNodeInterface(sshRunner, v4, v6)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve hypervisor node interface for machine network: %w", err)
	}
	// Open the external container port range (12000-65535/tcp) in the
	// hypervisor firewall once, instead of per-port during each test.
	if h.hostNetworkInfo != nil {
		if err := configureFirewallForExternalContainerPorts(sshRunner, h.hostNetworkInfo.InfName); err != nil {
			return nil, fmt.Errorf("failed to configure firewall for external container ports: %w", err)
		}
	}

	bm := &baremetalInfra{base: h}
	bm.isolated = newIsolatedContainers(sshRunner, h.machineNetwork, h.hostNetworkInfo)

	// Discover secondary network interface on hypervisor (optional).
	secondaryNetInfo, err := findHypervisorNodeInterface(sshRunner, bmSecondaryIPv4Subnet, bmSecondaryIPv6Subnet)
	if err == nil && secondaryNetInfo != nil {
		secondaryNet := &network.ContainerEngineNetwork{
			NetName: bmSecondaryNetworkName,
			Configs: []network.ContainerEngineNetworkConfig{
				{Subnet: bmSecondaryIPv4Subnet},
				{Subnet: bmSecondaryIPv6Subnet},
			}}
		bm.secondaryNetwork = secondaryNet
		bm.secondaryHostNetInfo = secondaryNetInfo
	}

	return bm, nil
}

func (ci *baremetalInfra) InfrastructureNetworkExclusions() (ipv4, ipv6 sets.Set[string]) {
	// The hypervisor is on the same machine network as the cluster nodes.
	return nil, nil
}

// enableSecondaryForwarding enables IPv4/IPv6 forwarding on the secondary
// network interface of each cluster node. On baremetal, these interfaces are
// pre-configured but may have forwarding disabled by default. The interface
// name is discovered per-node since it may differ across nodes.
func (ci *baremetalInfra) enableSecondaryForwarding(nodeNames []string, execNodeCmd func(nodeName string, cmd []string) (string, error)) error {
	if ci.secondaryNetwork == nil {
		return nil
	}
	for _, nodeName := range nodeNames {
		output, err := execNodeCmd(nodeName, []string{"ip", "-j", "addr"})
		if err != nil {
			return fmt.Errorf("failed to get addresses from node %s: %w", nodeName, err)
		}
		ifName, err := findInterfaceBySubnet(output, bmSecondaryIPv4Subnet, bmSecondaryIPv6Subnet)
		if err != nil {
			return fmt.Errorf("failed to parse addresses from node %s: %w", nodeName, err)
		}
		if ifName == "" {
			return fmt.Errorf("no secondary network interface found on node %s for subnets %s, %s", nodeName, bmSecondaryIPv4Subnet, bmSecondaryIPv6Subnet)
		}
		// The sysctl changes are runtime-only (lost on reboot) and are not reverted
		// at teardown, which is acceptable for CI nodes.
		for _, sysctl := range []string{
			fmt.Sprintf("net.ipv4.conf.%s.forwarding=1", ifName),
			fmt.Sprintf("net.ipv6.conf.%s.forwarding=1", ifName),
		} {
			if _, err := execNodeCmd(nodeName, []string{"sysctl", "-w", sysctl}); err != nil {
				return fmt.Errorf("failed to set %s on node %s: %w", sysctl, nodeName, err)
			}
		}
	}
	return nil
}

// findInterfaceBySubnet parses ip -j addr output and returns the interface
// name that has an address within one of the given subnets.
func findInterfaceBySubnet(ipAddrJSON, v4Subnet, v6Subnet string) (string, error) {
	var links []linkInfo
	if err := json.Unmarshal([]byte(ipAddrJSON), &links); err != nil {
		return "", fmt.Errorf("failed to parse ip addr JSON: %w", err)
	}
	for _, link := range links {
		for _, addr := range link.AddrInfo {
			if v4Subnet != "" {
				if ok, _ := ipInCIDR(addr.Local, v4Subnet); ok {
					return link.IfName, nil
				}
			}
			if v6Subnet != "" {
				if ok, _ := ipInCIDR(addr.Local, v6Subnet); ok {
					return link.IfName, nil
				}
			}
		}
	}
	return "", nil
}

func (ci *baremetalInfra) PrimaryNetwork() (api.Network, error) {
	return ci.base.PrimaryNetwork()
}

func (ci *baremetalInfra) GetNetwork(name string) (api.Network, error) {
	if name == bmSecondaryNetworkName && ci.secondaryNetwork != nil {
		return ci.secondaryNetwork, nil
	}
	if isBGPServerNetwork(name) {
		// agnhost_net is created with --ipam-driver=none, so the container
		// engine reports no subnets for it and the upstream name bgpnet does
		// not exist at all. Answer both from the static description.
		return bgpServerNetwork, nil
	}
	return ci.base.GetNetwork(name)
}

func (ci *baremetalInfra) ListNetworks() ([]string, error) {
	return ci.base.ListNetworks()
}

func (ci *baremetalInfra) ExecExternalContainerCommand(container api.ExternalContainer, cmd []string) (string, error) {
	return ci.base.ExecExternalContainerCommand(container, cmd)
}

func (ci *baremetalInfra) ExternalContainerPrimaryInterfaceName() string {
	return ci.base.ExternalContainerPrimaryInterfaceName()
}

func (ci *baremetalInfra) GetExternalContainerLogs(container api.ExternalContainer) (string, error) {
	return ci.base.GetExternalContainerLogs(container)
}

// GetExternalContainerContextProvider always returns the baremetal provider,
// with or without a secondary network, so that isolated containers
// are handled; every other call behaves like the base provider.
func (ci *baremetalInfra) GetExternalContainerContextProvider(context *testcontext.TestContext) api.ExternalContainerContextProvider {
	baseProvider := &baseContextProvider{
		parent: ci.base,
		engine: ci.base.engine.WithTestContext(context),
	}
	return &baremetalContextProvider{base: baseProvider, bm: ci}
}

// GetExternalContainerPort delegates to base and also configures the
// hypervisor firewall for the allocated port.
func (ci *baremetalInfra) GetExternalContainerPort() uint16 {
	return ci.base.GetExternalContainerPort()
}

// GetExternalContainerNetworkInterface handles isolated containers and the FRR
// container special cases, then delegates to base for everything else.
func (ci *baremetalInfra) GetExternalContainerNetworkInterface(ec api.ExternalContainer, network api.Network) (api.NetworkInterface, error) {
	if needsIsolation(ec.Name) {
		// Isolated containers are only on the dedicated network, whatever
		// network the spec asks about (usually PrimaryNetwork()).
		return ci.base.engine.GetExternalContainerNetworkInterface(ec, isolatedNetwork)
	}
	if ec.Name == externalFRRContainerName && network.Name() == bmPrimaryNetworkName {
		// frr container uses static ip configuration for ostestbm_net,
		// querying it with podman inspect returns empty values, so build
		// it explicitly.
		if ci.base.hostNetworkInfo == nil {
			return api.NetworkInterface{}, fmt.Errorf("can not find primary network gateway node for frr container")
		}
		return api.NetworkInterface{
				IPv4:        frrContainerPrimaryNetIPv4,
				IPv6:        frrContainerPrimaryNetIPv6,
				IPv4Gateway: ci.base.hostNetworkInfo.IPv4,
				IPv6Gateway: ci.base.hostNetworkInfo.IPv6,
				InfName:     "eth0",
				IPv4Prefix:  ci.base.hostNetworkInfo.IPv4Prefix,
				IPv6Prefix:  ci.base.hostNetworkInfo.IPv6Prefix},
			nil
	}
	if isBGPServerContainer(ec.Name) && isBGPServerNetwork(network.Name()) {
		// the agnhost container is statically addressed on agnhost_net too, so
		// podman inspect cannot report its addresses either.
		return api.NetworkInterface{
				IPv4:        bgpServerIPv4,
				IPv6:        bgpServerIPv6,
				IPv4Gateway: bgpServerNetFRRIPv4,
				IPv6Gateway: bgpServerNetFRRIPv6,
				InfName:     "eth0",
				IPv4Prefix:  bgpServerNetSubnetIPv4,
				IPv6Prefix:  bgpServerNetSubnetIPv6},
			nil
	}
	// Cached secondary network container: return IPs from cache with
	// secondary network prefix info.
	if network.Name() == bmSecondaryNetworkName && ci.secondaryHostNetInfo != nil {
		ci.base.mu.Lock()
		cached, isCached := ci.base.externalContainers[ec.Name]
		ci.base.mu.Unlock()
		if isCached {
			return api.NetworkInterface{
				IPv4:       cached.IPv4,
				IPv6:       cached.IPv6,
				IPv4Prefix: ci.secondaryHostNetInfo.IPv4Prefix,
				IPv6Prefix: ci.secondaryHostNetInfo.IPv6Prefix,
				InfName:    ci.secondaryHostNetInfo.InfName,
			}, nil
		}
	}
	return ci.base.GetExternalContainerNetworkInterface(ec, network)
}

// hypervisorSshCmdRunner creates an SSH runner for the baremetal hypervisor.
// Returns (nil, nil) when hypervisor access is not configured, for example
// when SHARED_DIR is unset or the required files are absent. This is
// expected when ovn-kubernetes-tests-ext runs with the list option
// outside a CI environment.
func hypervisorSshCmdRunner() (api.Runner, error) {
	ip, err := readSharedDirFile("server-ip", "hypervisor ip")
	if err != nil {
		return nil, err
	}
	if ip == "" {
		return nil, nil
	}

	// Find SSH key for hypervisor access
	sshKeyPath, err := findClusterProfileFile("equinix-ssh-key", "packet-ssh-key")
	if err != nil {
		return nil, err
	}
	if sshKeyPath == "" {
		return nil, nil
	}

	sshRunner, err := runner.NewSSHRunner(ip, hypervisorNodeUser, hypervisorSshport, sshKeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to create ssh runner for hypervisor: %w", err)
	}

	return sshRunner, nil
}

// findHypervisorNodeInterface retrieves attached interface for the matching subnets from the hypervisor node.
func findHypervisorNodeInterface(runner api.Runner, v4Subnet, v6Subnet string) (*api.NetworkInterface, error) {
	ipAddrCmdArgs := []string{"-j", "addr"}
	result, err := runner.Run("ip", ipAddrCmdArgs...)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve network links: %w", err)
	}

	var links []linkInfo
	if err := json.Unmarshal([]byte(result), &links); err != nil {
		return nil, fmt.Errorf("failed to parse network links: %w", err)
	}

	for _, link := range links {
		if netInfo := tryMatchLink(link, v4Subnet, v6Subnet); netInfo != nil {
			return netInfo, nil
		}
	}
	return nil, fmt.Errorf("no network interface found matching subnets v4=%s v6=%s", v4Subnet, v6Subnet)
}

func tryMatchLink(link linkInfo, v4Subnet, v6Subnet string) *api.NetworkInterface {
	netInterface := &api.NetworkInterface{}

	for _, addr := range link.AddrInfo {
		// Check for IPv4 match
		if v4Subnet != "" {
			if ok, _ := ipInCIDR(addr.Local, v4Subnet); ok {
				netInterface.IPv4 = addr.Local
				netInterface.IPv4Prefix = v4Subnet
			}
		}

		// Check for IPv6 match
		if v6Subnet != "" {
			if ok, _ := ipInCIDR(addr.Local, v6Subnet); ok {
				netInterface.IPv6 = addr.Local
				netInterface.IPv6Prefix = v6Subnet
			}
		}
	}

	// Only consider this link a match if we found all requested IPs
	hasV4Match := v4Subnet == "" || netInterface.IPv4 != ""
	hasV6Match := v6Subnet == "" || netInterface.IPv6 != ""

	if hasV4Match && hasV6Match {
		netInterface.InfName = link.IfName
		netInterface.MAC = link.Mac
		return netInterface
	}

	// Not a complete match, return nil
	return nil
}

// configureFirewallForExternalContainerPorts opens the external container port
// range (12000-65535/tcp) in the hypervisor firewall. The range matches the
// port allocator in the container engine. The rule is added as permanent and
// reloaded so it survives firewall restarts during the test run.
func configureFirewallForExternalContainerPorts(runner api.Runner, interfaceName string) error {
	zone, err := runner.Run("firewall-cmd", "--get-zone-of-interface="+interfaceName)
	if err != nil {
		return fmt.Errorf("failed to get firewall zone for interface %s: %w", interfaceName, err)
	}
	zone = strings.TrimSpace(zone)
	if _, err := runner.Run("firewall-cmd", "--zone="+zone, "--add-port=12000-65535/tcp", "--permanent"); err != nil {
		return fmt.Errorf("failed to add firewall port range 12000-65535/tcp to zone %s: %w", zone, err)
	}
	if _, err := runner.Run("firewall-cmd", "--reload"); err != nil {
		return fmt.Errorf("failed to reload firewall: %w", err)
	}
	return nil
}

// baremetalContextProvider wraps baseContextProvider with secondary network
// awareness and isolated containers. On baremetal, the secondary network is
// pre-configured by CI and containers use host networking, so network
// creation/deletion and network attach/detach are no-ops for it. Every
// secondary network shortcut applies only when that network exists; otherwise
// the call goes to the base provider exactly as without this wrapper.
// Attaching or detaching networks on isolated containers is not supported:
// those containers are created on the isolated network with their
// allocator-assigned addresses, and no spec attaches networks to them.
type baremetalContextProvider struct {
	base *baseContextProvider
	bm   *baremetalInfra
}

func (p *baremetalContextProvider) hasSecondaryNetwork() bool {
	return p.bm.secondaryNetwork != nil
}

func (p *baremetalContextProvider) CreateNetwork(name string, subnets ...string) (api.Network, error) {
	if name == bmSecondaryNetworkName && p.hasSecondaryNetwork() {
		return p.bm.secondaryNetwork, nil
	}
	return p.base.CreateNetwork(name, subnets...)
}

func (p *baremetalContextProvider) DeleteNetwork(network api.Network) error {
	if network.Name() == bmSecondaryNetworkName && p.hasSecondaryNetwork() {
		return nil
	}
	return p.base.DeleteNetwork(network)
}

func (p *baremetalContextProvider) CreateExternalContainer(ec api.ExternalContainer) (api.ExternalContainer, error) {
	if ec.Network != nil && ec.Network.Name() == bmPrimaryNetworkName && needsIsolation(ec.Name) {
		return p.bm.isolated.create(ec, p.base)
	}
	if ec.Network != nil && ec.Network.Name() == bmSecondaryNetworkName && p.hasSecondaryNetwork() {
		return p.bm.base.getOrCreateHostNetworkedContainer(ec, p.bm.secondaryHostNetInfo)
	}
	return p.base.CreateExternalContainer(ec)
}

func (p *baremetalContextProvider) DeleteExternalContainer(ec api.ExternalContainer) error {
	return p.base.DeleteExternalContainer(ec)
}

func (p *baremetalContextProvider) AttachNetwork(network api.Network, instance string) (api.NetworkInterface, error) {
	if needsIsolation(instance) {
		return api.NetworkInterface{}, fmt.Errorf("attaching network %q to isolated container %q is not supported", network.Name(), instance)
	}
	if network.Name() == bmSecondaryNetworkName && p.hasSecondaryNetwork() {
		return api.NetworkInterface{}, nil
	}
	return p.base.AttachNetwork(network, instance)
}

func (p *baremetalContextProvider) DetachNetwork(network api.Network, instance string) error {
	if needsIsolation(instance) {
		return fmt.Errorf("detaching network %q from isolated container %q is not supported", network.Name(), instance)
	}
	if network.Name() == bmSecondaryNetworkName && p.hasSecondaryNetwork() {
		return nil
	}
	return p.base.DetachNetwork(network, instance)
}

func ipInCIDR(ipStr, cidrStr string) (bool, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false, fmt.Errorf("invalid IP address: %q", ipStr)
	}
	_, ipNet, err := net.ParseCIDR(cidrStr)
	if err != nil {
		return false, err
	}
	return ipNet.Contains(ip), nil
}
