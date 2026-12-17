// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0
//
// baremetal_isolated.go creates baremetal primary-network containers on
// ovnk-e2e-isolated.
//
// Specs ask for ostestbm_net. Host networking would give every one of those
// containers the hypervisor's IP and MAC, and a link change would hit the
// hypervisor. They are created through the normal container engine on
// ovnk-e2e-isolated, an unmanaged podman network on the machine network
// bridge, with addresses from the e2e primary IP allocator.
//
// frr and lbclient are pre-created on ostestbm_net and are not created here.
// Secondary containers stay in the hypervisor netns.
package infraprovider

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"

	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/util"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/allocators"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/api"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/engine/container/network"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/kubernetes/test/e2e/framework"
	utilsnet "k8s.io/utils/net"
)

const (
	// isolatedNetworkName is the podman network primary containers use.
	// It is deliberately not ostestbm_net, which belongs to the BGP pre-step
	// and is the name specs pass for the machine network.
	isolatedNetworkName = "ovnk-e2e-isolated"
)

// isolatedNetwork is ovnk-e2e-isolated as the engine addresses it.
var isolatedNetwork api.Network = &network.ContainerEngineNetwork{NetName: isolatedNetworkName}

// isolatedContainers creates primary-network containers on ovnk-e2e-isolated.
type isolatedContainers struct {
	// mu serializes create within this process. It does not order separate
	// test processes: the suite that creates these containers runs one spec
	// at a time, and each spec is its own process.
	mu              sync.Mutex
	runner          api.Runner
	machineNetwork  api.Network
	hostNetworkInfo *api.NetworkInterface
	// created names live on ovnk-e2e-isolated. Interface lookups still receive
	// ostestbm_net, so these names are resolved against isolatedNetwork.
	created map[string]struct{}
}

func newIsolatedContainers(r api.Runner, machineNetwork api.Network, hostNetworkInfo *api.NetworkInterface) *isolatedContainers {
	return &isolatedContainers{
		runner:          r,
		machineNetwork:  machineNetwork,
		hostNetworkInfo: hostNetworkInfo,
		created:         map[string]struct{}{},
	}
}

func (f *isolatedContainers) podman(args ...string) (string, error) {
	return f.runner.Run(containerRuntime, args...)
}

// isIsolated reports whether create placed this container on ovnk-e2e-isolated.
func (f *isolatedContainers) isIsolated(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.created[name]
	return ok
}

// create runs the creation sequence for one primary container: the dedicated
// network, then creation through the base provider's engine path with
// addresses from the e2e primary IP allocator.
func (f *isolatedContainers) create(ec api.ExternalContainer, base *baseContextProvider) (api.ExternalContainer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	wrap := func(err error) error { return fmt.Errorf("isolated container %s: %w", ec.Name, err) }
	nets, err := f.machineNetworks()
	if err != nil {
		return ec, wrap(err)
	}
	// 1. The dedicated network.
	if err := f.ensureNetwork(nets); err != nil {
		return ec, wrap(err)
	}
	// 2. Engine path, with addresses from the e2e primary IP allocator (its
	// reserved per-node range of the machine network, checked against the
	// node host addresses).
	isolatedEC := ec
	isolatedEC.Network = isolatedNetwork
	isolatedEC.IPv4, isolatedEC.IPv6 = "", ""
	node, err := f.allocationNode()
	if err != nil {
		return ec, wrap(err)
	}
	// One address per family the machine network has: a single-stack cluster
	// gets a single-stack container.
	for _, subnet := range nets {
		if utilsnet.IsIPv4(subnet.IP) {
			ip, err := allocators.NewPrimaryIPv4(node)
			if err != nil {
				return ec, wrap(fmt.Errorf("failed to allocate an IPv4 address from node %s: %w", node, err))
			}
			isolatedEC.IPv4 = ip.String()
		}
		if utilsnet.IsIPv6(subnet.IP) {
			ip, err := allocators.NewPrimaryIPv6(node)
			if err != nil {
				return ec, wrap(fmt.Errorf("failed to allocate an IPv6 address from node %s: %w", node, err))
			}
			isolatedEC.IPv6 = ip.String()
		}
	}
	// A gateway can retain the previous container's MAC after the next
	// spec reuses its IP. Keep the same MAC across those recreations.
	address := isolatedEC.IPv4
	if address == "" {
		address = isolatedEC.IPv6
	}
	mac := util.IPAddrToHWAddr(net.ParseIP(address))
	isolatedEC.RuntimeArgs = slices.Concat(isolatedEC.RuntimeArgs, []string{"--mac-address", mac.String()})
	created, err := base.CreateExternalContainer(isolatedEC)
	if err != nil {
		return created, wrap(err)
	}
	f.created[created.Name] = struct{}{}
	return created, nil
}

// machineNetworks returns every machine network subnet, one per IP family.
func (f *isolatedContainers) machineNetworks() ([]*net.IPNet, error) {
	v4, v6, err := f.machineNetwork.IPv4IPv6Subnets()
	if err != nil {
		return nil, fmt.Errorf("failed to read machine networks: %w", err)
	}
	var nets []*net.IPNet
	for _, cidr := range []string{v4, v6} {
		if cidr == "" {
			continue
		}
		_, subnet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid machine network %q: %w", cidr, err)
		}
		nets = append(nets, subnet)
	}
	if len(nets) == 0 {
		return nil, fmt.Errorf("machine network has no IPv4 or IPv6 CIDR")
	}
	return nets, nil
}

// allocationNode returns a node name to allocate the machine network
// addresses from: every node is on the same machine network, so any works.
// It reads the node from the kube API to keep this package independent of
// the deploymentconfig layer.
func (f *isolatedContainers) allocationNode() (string, error) {
	cs, err := framework.LoadClientset()
	if err != nil {
		return "", fmt.Errorf("failed to create kube client: %w", err)
	}
	nodes, err := cs.CoreV1().Nodes().List(context.Background(), metav1.ListOptions{Limit: 1})
	if err != nil {
		return "", fmt.Errorf("failed to list nodes: %w", err)
	}
	if len(nodes.Items) == 0 {
		return "", fmt.Errorf("cluster has no nodes")
	}
	return nodes.Items[0].Name, nil
}

// ensureNetwork creates ovnk-e2e-isolated over the machine network subnets if
// it is missing, and otherwise reuses it: only this code creates a network with
// that name, and each job gets its own hypervisor. The network attaches to the
// hypervisor interface that holds the machine network addresses
// (hostNetworkInfo, ostestbm on dev-scripts): if that isn't a bridge, attaching
// a container fails. It never modifies or removes an existing network.
func (f *isolatedContainers) ensureNetwork(nets []*net.IPNet) error {
	out, err := f.podman("network", "ls", "--format", "json")
	if err != nil {
		return fmt.Errorf("failed to list podman networks: %w (podman output: %s)", err, strings.TrimSpace(out))
	}
	var existing []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(out), &existing); err != nil {
		return fmt.Errorf("failed to parse podman networks: %w", err)
	}
	for _, n := range existing {
		if n.Name == isolatedNetworkName {
			return nil
		}
	}
	args := []string{"network", "create", "--driver", "bridge",
		"--opt", "com.docker.network.bridge.name=" + f.hostNetworkInfo.InfName,
		"--opt", "mode=unmanaged", "--opt", "no_default_route=true", "--disable-dns"}
	for _, subnet := range nets {
		if subnet.IP.To4() == nil {
			args = append(args, "--ipv6")
		}
		args = append(args, "--subnet", subnet.String())
	}
	args = append(args, isolatedNetworkName)
	if out, err := f.podman(args...); err != nil {
		return fmt.Errorf("could not create podman network %s in unmanaged mode on bridge %s with subnets %v: %w (podman output: %s)",
			isolatedNetworkName, f.hostNetworkInfo.InfName, nets, err, strings.TrimSpace(out))
	}
	framework.Logf("isolated container: created podman network %s", isolatedNetworkName)
	return nil
}
