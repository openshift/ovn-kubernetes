// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package infraprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	configv1 "github.com/openshift/api/config/v1"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"

	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/util"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/api"
)

const (
	bmExGwNetworkName  = "xgw"
	bmExGwHostLinkName = "xgw-host"
	exGwPoolBits       = 4
	exGwFirewallPolicy = "ovn-exgw-forward"
)

type exGwIPAM struct {
	Gateway, IPRange string
}

func (bm *baremetalInfra) hasExternalGatewaySupport() bool {
	v4, v6, err := bm.base.machineNetwork.IPv4IPv6Subnets()
	if err != nil || (v4 == "" && v6 == "") {
		return false
	}
	for _, subnet := range []string{v4, v6} {
		if subnet == "" {
			continue
		}
		if _, err := reservedExGwIPAM(subnet); err != nil {
			return false
		}
	}
	return true
}

// OTE runs specs in separate processes. Reuse the prepared network between
// them, but leave incomplete or incompatible environments for manual cleanup.
func setupExternalGatewayNetwork(runner api.Runner, host *api.NetworkInterface, v4, v6 string) error {
	exists := make([]bool, 2)
	for i, probe := range []struct {
		command string
		args    []string
	}{
		{"podman", []string{"network", "exists", bmExGwNetworkName}},
		{"ip", []string{"link", "show", "dev", bmExGwHostLinkName}},
	} {
		_, err := runner.Run(probe.command, probe.args...)
		if err == nil {
			exists[i] = true
			continue
		}
		var status interface{ ExitStatus() int }
		if !errors.As(err, &status) || status.ExitStatus() != 1 {
			return err
		}
	}
	if exists[0] != exists[1] {
		return fmt.Errorf("incomplete gateway setup; remove residual xgw and xgw-host resources before retrying")
	}

	var pools [2]exGwIPAM
	args := []string{"network", "create", "-d", "macvlan", "-o", "parent=" + host.InfName}
	for i, subnet := range []string{v4, v6} {
		if subnet == "" {
			continue
		}
		pool, err := reservedExGwIPAM(subnet)
		if err != nil {
			return err
		}
		pools[i] = pool
		args = append(args, "--subnet", subnet, "--ip-range", pool.IPRange, "--gateway", pool.Gateway)
	}
	if v6 != "" {
		args = append(args, "--ipv6")
	}
	if exists[0] {
		return setupExGwInternet(runner, host.InfName, pools[0].IPRange, pools[1].IPRange)
	}
	if _, err := runner.Run("ip", "link", "add", bmExGwHostLinkName, "link", host.InfName, "type", "macvlan", "mode", "bridge"); err != nil {
		return err
	}
	if _, err := runner.Run("ip", "link", "set", "dev", bmExGwHostLinkName, "up"); err != nil {
		return err
	}

	for i, pool := range pools {
		if pool.Gateway == "" {
			continue
		}
		prefix := "/32"
		if i == 1 {
			prefix = "/128"
		}
		address := []string{"addr", "add", pool.Gateway + prefix, "dev", bmExGwHostLinkName}
		if i == 1 {
			address = append(address, "nodad")
		}
		if _, err := runner.Run("ip", address...); err != nil {
			return err
		}
		route := []string{"route", "add", pool.IPRange, "dev", bmExGwHostLinkName}
		if i == 1 {
			route = append([]string{"-6"}, route...)
		}
		if _, err := runner.Run("ip", route...); err != nil {
			return err
		}
	}
	if err := setupExGwInternet(runner, host.InfName, pools[0].IPRange, pools[1].IPRange); err != nil {
		return err
	}
	args = append(args, bmExGwNetworkName)
	_, err := runner.Run("podman", args...)
	return err
}

// The sibling supplies a default gateway without routing the whole machine
// subnet through it. Forwarding and NAT are restricted to Podman's small pools.
func setupExGwInternet(runner api.Runner, parent, v4, v6 string) error {
	if v4 != "" {
		if err := ensureExGwForwarding(runner, "net.ipv4.ip_forward"); err != nil {
			return err
		}
	}
	if v6 != "" {
		if err := preserveExGwUplinkRA(runner, parent); err != nil {
			return err
		}
		if err := ensureExGwForwarding(runner, "net.ipv6.conf.all.forwarding"); err != nil {
			return err
		}
	}
	zone, err := firewallParentZone(runner, parent)
	if err != nil {
		return err
	}
	policy := "--policy=" + exGwFirewallPolicy
	for _, args := range [][]string{
		{policy, "--add-ingress-zone=" + zone}, {policy, "--add-egress-zone=ANY"},
		{"--zone=" + zone, "--add-interface=" + bmExGwHostLinkName},
	} {
		if _, err := runner.Run("firewall-cmd", args...); err != nil {
			return err
		}
	}
	for i, pool := range []string{v4, v6} {
		if pool == "" {
			continue
		}
		family, bin := "ipv4", "iptables"
		if i == 1 {
			family, bin = "ipv6", "ip6tables"
		}
		for _, action := range []string{"accept", "masquerade"} {
			rule := fmt.Sprintf("rule family=%q source address=%q %s", family, pool, action)
			if _, err := runner.Run("firewall-cmd", policy, "--add-rich-rule="+rule); err != nil {
				return err
			}
		}
		for _, args := range [][]string{
			{"-I", "FORWARD", "-s", pool, "-j", "ACCEPT"}, {"-I", "FORWARD", "-d", pool, "-j", "ACCEPT"},
		} {
			check := append([]string(nil), args...)
			check[0] = "-C"
			if _, err := runner.Run(bin, check...); err != nil {
				var status interface{ ExitStatus() int }
				if !errors.As(err, &status) || status.ExitStatus() != 1 {
					return err
				}
				if _, err := runner.Run(bin, args...); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func prepareExGwFirewallPolicy(runner api.Runner) error {
	policies, err := runner.Run("firewall-cmd", "--permanent", "--get-policies")
	if err != nil {
		return err
	}
	if sets.New(strings.Fields(policies)...).Has(exGwFirewallPolicy) {
		return nil
	}

	if _, err := runner.Run("firewall-cmd", "--permanent", "--new-policy="+exGwFirewallPolicy); err != nil {
		return fmt.Errorf("create gateway firewall policy (remove residual %s policy before retrying): %w", exGwFirewallPolicy, err)
	}
	_, err = runner.Run("firewall-cmd", "--permanent", "--policy="+exGwFirewallPolicy, "--set-target=CONTINUE")
	return err
}

func validateExGwClusterAddresses(infra *configv1.Infrastructure, nodeClient coreclient.NodeInterface, runner api.Runner, subnets ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodes, err := nodeClient.List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list nodes before reserving gateway addresses: %w", err)
	}
	links, err := hypervisorNetworkLinks(runner)
	if err != nil {
		return fmt.Errorf("discover hypervisor addresses before reserving gateway pool: %w", err)
	}
	var assigned []string
	for _, link := range links {
		// Later spec processes reuse our own gateway address.
		if link.IfName == bmExGwHostLinkName {
			continue
		}
		for _, address := range link.AddrInfo {
			assigned = append(assigned, address.Local)
		}
	}
	if spec := infra.Spec.PlatformSpec.BareMetal; spec != nil {
		for _, ip := range append(append([]configv1.IP(nil), spec.APIServerInternalIPs...), spec.IngressIPs...) {
			assigned = append(assigned, string(ip))
		}
	}
	if infra.Status.PlatformStatus != nil && infra.Status.PlatformStatus.BareMetal != nil {
		status := infra.Status.PlatformStatus.BareMetal
		assigned = append(assigned, status.APIServerInternalIPs...)
		assigned = append(assigned, status.IngressIPs...)
	}
	for _, node := range nodes.Items {
		for _, address := range node.Status.Addresses {
			assigned = append(assigned, address.Address)
		}
		if _, present := node.Annotations[util.OVNNodeHostCIDRs]; present {
			addresses, err := util.ParseNodeHostCIDRsDropNetMask(&node)
			if err != nil {
				return fmt.Errorf("parse node %s host CIDRs: %w", node.Name, err)
			}
			assigned = append(assigned, addresses.UnsortedList()...)
		}
		// The annotation includes additional primary addresses on dual-stack nodes.
		if annotation := node.Annotations["k8s.ovn.org/node-primary-ifaddr"]; annotation != "" {
			var addresses map[string]string
			if err := json.Unmarshal([]byte(annotation), &addresses); err != nil {
				return fmt.Errorf("parse primary addresses on node %s: %w", node.Name, err)
			}
			for _, cidr := range addresses {
				if cidr == "" {
					continue
				}
				ip, _, err := net.ParseCIDR(cidr)
				if err != nil {
					return fmt.Errorf("parse node %s primary address %q: %w", node.Name, cidr, err)
				}
				assigned = append(assigned, ip.String())
			}
		}
	}
	for _, subnet := range subnets {
		if subnet == "" {
			continue
		}
		ipam, err := reservedExGwIPAM(subnet)
		if err != nil {
			return fmt.Errorf("calculate gateway reservation for subnet %s: %w", subnet, err)
		}
		_, pool, err := net.ParseCIDR(ipam.IPRange)
		if err != nil {
			return fmt.Errorf("parse gateway pool %q for collision check: %w", ipam.IPRange, err)
		}
		gatewayIP := net.ParseIP(ipam.Gateway)
		for _, address := range assigned {
			ip := net.ParseIP(address)
			if ip.Equal(gatewayIP) || pool.Contains(ip) {
				return fmt.Errorf("hypervisor, node or VIP address %s conflicts with gateway %s or pool %s", address, ipam.Gateway, pool)
			}
		}
	}
	return nil
}

func reservedExGwIPAM(subnet string) (exGwIPAM, error) {
	_, ipNet, err := net.ParseCIDR(subnet)
	if err != nil {
		return exGwIPAM{}, fmt.Errorf("invalid subnet %q: %w", subnet, err)
	}
	ones, bits := ipNet.Mask.Size()
	hostBits := bits - ones
	// Need room for the host gateway plus a 16-address container pool.
	if hostBits < exGwPoolBits+1 {
		return exGwIPAM{}, fmt.Errorf("subnet %s too small for EG IPAM (need at least %d host bits)", subnet, exGwPoolBits+1)
	}
	rangePrefix := bits - exGwPoolBits

	poolStart := make(net.IP, bits/8)
	if bits == 32 {
		copy(poolStart, ipNet.IP.To4())
	} else {
		copy(poolStart, ipNet.IP.To16())
	}
	for b := exGwPoolBits; b < hostBits; b++ {
		byteIdx := len(poolStart) - 1 - b/8
		poolStart[byteIdx] |= 1 << (b % 8)
	}

	gw := decIP(poolStart)
	return exGwIPAM{
		Gateway: gw.String(),
		IPRange: fmt.Sprintf("%s/%d", poolStart.String(), rangePrefix),
	}, nil
}

func decIP(ip net.IP) net.IP {
	out := make(net.IP, len(ip))
	copy(out, ip)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]--
		if out[i] != 0xff {
			break
		}
	}
	return out
}

func preserveExGwUplinkRA(runner api.Runner, parent string) error {
	forwarding, err := runner.Run("sysctl", "-n", "net.ipv6.conf.all.forwarding")
	if err != nil {
		return fmt.Errorf("read global IPv6 forwarding: %w", err)
	}
	switch strings.TrimSpace(forwarding) {
	case "1":
		return nil
	case "0":
	default:
		return fmt.Errorf("invalid global IPv6 forwarding state %q", forwarding)
	}
	out, err := runner.Run("ip", "-6", "-j", "route", "show", "default")
	if err != nil {
		return fmt.Errorf("discover IPv6 uplinks: %w", err)
	}
	var routes []struct {
		Dev      string `json:"dev"`
		Nexthops []struct {
			Dev string `json:"dev"`
		} `json:"nexthops"`
	}
	if err := json.Unmarshal([]byte(out), &routes); err != nil {
		return fmt.Errorf("decode IPv6 uplinks: %w", err)
	}
	devices := sets.New(parent)
	for _, route := range routes {
		if route.Dev != "" {
			devices.Insert(route.Dev)
		}
		for _, hop := range route.Nexthops {
			if hop.Dev != "" {
				devices.Insert(hop.Dev)
			}
		}
	}
	for _, dev := range sets.List(devices) {
		key := "net/ipv6/conf/" + dev + "/accept_ra"
		value, err := runner.Run("sysctl", "-n", key)
		if err != nil {
			return fmt.Errorf("read IPv6 RA policy on %s: %w", dev, err)
		}
		switch strings.TrimSpace(value) {
		case "0", "2":
		case "1":
			forwarding, err := runner.Run("sysctl", "-n", "net/ipv6/conf/"+dev+"/forwarding")
			if err != nil {
				return fmt.Errorf("read IPv6 forwarding on %s: %w", dev, err)
			}
			switch strings.TrimSpace(forwarding) {
			case "1":
				continue
			case "0":
			default:
				return fmt.Errorf("invalid IPv6 forwarding state on %s: %q", dev, forwarding)
			}
			if _, err := runner.Run("sysctl", "-w", key+"=2"); err != nil {
				return fmt.Errorf("preserve IPv6 RAs on %s: %w", dev, err)
			}
		default:
			return fmt.Errorf("invalid IPv6 RA policy %q on %s", value, dev)
		}
	}
	return nil
}

func ensureExGwForwarding(runner api.Runner, key string) error {
	if _, err := runner.Run("sysctl", "-w", key+"=1"); err != nil {
		return fmt.Errorf("enable %s: %w", key, err)
	}
	return nil
}

// Preserve the command status separately from SSH errors. Only an unassigned
// interface (exit 2 and "no zone") should fall back to the default zone.
func firewallParentZone(runner api.Runner, iface string) (string, error) {
	const script = `output=$(LC_ALL=C firewall-cmd "$@" 2>&1)
status=$?
printf '%s\n%s\n' "$status" "$output"`
	out, err := runner.Run("sh", "-c", script, "firewall-cmd", "--get-zone-of-interface="+iface)
	if err != nil {
		return "", fmt.Errorf("query firewall zone for %s: %w", iface, err)
	}
	status, output, ok := strings.Cut(out, "\n")
	code, err := strconv.Atoi(status)
	if !ok || err != nil || code < 0 || code > 255 {
		return "", fmt.Errorf("invalid firewall zone response for %s: %q", iface, out)
	}
	zone := strings.TrimSpace(output)
	if code != 2 || zone != "no zone" {
		if code != 0 || zone == "" || zone == "no zone" {
			return "", fmt.Errorf("get firewall zone for %s: exit %d: %s", iface, code, zone)
		}
		return zone, nil
	}
	zone, err = runner.Run("firewall-cmd", "--get-default-zone")
	if err != nil {
		return "", fmt.Errorf("get default firewall zone for %s: %w", iface, err)
	}
	zone = strings.TrimSpace(zone)
	if zone == "" || zone == "no zone" {
		return "", fmt.Errorf("empty default firewall zone for %s", iface)
	}
	return zone, nil
}
