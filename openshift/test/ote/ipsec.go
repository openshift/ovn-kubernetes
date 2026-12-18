package ote

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	g "github.com/onsi/ginkgo/v2"
	o "github.com/onsi/gomega"

	exutil "github.com/openshift/origin/test/extended/util"
	"github.com/ovn-kubernetes/ovn-kubernetes/openshift/pkg/ote/testdata"
	oteutils "github.com/ovn-kubernetes/ovn-kubernetes/openshift/pkg/ote/utils"

	e2e "k8s.io/kubernetes/test/e2e/framework"
	e2enode "k8s.io/kubernetes/test/e2e/framework/node"
)

var _ = g.Describe("[sig-network][Feature:IPsec][Suite:openshift/network/ipsec] SDN IPsec", func() {
	var oc = exutil.NewCLI("networking-ipsec")

	g.It("[JIRA:Networking][OTP] 80232-After node rebooting IPSec pod2pod connection should work", g.Label("Disruptive"), func() {
		ipsecState := oteutils.CheckIPsec(oc)
		if ipsecState == "Disabled" {
			g.Skip("IPsec not enabled, skipping test")
		}
		if ipsecState != "Full" {
			g.Skip("IPSec mode is not Full, skipping test")
		}

		testdataDir := testdata.FixturePath("networking")
		helloDaemonset := filepath.Join(testdataDir, "hello-pod-daemonset.yaml")
		ns := oc.Namespace()

		g.By("Verify IPSec loaded")
		nodes, err := oteutils.GetAllNodesbyOSType(oc, "linux")
		o.Expect(err).NotTo(o.HaveOccurred())
		e2e.Logf("The cluster has %v nodes", len(nodes))

		g.By("Get one worker node for rebooting")
		workerNode, err := oteutils.GetFirstWorkerNode(oc)
		o.Expect(err).NotTo(o.HaveOccurred())
		if oteutils.IsHypershiftHostedCluster(oc) {
			oteutils.VerifyIPSecLoadedInContainers(oc, len(nodes))
		} else {
			oteutils.VerifyIPSecLoaded(oc, nodes[0], len(nodes))
		}

		g.By("Verify ipsec pods running before node rebooting")
		err = oteutils.WaitForPodWithLabelReady(oc, "openshift-ovn-kubernetes", "app=ovn-ipsec")
		o.Expect(err).NotTo(o.HaveOccurred())

		g.By("Create hello-pod-daemonset")
		oteutils.CreateResourceFromFile(oc, ns, helloDaemonset)
		err = oteutils.WaitForPodWithLabelReady(oc, ns, "name=hello-pod")
		o.Expect(err).NotTo(o.HaveOccurred(), "hello pods not ready before reboot")

		g.By("Check pod connectivity across nodes before reboot")
		o.Expect(oteutils.VerifyPodConnCrossNodesSpecNS(oc, ns, "name=hello-pod")).Should(o.BeTrue(), "Pod connectivity check failed before reboot")

		g.By("Reboot the worker node")
		g.DeferCleanup(func() {
			oteutils.CheckNodeStatus(oc, workerNode, "Ready")
		})
		oteutils.RebootNode(oc, workerNode)
		oteutils.CheckNodeStatus(oc, workerNode, "NotReady")
		oteutils.CheckNodeStatus(oc, workerNode, "Ready")

		g.By("Wait for test pods to be running after reboot")
		err = oteutils.WaitForPodWithLabelReady(oc, ns, "name=hello-pod")
		o.Expect(err).NotTo(o.HaveOccurred(), "hello pods not ready after reboot")

		g.By("Verify IPSec loaded after node reboot")
		if oteutils.IsHypershiftHostedCluster(oc) {
			oteutils.VerifyIPSecLoadedInContainers(oc, len(nodes))
		} else {
			oteutils.VerifyIPSecLoaded(oc, nodes[0], len(nodes))
		}

		g.By("Verify ipsec pods running after node reboot")
		err = oteutils.WaitForPodWithLabelReady(oc, "openshift-ovn-kubernetes", "app=ovn-ipsec")
		o.Expect(err).NotTo(o.HaveOccurred())

		g.By("Check pod connectivity across nodes after reboot")
		o.Expect(oteutils.VerifyPodConnCrossNodesSpecNS(oc, ns, "name=hello-pod")).Should(o.BeTrue(), "Pod connectivity check failed after reboot")
	})

	g.It("[JIRA:Networking][OTP] 67474-69176-IPSec tunnel up after restart or reboot node", g.Label("Serial", "Disruptive"), func() {
		rightIP, rightNode, _, _, leftIP, _, nodeCert, _ := setupIPsecNS(oc)

		g.By("Configure nmstate ipsec policy")
		oteutils.CreateIPsecNMStateCR(oc)
		g.DeferCleanup(func() {
			oteutils.DeleteIPsecNMStateCR(oc)
		})

		policyName := "ipsec-policy-transport-69176"
		tunnelName := "ipsec-transport-69176"
		g.DeferCleanup(func() {
			oteutils.RemoveIPSecNNCP(oc, policyName, tunnelName, rightNode)
		})
		oteutils.ConfigIPSecNNCP(oc, policyName, rightIP, rightNode, tunnelName, leftIP, nodeCert, "transport")

		g.By("Verify IPSec tunnel is up")
		oteutils.VerifyIPSecTunnelUp(oc, rightNode, rightIP, leftIP, "transport")

		g.By("Reboot node with IPSec NS configured")
		g.DeferCleanup(func() {
			oteutils.CheckNodeStatus(oc, rightNode, "Ready")
		})
		oteutils.RebootNode(oc, rightNode)
		oteutils.CheckNodeStatus(oc, rightNode, "NotReady")
		oteutils.CheckNodeStatus(oc, rightNode, "Ready")

		g.By("Verify IPSec tunnel restored after reboot")
		o.Eventually(func() bool {
			cmd := fmt.Sprintf("ip xfrm policy get src %s dst %s dir out ; ip xfrm policy get src %s dst %s dir in", oteutils.IpsecHostCIDR(rightIP), oteutils.IpsecHostCIDR(leftIP), oteutils.IpsecHostCIDR(leftIP), oteutils.IpsecHostCIDR(rightIP))
			ipXfrmPolicy, ipsecErr := oteutils.DebugNodeWithChroot(oc, rightNode, "/bin/bash", "-c", cmd)
			return ipsecErr == nil && strings.Contains(ipXfrmPolicy, "transport")
		}, "300s", "30s").Should(o.BeTrue(), "IPSec tunnel connection was not restored after reboot")

		g.By("Start tcpdump on ipsec right node")
		phyInf, nicError := oteutils.GetSnifPhyInf(oc, rightNode)
		o.Expect(nicError).NotTo(o.HaveOccurred())
		oteutils.SetNamespacePrivileged(oc, oc.Namespace())
		g.DeferCleanup(func() {
			oteutils.RecoverNamespaceRestricted(oc, oc.Namespace())
		})
		tcpdumpCmd := fmt.Sprintf("timeout 60s tcpdump -c 4 -nni %s esp and dst %s", phyInf, leftIP)
		cmdTcpdump, cmdOutput, _, err := oc.AsAdmin().WithoutNamespace().Run("debug").Args("-n", "default", "node/"+rightNode, "--", "bash", "-c", tcpdumpCmd).Background()
		o.Expect(err).NotTo(o.HaveOccurred())
		defer cmdTcpdump.Process.Kill()

		time.Sleep(5 * time.Second)
		g.By("Verify ICMP between nodes is encrypted by ESP")
		pingCmd := fmt.Sprintf("ping -c4 %s &", leftIP)
		_, err = oteutils.DebugNodeWithChroot(oc, rightNode, "bash", "-c", pingCmd)
		o.Expect(err).NotTo(o.HaveOccurred())
		cmdTcpdump.Wait()
		e2e.Logf("tcpdump output: %s", cmdOutput.String())
		o.Expect(cmdOutput.String()).To(o.ContainSubstring("ESP"))
	})

	g.It("[JIRA:Networking][OTP] 69178-38873-Tunnel mode setup and teardown via nmstate config", g.Label("Serial", "Disruptive"), func() {
		_, _, rightIP2, rightNode2, leftIP, leftNode, _, nodeCert2 := setupIPsecNS(oc)

		g.By("Configure nmstate ipsec policy")
		oteutils.CreateIPsecNMStateCR(oc)
		g.DeferCleanup(func() {
			oteutils.DeleteIPsecNMStateCR(oc)
		})

		policyName := "ipsec-policy-tunnel-69178"
		tunnelName := "plutoTunnelVM"
		nncpRemoved := false
		g.DeferCleanup(func() {
			if !nncpRemoved {
				oteutils.RemoveIPSecNNCP(oc, policyName, tunnelName, rightNode2)
			}
		})
		oteutils.ConfigIPSecNNCP(oc, policyName, rightIP2, rightNode2, tunnelName, leftIP, nodeCert2, "tunnel")

		g.By("Verify IPSec tunnel is up")
		oteutils.VerifyIPSecTunnelUp(oc, rightNode2, rightIP2, leftIP, "tunnel")

		g.By("Start tcpdump on ipsec right node")
		phyInf, nicError := oteutils.GetSnifPhyInf(oc, rightNode2)
		o.Expect(nicError).NotTo(o.HaveOccurred())
		oteutils.SetNamespacePrivileged(oc, oc.Namespace())
		g.DeferCleanup(func() {
			oteutils.RecoverNamespaceRestricted(oc, oc.Namespace())
		})
		tcpdumpCmd := fmt.Sprintf("timeout 60s tcpdump -c 4 -nni %s esp and dst %s", phyInf, leftIP)
		cmdTcpdump, cmdOutput, _, err := oc.AsAdmin().WithoutNamespace().Run("debug").Args("-n", "default", "node/"+rightNode2, "--", "bash", "-c", tcpdumpCmd).Background()
		o.Expect(err).NotTo(o.HaveOccurred())
		defer cmdTcpdump.Process.Kill()

		time.Sleep(5 * time.Second)
		g.By("Verify ICMP encrypted by ESP")
		pingCmd := fmt.Sprintf("ping -c4 %s &", leftIP)
		_, err = oteutils.DebugNodeWithChroot(oc, rightNode2, "bash", "-c", pingCmd)
		o.Expect(err).NotTo(o.HaveOccurred())
		cmdTcpdump.Wait()
		e2e.Logf("tcpdump output: %s", cmdOutput.String())
		o.Expect(cmdOutput.String()).To(o.ContainSubstring("ESP"))

		g.By("Remove IPSec interface")
		oteutils.RemoveIPSecNNCP(oc, policyName, tunnelName, rightNode2)
		nncpRemoved = true

		g.By("Verify IPSec interface was removed from node")
		ifaceList, ifaceErr := oteutils.DebugNodeWithChroot(oc, rightNode2, "nmcli", "con", "show")
		o.Expect(ifaceErr).NotTo(o.HaveOccurred())
		o.Expect(ifaceList).NotTo(o.ContainSubstring(tunnelName))

		g.By("Verify the tunnel was torn down")
		oteutils.VerifyIPSecTunnelDown(oc, rightNode2, rightIP2, leftIP, "tunnel")

		g.By("Verify connectivity to peer node is not broken")
		cmd := fmt.Sprintf("ip x p flush; ip x s flush; sleep 2; ping -c4 %s", rightIP2)
		_, err = oteutils.DebugNodeWithChroot(oc, leftNode, "bash", "-c", cmd)
		o.Expect(err).NotTo(o.HaveOccurred())
	})
})

func setupIPsecNS(oc *exutil.CLI) (rightIP, rightNode, rightIP2, rightNode2, leftIP, leftNode, nodeCert, nodeCert2 string) {
	ipsecState := oteutils.CheckIPsec(oc)
	if ipsecState == "Disabled" {
		g.Skip("IPsec not enabled, skipping test")
	}

	nodeList, err := e2enode.GetReadySchedulableNodes(context.TODO(), oc.KubeFramework().ClientSet)
	o.Expect(err).NotTo(o.HaveOccurred())
	if len(nodeList.Items) < 3 {
		g.Skip("IPSec NS tests require 3 nodes, but the cluster has fewer")
	}

	g.By("Check libreswan packages on nodes")
	rpmOutput, err := oteutils.DebugNodeWithChroot(oc, nodeList.Items[0].Name, "bash", "-c", "rpm -qa | grep -i libreswan")
	o.Expect(err).NotTo(o.HaveOccurred())
	o.Expect(rpmOutput).To(o.ContainSubstring("libreswan-"))
	o.Expect(rpmOutput).To(o.ContainSubstring("NetworkManager-libreswan"))

	nodeNames := make([]string, 3)
	for i := 0; i < 3; i++ {
		nodeNames[i] = nodeList.Items[i].Name
	}
	sort.Strings(nodeNames)

	_, ip0 := oteutils.GetNodeIP(oc, nodeNames[0])
	_, ip1 := oteutils.GetNodeIP(oc, nodeNames[1])
	_, ip2 := oteutils.GetNodeIP(oc, nodeNames[2])

	rightIP = ip0
	rightIP2 = ip1
	leftIP = ip2
	rightNode = oteutils.GetNodeNameByIPv4(oc, rightIP)
	rightNode2 = oteutils.GetNodeNameByIPv4(oc, rightIP2)
	leftNode = oteutils.GetNodeNameByIPv4(oc, leftIP)
	nodeCert = oteutils.IPsecCertName(rightIP)
	nodeCert2 = oteutils.IPsecCertName(rightIP2)

	o.Expect(rightNode).NotTo(o.BeEmpty(), "Could not find node for IP %s", rightIP)
	o.Expect(rightNode2).NotTo(o.BeEmpty(), "Could not find node for IP %s", rightIP2)
	o.Expect(leftNode).NotTo(o.BeEmpty(), "Could not find node for IP %s", leftIP)

	if !oteutils.IPsecCertsMCExists(oc) {
		g.By("Generate and deploy IPsec certificates")
		allIPs := []string{rightIP, rightIP2, leftIP}
		certs, certErr := oteutils.GenerateIPsecCerts(allIPs)
		o.Expect(certErr).NotTo(o.HaveOccurred(), "Failed to generate IPsec certificates")

		rightIPs := []string{rightIP, rightIP2}
		deployErr := oteutils.DeployIPsecCertsMachineConfig(oc, certs, leftIP, rightIPs)
		o.Expect(deployErr).NotTo(o.HaveOccurred(), "Failed to deploy IPsec certificates MachineConfig")
	} else {
		e2e.Logf("IPsec cert MachineConfig already present, skipping deployment")
	}

	return
}
