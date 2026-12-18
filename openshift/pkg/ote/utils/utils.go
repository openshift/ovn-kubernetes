package oteutils

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"time"

	o "github.com/onsi/gomega"
	exutil "github.com/openshift/origin/test/extended/util"
	"k8s.io/apimachinery/pkg/util/wait"
	e2e "k8s.io/kubernetes/test/e2e/framework"
	e2enode "k8s.io/kubernetes/test/e2e/framework/node"
	e2eoutput "k8s.io/kubernetes/test/e2e/framework/pod/output"
	netutils "k8s.io/utils/net"
)

func ApplyResourceFromTemplateByAdmin(oc *exutil.CLI, parameters ...string) error {
	var configFile string
	err := wait.Poll(3*time.Second, 15*time.Second, func() (bool, error) {
		output, err := oc.AsAdmin().Run("process").Args(parameters...).OutputToFile(GetRandomString() + "resource.json")
		if err != nil {
			e2e.Logf("the err:%v, and try next round", err)
			return false, nil
		}
		configFile = output
		return true, nil
	})
	o.Expect(err).NotTo(o.HaveOccurred(), fmt.Sprintf("as admin fail to process %v", parameters))

	e2e.Logf("the file of resource is %s", configFile)
	return oc.WithoutNamespace().AsAdmin().Run("apply").Args("-f", configFile).Execute()
}

func GetRandomString() string {
	chars := "abcdefghijklmnopqrstuvwxyz0123456789"
	seed := rand.New(rand.NewSource(time.Now().UnixNano()))
	buffer := make([]byte, 8)
	for index := range buffer {
		buffer[index] = chars[seed.Intn(len(chars))]
	}
	return string(buffer)
}

func Contains(s []string, str string) bool {
	for _, v := range s {
		if v == str {
			return true
		}
	}

	return false
}

func CheckIPStackType(oc *exutil.CLI) string {
	svcNetwork, err := oc.WithoutNamespace().AsAdmin().Run("get").Args("network.operator", "cluster", "-o=jsonpath={.spec.serviceNetwork}").Output()
	o.Expect(err).NotTo(o.HaveOccurred())
	if strings.Count(svcNetwork, ":") >= 2 && strings.Count(svcNetwork, ".") >= 2 {
		return "dualstack"
	} else if strings.Count(svcNetwork, ":") >= 2 {
		return "ipv6single"
	} else if strings.Count(svcNetwork, ".") >= 2 {
		return "ipv4single"
	}
	return ""
}

// For normal user to create resources in the specified namespace from the file (not template)
func CreateResourceFromFile(oc *exutil.CLI, ns, file string) {
	err := oc.AsAdmin().WithoutNamespace().Run("create").Args("-f", file, "-n", ns).Execute()
	o.Expect(err).NotTo(o.HaveOccurred())
}

func WaitForPodWithLabelReady(oc *exutil.CLI, ns, label string) error {
	return wait.Poll(5*time.Second, 5*time.Minute, func() (bool, error) {
		status, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("pod", "-n", ns, "-l", label, "-ojsonpath={.items[*].status.conditions[?(@.type==\"Ready\")].status}").Output()
		e2e.Logf("the Ready status of pod is %v", status)
		if err != nil || status == "" {
			e2e.Logf("failed to get pod status: %v, retrying...", err)
			return false, nil
		}
		if strings.Contains(status, "False") {
			e2e.Logf("the pod Ready status not met; wanted True but got %v, retrying...", status)
			return false, nil
		}
		return true, nil
	})
}

// Return IPv6 and IPv4 in vars respectively for Dual Stack and IPv4/IPv6 in 2nd var for single stack Clusters, and var1 will be nil in those cases
func GetNodeIP(oc *exutil.CLI, nodeName string) (string, string) {
	ipStack := CheckIPStackType(oc)
	if (ipStack == "ipv6single") || (ipStack == "ipv4single") {
		e2e.Logf("Its a Single Stack Cluster, either IPv4 or IPv6")
		InternalIP, err := oc.AsAdmin().Run("get").Args("node", nodeName, "-o=jsonpath={.status.addresses[?(@.type==\"InternalIP\")].address}").Output()
		o.Expect(err).NotTo(o.HaveOccurred())
		e2e.Logf("The node's Internal IP is %q", InternalIP)
		return "", InternalIP
	}
	e2e.Logf("Its a Dual Stack Cluster")
	addresses, err := oc.AsAdmin().Run("get").Args("node", nodeName, "-o=jsonpath={.status.addresses[?(@.type==\"InternalIP\")].address}").Output()
	o.Expect(err).NotTo(o.HaveOccurred())
	internalIPs := strings.Fields(addresses)
	o.Expect(len(internalIPs)).To(o.BeNumerically(">=", 2), fmt.Sprintf("expected two InternalIPs on dual-stack node %s, got %q", nodeName, addresses))
	var v4, v6 string
	for _, ip := range internalIPs {
		if netutils.IsIPv6String(ip) && v6 == "" {
			v6 = ip
		} else if !netutils.IsIPv6String(ip) && v4 == "" {
			v4 = ip
		}
	}
	e2e.Logf("The node's InternalIPs are v6=%q v4=%q", v6, v4)
	return v6, v4
}

func GetPodName(oc *exutil.CLI, namespace string, label string) []string {
	var podName []string
	podNameAll, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("-n", namespace, "pod", "-l", label, "-ojsonpath={.items[*].metadata.name}").Output()
	o.Expect(err).NotTo(o.HaveOccurred())
	o.Expect(podNameAll).NotTo(o.BeEmpty(), fmt.Sprintf("no pod found in namespace %s with label %s", namespace, label))
	podName = strings.Split(podNameAll, " ")
	o.Expect(len(podName)).NotTo(o.BeEquivalentTo(0))
	e2e.Logf("The pod(s) are  %v ", podName)
	return podName
}

func CheckIPsec(oc *exutil.CLI) string {
	output, err := oc.WithoutNamespace().AsAdmin().Run("get").Args("network.operator", "cluster", "-o=jsonpath={.spec.defaultNetwork.ovnKubernetesConfig.ipsecConfig.mode}").Output()
	o.Expect(err).NotTo(o.HaveOccurred())
	if output == "" {
		// if have {} in 4.15+, that means it upgraded from previous version and with ipsec enabled.
		output, err = oc.WithoutNamespace().AsAdmin().Run("get").Args("network.operator", "cluster", "-o=jsonpath={.spec.defaultNetwork.ovnKubernetesConfig.ipsecConfig}").Output()
		o.Expect(err).NotTo(o.HaveOccurred())
	}
	e2e.Logf("The ipsec state is === %v ===", output)
	return output
}

func RebootNode(oc *exutil.CLI, nodeName string) {
	e2e.Logf("\nRebooting node %s....", nodeName)
	_, err1 := DebugNodeWithChroot(oc, nodeName, "shutdown", "-r", "+1")
	o.Expect(err1).NotTo(o.HaveOccurred())
}

func CheckNodeStatus(oc *exutil.CLI, nodeName string, expectedStatus string) {
	var expectedStatus1 string
	if expectedStatus == "Ready" {
		expectedStatus1 = "True"
	} else if expectedStatus == "NotReady" {
		expectedStatus1 = "Unknown"
	} else {
		err1 := fmt.Errorf("TBD supported node status")
		o.Expect(err1).NotTo(o.HaveOccurred())
	}
	err := wait.Poll(5*time.Second, 15*time.Minute, func() (bool, error) {
		statusOutput, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("nodes", nodeName, "-ojsonpath={.status.conditions[-1].status}").Output()
		if err != nil {
			e2e.Logf("\nGet node status with error : %v", err)
			return false, nil
		}
		e2e.Logf("Expect Node %s in state %v, kubelet status is %s", nodeName, expectedStatus, statusOutput)
		if statusOutput != expectedStatus1 {
			return false, nil
		}
		return true, nil
	})
	o.Expect(err).NotTo(o.HaveOccurred(), fmt.Sprintf("Node %s is not in expected status %s", nodeName, expectedStatus))
}

// GetPodIP returns IPv6 and IPv4 in vars in order on dual stack respectively and main IP in case of single stack (v4 or v6) in 1st var, and nil in 2nd var
func GetPodIP(oc *exutil.CLI, namespace string, podName string) (string, string) {
	ipStack := CheckIPStackType(oc)
	if (ipStack == "ipv6single") || (ipStack == "ipv4single") {
		podIP, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("pod", "-n", namespace, podName, "-o=jsonpath={.status.podIPs[0].ip}").Output()
		o.Expect(err).NotTo(o.HaveOccurred())
		e2e.Logf("The pod  %s IP in namespace %s is %q", podName, namespace, podIP)
		return podIP, ""
	} else if ipStack == "dualstack" {
		podIP1, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("pod", "-n", namespace, podName, "-o=jsonpath={.status.podIPs[1].ip}").Output()
		o.Expect(err).NotTo(o.HaveOccurred())
		e2e.Logf("The pod's %s 1st IP in namespace %s is %q", podName, namespace, podIP1)
		podIP2, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("pod", "-n", namespace, podName, "-o=jsonpath={.status.podIPs[0].ip}").Output()
		o.Expect(err).NotTo(o.HaveOccurred())
		e2e.Logf("The pod's %s 2nd IP in namespace %s is %q", podName, namespace, podIP2)
		if netutils.IsIPv6String(podIP1) {
			e2e.Logf("This is IPv4 primary dual stack cluster")
			return podIP1, podIP2
		}
		e2e.Logf("This is IPv6 primary dual stack cluster")
		return podIP2, podIP1
	}
	return "", ""
}

func WaitForNetworkOperatorState(oc *exutil.CLI, interval int, timeout int, expectedStatus string) {
	WaitForClusterOperatorState(oc, "network", interval, timeout, expectedStatus)
}

func WaitForClusterOperatorState(oc *exutil.CLI, co string, interval int, timeout int, expectedStatus string) {
	errCheck := wait.Poll(time.Duration(interval)*time.Second, time.Duration(timeout)*time.Minute, func() (bool, error) {
		output, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("co", co).Output()
		if err != nil {
			e2e.Logf("Fail to get clusteroperator network, error:%s. Trying again", err)
			return false, nil
		}
		if matched, _ := regexp.MatchString(expectedStatus, output); !matched {
			e2e.Logf("Network operator state is:%s", output)
			return false, nil
		}
		return true, nil
	})
	o.Expect(errCheck).NotTo(o.HaveOccurred(), fmt.Sprintf("Timed out waiting for the expected condition"))
}

// Check OVNK health: OVNK pods health and ovnkube-node DS health
func CheckOVNKState(oc *exutil.CLI) error {
	// check all OVNK pods
	WaitForPodWithLabelReady(oc, "openshift-ovn-kubernetes", "app=ovnkube-node")
	if !IsHypershiftHostedCluster(oc) {
		WaitForPodWithLabelReady(oc, "openshift-ovn-kubernetes", "app=ovnkube-control-plane")
	}
	// check ovnkube-node ds rollout status and confirm if rollout has triggered
	return wait.Poll(10*time.Second, 2*time.Minute, func() (bool, error) {
		status, err := oc.AsAdmin().WithoutNamespace().Run("rollout").Args("status", "-n", "openshift-ovn-kubernetes", "ds", "ovnkube-node", "--timeout", "5m").Output()
		o.Expect(err).NotTo(o.HaveOccurred())
		if strings.Contains(status, "rollout to finish") && strings.Contains(status, "successfully rolled out") {
			e2e.Logf("ovnkube rollout was triggerred and rolled out successfully")
			return true, nil
		}
		e2e.Logf("ovnkube rollout trigger hasn't happened yet. Trying again")
		return false, nil
	})
}

func GetNodeNameByIPv4(oc *exutil.CLI, nodeIPv4 string) (nodeName string) {
	nodeList, err := e2enode.GetReadySchedulableNodes(context.TODO(), oc.KubeFramework().ClientSet)
	o.Expect(err).NotTo(o.HaveOccurred())
	for _, node := range nodeList.Items {
		_, IPv4 := GetNodeIP(oc, node.Name)
		if IPv4 == nodeIPv4 {
			nodeName = node.Name
			break
		}
	}
	return nodeName
}

func VerifyPodConnCrossNodesSpecNS(oc *exutil.CLI, namespace, podLabel string) bool {
	pass := true
	pods := GetPodName(oc, namespace, podLabel)

	for _, srcPod := range pods {
		for _, targetPod := range pods {
			if targetPod != srcPod {
				podIP1, podIP2 := GetPodIP(oc, namespace, targetPod)
				e2e.Logf("Curling from pod: %s with IP: %s\n", srcPod, podIP1)
				_, err := e2eoutput.RunHostCmd(namespace, srcPod, "curl --connect-timeout 10 -s "+net.JoinHostPort(podIP1, "8080"))
				if err != nil {
					e2e.Logf("pods connection failed from %s to %s:8080", srcPod, podIP1)
					srcNode, err := GetPodNodeName(oc, namespace, srcPod)
					o.Expect(err).NotTo(o.HaveOccurred())
					dstNode, err := GetPodNodeName(oc, namespace, targetPod)
					o.Expect(err).NotTo(o.HaveOccurred())
					e2e.Logf("Checking the if the pods's located nodes in SchedulingDisabled or NotReady status.")
					output, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("node", srcNode, dstNode).Output()
					e2e.Logf("%s", output)
					o.Expect(err).NotTo(o.HaveOccurred())
					if strings.Contains(output, "SchedulingDisabled") || strings.Contains(output, "NotReady") {
						continue
					}
					e2e.Logf("pods connection failed between nodes %s and %s", srcNode, dstNode)
					pass = false
				}
				if podIP2 != "" {
					e2e.Logf("Curling from pod: %s with IP: %s\n", srcPod, podIP2)
					_, err := e2eoutput.RunHostCmd(namespace, srcPod, "curl --connect-timeout 10 -s "+net.JoinHostPort(podIP2, "8080"))
					if err != nil {
						e2e.Logf("pods connection failed from %s to %s:8080", srcPod, podIP2)
						srcNode, err := GetPodNodeName(oc, namespace, srcPod)
						o.Expect(err).NotTo(o.HaveOccurred())
						dstNode, err := GetPodNodeName(oc, namespace, targetPod)
						o.Expect(err).NotTo(o.HaveOccurred())
						e2e.Logf("Checking the if the pods's located nodes in SchedulingDisabled or NotReady status.")
						output, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("node", srcNode, dstNode).Output()
						e2e.Logf("%s", output)
						o.Expect(err).NotTo(o.HaveOccurred())
						if strings.Contains(output, "SchedulingDisabled") || strings.Contains(output, "NotReady") {
							continue
						}
						e2e.Logf("pods connection failed between nodes %s and %s", srcNode, dstNode)
						pass = false
					}
				}

			}
		}
	}
	e2e.Logf("The pods connection pass check is %v ", pass)
	return pass
}

func VerifyIPSecLoaded(oc *exutil.CLI, nodeName string, num int) {
	var expectedNum int
	if num == 0 {
		expectedNum = 0
	} else {
		expectedNum = (num - 1) * 2
	}
	cmd := `ipsec status | grep "Total IPsec connections"`
	// After node reboot, need to wait the IPSec connections loaded
	checkErr := wait.PollUntilContextTimeout(context.Background(), 10*time.Second, 120*time.Second, false, func(cxt context.Context) (bool, error) {
		out, err := DebugNodeWithChroot(oc, nodeName, "bash", "-c", cmd)
		e2e.Logf("Total  IPsec connection is : \n%s", out)
		return strings.Contains(out, fmt.Sprintf("active %v", expectedNum)), err
	})
	o.Expect(checkErr).NotTo(o.HaveOccurred(), "IPsec connections were not loaded completely!")
}

// get mcp status as per nodeType
func GetmcpStatus(oc *exutil.CLI, nodeRole string) error {
	return wait.Poll(60*time.Second, 15*time.Minute, func() (bool, error) {
		status, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("mcp", nodeRole, "-ojsonpath={.status.conditions[?(@.type=='Updating')].status}").Output()
		o.Expect(err).NotTo(o.HaveOccurred())
		e2e.Logf("\nCurrent mcp UPDATING Status is %s\n", status)
		if strings.Contains(status, "False") {
			e2e.Logf("\nmcp updated successfully ")
		} else {
			e2e.Logf("\nmcp is still in UPDATING state")
			return false, nil
		}
		return true, nil
	})
}

func VerifyIPSecLoadedInContainers(oc *exutil.CLI, num int) {
	e2e.Logf("The cluster is using IPSec containers")
	var expectedNum int
	if num == 0 {
		expectedNum = 0
	} else {
		expectedNum = (num - 1) * 2
	}
	cmd := `ipsec status | grep "Total IPsec connections"`
	ipsecNS := "openshift-ovn-kubernetes"
	// After node reboot, need to wait the IPSec connections loaded
	ipsecPods := GetPodName(oc, ipsecNS, "app=ovn-ipsec")
	o.Expect(len(ipsecPods) > 0).Should(o.BeTrue())

	checkErr := wait.PollUntilContextTimeout(context.Background(), 10*time.Second, 120*time.Second, false, func(cxt context.Context) (bool, error) {
		out, err := RemoteShPodWithBashSpecifyContainer(oc, ipsecNS, ipsecPods[0], "ovn-ipsec", cmd)
		e2e.Logf("Total  IPsec connection is : \n%s", out)
		return strings.Contains(out, fmt.Sprintf("active %v", expectedNum)), err
	})
	o.Expect(checkErr).NotTo(o.HaveOccurred(), "IPsec connections were not loaded completely!")
}

// --- Helper functions migrated from openshift-tests-private ---

// SshClient is a simple SSH client struct
type SshClient struct {
	User       string
	Host       string
	Port       int
	PrivateKey string
}

func (c *SshClient) Run(cmd string) error {
	sshCmd := fmt.Sprintf("ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i %s -p %d %s@%s '%s'",
		c.PrivateKey, c.Port, c.User, c.Host, cmd)
	_, err := exec.Command("bash", "-c", sshCmd).CombinedOutput()
	return err
}

func SetNamespacePrivileged(oc *exutil.CLI, namespace string) {
	err := oc.AsAdmin().WithoutNamespace().Run("label").Args("ns", namespace, "security.openshift.io/scc.podSecurityLabelSync=false", "--overwrite").Execute()
	o.Expect(err).NotTo(o.HaveOccurred())
	err = oc.AsAdmin().WithoutNamespace().Run("label").Args("ns", namespace, "pod-security.kubernetes.io/enforce=privileged", "--overwrite").Execute()
	o.Expect(err).NotTo(o.HaveOccurred())
}

func RecoverNamespaceRestricted(oc *exutil.CLI, namespace string) {
	_ = oc.AsAdmin().WithoutNamespace().Run("label").Args("ns", namespace, "pod-security.kubernetes.io/enforce=restricted", "--overwrite").Execute()
	_ = oc.AsAdmin().WithoutNamespace().Run("label").Args("ns", namespace, "security.openshift.io/scc.podSecurityLabelSync=true", "--overwrite").Execute()
}

func GetAllNodesbyOSType(oc *exutil.CLI, osType string) ([]string, error) {
	output, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("nodes", "-l", fmt.Sprintf("kubernetes.io/os=%s", osType), "-o=jsonpath={.items[*].metadata.name}").Output()
	if err != nil {
		return nil, err
	}
	if output == "" {
		return []string{}, nil
	}
	return strings.Split(output, " "), nil
}

func GetPodNodeName(oc *exutil.CLI, namespace string, podName string) (string, error) {
	nodeName, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("pod", "-n", namespace, podName, "-o=jsonpath={.spec.nodeName}").Output()
	return nodeName, err
}

func RemoteShPodWithBashSpecifyContainer(oc *exutil.CLI, namespace string, podName string, containerName string, command string) (string, error) {
	output, err := oc.AsAdmin().WithoutNamespace().Run("exec").Args("-n", namespace, "-c", containerName, podName, "--", "bash", "-c", command).Output()
	return output, err
}

func DebugNodeWithChroot(oc *exutil.CLI, nodeName string, cmd ...string) (string, error) {
	args := []string{"-n", "default", "node/" + nodeName, "--"}
	chrootCmd := append([]string{"chroot", "/host"}, cmd...)
	args = append(args, chrootCmd...)
	output, err := oc.AsAdmin().WithoutNamespace().Run("debug").Args(args...).Output()
	return output, err
}

func GetClusterNodesBy(oc *exutil.CLI, role string) ([]string, error) {
	output, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("nodes", "-l", fmt.Sprintf("node-role.kubernetes.io/%s=", role), "-o=jsonpath={.items[*].metadata.name}").Output()
	if err != nil {
		return nil, err
	}
	if output == "" {
		return []string{}, nil
	}
	return strings.Split(output, " "), nil
}

func GetFirstWorkerNode(oc *exutil.CLI) (string, error) {
	nodes, err := GetClusterNodesBy(oc, "worker")
	if err != nil || len(nodes) == 0 {
		return "", fmt.Errorf("no worker nodes found: %v", err)
	}
	return nodes[0], nil
}

func IsHypershiftHostedCluster(oc *exutil.CLI) bool {
	output, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("infrastructure", "cluster", "-o=jsonpath={.status.controlPlaneTopology}").Output()
	if err != nil {
		return false
	}
	return strings.Contains(output, "External")
}
