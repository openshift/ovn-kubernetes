// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package otp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"time"

	g "github.com/onsi/ginkgo/v2"
	o "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/rand"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/remotecommand"

	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/deploymentconfig"
	deploymentconfigapi "github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/deploymentconfig/api"
)

var _ = g.Describe("[OTP] UDN Port Isolation", g.Label("Feature:NetworkSegmentation"), func() {
	var (
		clientset *kubernetes.Clientset
		config    *rest.Config
		ctx       context.Context
	)

	g.BeforeEach(func() {
		ctx = context.Background()

		loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
		configOverrides := &clientcmd.ConfigOverrides{}
		kubeConfig := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, configOverrides)

		var err error
		config, err = kubeConfig.ClientConfig()
		o.Expect(err).NotTo(o.HaveOccurred())

		clientset, err = kubernetes.NewForConfig(config)
		o.Expect(err).NotTo(o.HaveOccurred())
	})

	type portIsolationCase struct {
		nsPrefix        string
		udnSubnet       string
		isolatedNAD     string
		nonIsolatedNAD  string
		isolatedNADJSON string
		nonIsoNADJSON   string
	}

	runPortIsolationCase := func(c portIsolationCase) {
		testNS := uniqueTestNS(c.nsPrefix)
		udnName := "layer2-ipv4-pudn1"
		dynamicClient := newDynamicClient(config)
		createUDNNamespace(ctx, clientset, testNS, udnName)
		defer cleanupUDNTest(ctx, clientset, dynamicClient, testNS, udnName)

		createPrimaryLayer2UDN(ctx, dynamicClient, testNS, udnName, c.udnSubnet)
		o.Expect(createNAD(ctx, config, testNS, c.isolatedNAD, c.isolatedNADJSON)).NotTo(o.HaveOccurred())
		o.Expect(createNAD(ctx, config, testNS, c.nonIsolatedNAD, c.nonIsoNADJSON)).NotTo(o.HaveOccurred())

		targetNode := pickWorkerNode(ctx, clientset)
		createGreenRC(ctx, clientset, testNS, targetNode, fmt.Sprintf("%s, %s", c.isolatedNAD, c.nonIsolatedNAD))

		pod1, pod2 := waitGreenPodsWithIPs(ctx, clientset, testNS, targetNode, c.isolatedNAD, c.nonIsolatedNAD)
		pod2IsolatedIP := ipv4FromNetworkStatus(&pod2, testNS+"/"+c.isolatedNAD)
		pod2NonIsolatedIP := ipv4FromNetworkStatus(&pod2, testNS+"/"+c.nonIsolatedNAD)
		o.Expect(ipv4FromNetworkStatus(&pod1, testNS+"/"+c.isolatedNAD)).NotTo(o.BeEmpty())
		o.Expect(ipv4FromNetworkStatus(&pod1, testNS+"/"+c.nonIsolatedNAD)).NotTo(o.BeEmpty())
		o.Expect(pod2IsolatedIP).NotTo(o.BeEmpty())
		o.Expect(pod2NonIsolatedIP).NotTo(o.BeEmpty())

		assertPingIsolated(ctx, clientset, config, testNS, pod1.Name, pod2IsolatedIP)
		assertPingConnected(ctx, clientset, config, testNS, pod1.Name, pod2NonIsolatedIP)
	}

	g.It("81757-should test port isolation with UDN and bridge CNI", func() {
		runPortIsolationCase(portIsolationCase{
			nsPrefix:       "udn-pi-81757",
			udnSubnet:      "10.132.0.0/16",
			isolatedNAD:    "bridge-isolated-81757",
			nonIsolatedNAD: "bridge-noniso-81757",
			isolatedNADJSON: bridgeNADConfig("bridge-isolated-81757", "br-iso-81757", true,
				"192.168.10.0/24", "FD00:192:168:10::/64"),
			nonIsoNADJSON: bridgeNADConfig("bridge-noniso-81757", "br-noniso-81757", false,
				"192.168.11.0/24", "FD00:192:168:11::/64"),
		})
	})

	g.It("80526-should test UDN with mixed port isolation on bridge CNI", func() {
		runPortIsolationCase(portIsolationCase{
			nsPrefix:       "udn-mixed-80526",
			udnSubnet:      "10.133.0.0/16",
			isolatedNAD:    "bridge-isolated-80526",
			nonIsolatedNAD: "bridge-whereabouts-80526",
			isolatedNADJSON: bridgeNADConfig("bridge-isolated-80526", "br-iso-80526", true,
				"192.168.12.0/24", "FD00:192:168:12::/64"),
			nonIsoNADJSON: bridgeWhereaboutsNADConfig("bridge-whereabouts-80526", "br-wa-80526",
				"192.168.14.0/24", "FD00:192:168:14::/64"),
		})
	})
})

func uniqueTestNS(prefix string) string {
	return fmt.Sprintf("e2e-%s-%s", prefix, rand.String(5))
}

func udnNamespaceLabels(udnName string) map[string]string {
	return map[string]string{
		"pod-security.kubernetes.io/enforce":             "privileged",
		"pod-security.kubernetes.io/audit":               "privileged",
		"pod-security.kubernetes.io/warn":                "privileged",
		"security.openshift.io/scc.podSecurityLabelSync": "false",
		"k8s.ovn.org/primary-user-defined-network":       udnName,
	}
}

func newDynamicClient(config *rest.Config) dynamic.Interface {
	dynamicClient, err := dynamic.NewForConfig(config)
	o.Expect(err).NotTo(o.HaveOccurred())
	return dynamicClient
}

func createUDNNamespace(ctx context.Context, clientset *kubernetes.Clientset, testNS, udnName string) {
	g.By(fmt.Sprintf("Creating test namespace %s with UDN label", testNS))
	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   testNS,
			Labels: udnNamespaceLabels(udnName),
		},
	}
	_, err := clientset.CoreV1().Namespaces().Create(ctx, ns, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred())
}

func udnGVR() schema.GroupVersionResource {
	return schema.GroupVersionResource{
		Group:    "k8s.ovn.org",
		Version:  "v1",
		Resource: "userdefinednetworks",
	}
}

func createPrimaryLayer2UDN(ctx context.Context, dynamicClient dynamic.Interface, testNS, udnName, subnet string) {
	g.By(fmt.Sprintf("Creating UserDefinedNetwork %s (%s)", udnName, subnet))
	udn := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "k8s.ovn.org/v1",
			"kind":       "UserDefinedNetwork",
			"metadata": map[string]interface{}{
				"name":      udnName,
				"namespace": testNS,
			},
			"spec": map[string]interface{}{
				"topology": "Layer2",
				"layer2": map[string]interface{}{
					"role": "Primary",
					"subnets": []interface{}{
						subnet,
					},
				},
			},
		},
	}
	_, err := dynamicClient.Resource(udnGVR()).Namespace(testNS).Create(ctx, udn, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred())

	o.Eventually(func() bool {
		obj, err := dynamicClient.Resource(udnGVR()).Namespace(testNS).Get(ctx, udnName, metav1.GetOptions{})
		if err != nil {
			return false
		}
		status, found, _ := unstructured.NestedMap(obj.Object, "status")
		if !found {
			return false
		}
		conditions, found, _ := unstructured.NestedSlice(status, "conditions")
		if !found {
			return false
		}
		for _, cond := range conditions {
			condMap, ok := cond.(map[string]interface{})
			if !ok {
				continue
			}
			condType, _ := condMap["type"].(string)
			condStatus, _ := condMap["status"].(string)
			if condType == "NetworkCreated" && condStatus == "True" {
				return true
			}
		}
		return false
	}, 180*time.Second, 5*time.Second).Should(o.BeTrue(), "UDN should become ready")
}

func bridgeNADConfig(cniName, bridge string, portIsolation bool, v4Subnet, v6Subnet string) string {
	return fmt.Sprintf(`{
			"cniVersion": "0.4.0",
			"name": %q,
			"type": "bridge",
			"bridge": %q,
			"portIsolation": %t,
			"ipam": {
				"type": "host-local",
				"ranges": [
					[{"subnet": %q}],
					[{"subnet": %q}]
				]
			}
		}`, cniName, bridge, portIsolation, v4Subnet, v6Subnet)
}

func bridgeWhereaboutsNADConfig(cniName, bridge, v4Range, v6Range string) string {
	return fmt.Sprintf(`{
			"cniVersion": "0.4.0",
			"name": %q,
			"type": "bridge",
			"bridge": %q,
			"portIsolation": false,
			"ipam": {
				"type": "whereabouts",
				"ipRanges": [
					{"range": %q},
					{"range": %q}
				]
			}
		}`, cniName, bridge, v4Range, v6Range)
}

func pickWorkerNode(ctx context.Context, clientset *kubernetes.Clientset) string {
	g.By("Selecting a worker (or any Ready schedulable) node")
	nodes, err := clientset.CoreV1().Nodes().List(ctx, metav1.ListOptions{
		LabelSelector: "node-role.kubernetes.io/worker",
	})
	o.Expect(err).NotTo(o.HaveOccurred())
	if len(nodes.Items) == 0 {
		nodes, err = clientset.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
		o.Expect(err).NotTo(o.HaveOccurred())
	}
	for _, node := range nodes.Items {
		if node.Spec.Unschedulable {
			continue
		}
		for _, cond := range node.Status.Conditions {
			if cond.Type == corev1.NodeReady && cond.Status == corev1.ConditionTrue {
				return node.Name
			}
		}
	}
	o.Expect(len(nodes.Items)).To(o.BeNumerically(">", 0), "Should have at least one Ready schedulable node")
	return nodes.Items[0].Name
}

func createGreenRC(ctx context.Context, clientset *kubernetes.Clientset, testNS, targetNode, networksAnno string) {
	g.By("Creating ReplicationController with 2 pods using both NADs on the same node")
	testImage := agnhostPullSpec()
	rc := &corev1.ReplicationController{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "green-test-pod",
			Namespace: testNS,
		},
		Spec: corev1.ReplicationControllerSpec{
			Replicas: int32Ptr(2),
			Selector: map[string]string{
				"name": "green",
			},
			Template: &corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{
						"name": "green",
					},
					Annotations: map[string]string{
						"k8s.v1.cni.cncf.io/networks": networksAnno,
					},
				},
				Spec: corev1.PodSpec{
					NodeName: targetNode,
					Containers: []corev1.Container{
						{
							Name:    "green-test-pod",
							Image:   testImage,
							Command: []string{"/agnhost", "pause"},
						},
					},
				},
			},
		},
	}
	_, err := clientset.CoreV1().ReplicationControllers(testNS).Create(ctx, rc, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred())
}

func waitGreenPodsWithIPs(ctx context.Context, clientset *kubernetes.Clientset, testNS, targetNode, isolatedNAD, nonIsolatedNAD string) (corev1.Pod, corev1.Pod) {
	g.By("Waiting for both pods Running with network-status IPs")
	var pod1, pod2 corev1.Pod
	o.Eventually(func() bool {
		pods, err := clientset.CoreV1().Pods(testNS).List(ctx, metav1.ListOptions{
			LabelSelector: "name=green",
		})
		if err != nil || len(pods.Items) != 2 {
			return false
		}
		ready := 0
		for i := range pods.Items {
			p := pods.Items[i]
			if p.Status.Phase != corev1.PodRunning || p.Spec.NodeName != targetNode {
				continue
			}
			if !podReady(&p) {
				continue
			}
			if ipv4FromNetworkStatus(&p, testNS+"/"+isolatedNAD) == "" {
				continue
			}
			if ipv4FromNetworkStatus(&p, testNS+"/"+nonIsolatedNAD) == "" {
				continue
			}
			ready++
		}
		if ready != 2 {
			return false
		}
		pod1 = pods.Items[0]
		pod2 = pods.Items[1]
		return true
	}, 180*time.Second, 5*time.Second).Should(o.BeTrue(), "Both pods should be Ready with Multus network-status IPs")
	return pod1, pod2
}

func podReady(p *corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func ipv4FromNetworkStatus(pod *corev1.Pod, networkName string) string {
	netStatus, ok := pod.Annotations["k8s.v1.cni.cncf.io/network-status"]
	if !ok {
		return ""
	}
	var networks []map[string]interface{}
	if err := json.Unmarshal([]byte(netStatus), &networks); err != nil {
		return ""
	}
	for _, netEntry := range networks {
		name, _ := netEntry["name"].(string)
		if name != networkName {
			continue
		}
		ips, ok := netEntry["ips"].([]interface{})
		if !ok {
			return ""
		}
		for _, raw := range ips {
			ipStr, ok := raw.(string)
			if !ok {
				continue
			}
			ip := net.ParseIP(ipStr)
			if ip != nil && ip.To4() != nil {
				return ipStr
			}
		}
	}
	return ""
}

func execInPod(ctx context.Context, clientset *kubernetes.Clientset, config *rest.Config, namespace, podName, container string, command []string) (string, string, error) {
	scheme := runtime.NewScheme()
	o.Expect(corev1.AddToScheme(scheme)).NotTo(o.HaveOccurred())
	req := clientset.CoreV1().RESTClient().Post().
		Resource("pods").
		Name(podName).
		Namespace(namespace).
		SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: container,
			Command:   command,
			Stdout:    true,
			Stderr:    true,
		}, runtime.NewParameterCodec(scheme))
	exec, err := remotecommand.NewSPDYExecutor(config, "POST", req.URL())
	o.Expect(err).NotTo(o.HaveOccurred())
	var stdout, stderr bytes.Buffer
	err = exec.StreamWithContext(ctx, remotecommand.StreamOptions{
		Stdout: &stdout,
		Stderr: &stderr,
	})
	return stdout.String(), stderr.String(), err
}

func assertPingIsolated(ctx context.Context, clientset *kubernetes.Clientset, config *rest.Config, testNS, fromPod, destIP string) {
	g.By(fmt.Sprintf("Verifying pods CANNOT communicate via isolated bridge (%s)", destIP))
	cmd := []string{"/bin/sh", "-c", fmt.Sprintf("ping -c 3 -W 2 %s", destIP)}
	stdout, stderr, err := execInPod(ctx, clientset, config, testNS, fromPod, "green-test-pod", cmd)
	o.Expect(err).To(o.HaveOccurred(), "Ping should fail on isolated bridge network")
	output := stdout + stderr
	o.Expect(output).To(o.ContainSubstring("100% packet loss"),
		"Isolation should show 100%% packet loss (not merely unreachable route): %s", output)
}

func assertPingConnected(ctx context.Context, clientset *kubernetes.Clientset, config *rest.Config, testNS, fromPod, destIP string) {
	g.By(fmt.Sprintf("Verifying pods CAN communicate via non-isolated bridge (%s)", destIP))
	cmd := []string{"/bin/sh", "-c", fmt.Sprintf("ping -c 3 -W 2 %s", destIP)}
	stdout, stderr, err := execInPod(ctx, clientset, config, testNS, fromPod, "green-test-pod", cmd)
	o.Expect(err).NotTo(o.HaveOccurred(), "Ping should succeed on non-isolated bridge network: %s%s", stdout, stderr)
	output := stdout + stderr
	o.Expect(output).To(o.ContainSubstring("0% packet loss"), "Should show successful ping on non-isolated bridge")
}

func cleanupUDNTest(ctx context.Context, clientset *kubernetes.Clientset, dynamicClient dynamic.Interface, testNS, udnName string) {
	g.By(fmt.Sprintf("Cleaning up namespace %s", testNS))

	// Best-effort only: unique NS names avoid collisions on the next run, and
	// Multus/UDN finalizers can keep pods Terminating past a hard wait.
	_ = clientset.CoreV1().ReplicationControllers(testNS).Delete(ctx, "green-test-pod", metav1.DeleteOptions{})
	_ = clientset.CoreV1().Pods(testNS).DeleteCollection(ctx, metav1.DeleteOptions{}, metav1.ListOptions{})
	if err := dynamicClient.Resource(udnGVR()).Namespace(testNS).Delete(ctx, udnName, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		g.GinkgoWriter.Printf("warning: deleting UDN %s/%s: %v\n", testNS, udnName, err)
	}
	if err := clientset.CoreV1().Namespaces().Delete(ctx, testNS, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		g.GinkgoWriter.Printf("warning: deleting namespace %s: %v\n", testNS, err)
	}
}

func createNAD(ctx context.Context, config *rest.Config, namespace, name, nadConfig string) error {
	nad := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "k8s.cni.cncf.io/v1",
			"kind":       "NetworkAttachmentDefinition",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"spec": map[string]interface{}{
				"config": nadConfig,
			},
		},
	}

	dynamicClient, err := dynamic.NewForConfig(config)
	if err != nil {
		return err
	}

	nadGVR := schema.GroupVersionResource{
		Group:    "k8s.cni.cncf.io",
		Version:  "v1",
		Resource: "network-attachment-definitions",
	}

	_, err = dynamicClient.Resource(nadGVR).Namespace(namespace).Create(ctx, nad, metav1.CreateOptions{})
	return err
}

func int32Ptr(i int32) *int32 {
	return &i
}

func agnhostPullSpec() string {
	img := deploymentconfig.Get().GetImage(deploymentconfigapi.Agnhost)
	o.Expect(img.PullSpec).NotTo(o.BeEmpty(), "agnhost pull spec from deploymentconfig is empty")
	return img.PullSpec
}
