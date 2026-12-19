package otp

import (
	"bytes"
	"context"
	"fmt"
	"net"
	osExec "os/exec"
	"strings"
	"time"

	g "github.com/onsi/ginkgo/v2"
	o "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/remotecommand"

	deploymentconfigapi "github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/deploymentconfig/api"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/deploymentconfig"
)

var _ = g.Describe("[OTP] OVN Networking Tools", func() {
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

	// OTP case 55889 historically named "ovn-db-run-command"; that wrapper is not
	// reliably present, so the case validates the equivalent ovn-nbctl path used in OCP.
	g.It("55889-should execute ovn-nbctl show successfully", func() {
		g.By("Finding an ovnkube-node pod with northd container")
		pods, err := clientset.CoreV1().Pods("openshift-ovn-kubernetes").List(ctx, metav1.ListOptions{
			LabelSelector: "app=ovnkube-node",
		})
		o.Expect(err).NotTo(o.HaveOccurred())
		o.Expect(len(pods.Items)).To(o.BeNumerically(">", 0), "Expected at least one ovnkube-node pod")

		nodePod := pods.Items[0].Name

		g.By("Running ovn-nbctl --no-leader-only show in northd")
		execCmd := []string{
			"ovn-nbctl",
			"--no-leader-only",
			"show",
		}

		scheme := runtime.NewScheme()
		err = corev1.AddToScheme(scheme)
		o.Expect(err).NotTo(o.HaveOccurred())

		req := clientset.CoreV1().RESTClient().Post().
			Resource("pods").
			Name(nodePod).
			Namespace("openshift-ovn-kubernetes").
			SubResource("exec").
			VersionedParams(&corev1.PodExecOptions{
				Container: "northd",
				Command:   execCmd,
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
		o.Expect(err).NotTo(o.HaveOccurred(), "ovn-nbctl show failed: %s", stderr.String())

		output := stdout.String()
		g.By("Verifying command output contains expected OVN database content")
		o.Expect(output).NotTo(o.BeEmpty(), "ovn-nbctl produced no output")

		hasValidContent := strings.Contains(output, "switch") ||
			strings.Contains(output, "router") ||
			strings.Contains(output, "port") ||
			strings.Contains(output, "Logical") ||
			strings.Contains(output, "join")
		o.Expect(hasValidContent).To(o.BeTrue(),
			"Output doesn't appear to be valid OVN database content: %s", output)
	})

	g.It("55890-should verify network-tools ovn-get script functionality", func() {
		const testNS = "test-network-tools-55890"
		const podName = "network-tools-test"
		const containerName = "network-tools"
		const crbName = "test-network-tools-55890-admin"

		g.By("Creating test namespace")
		ns := &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name: testNS,
				Labels: map[string]string{
					"pod-security.kubernetes.io/enforce": "privileged",
					"pod-security.kubernetes.io/audit":   "privileged",
					"pod-security.kubernetes.io/warn":    "privileged",
				},
			},
		}
		_, err := clientset.CoreV1().Namespaces().Create(ctx, ns, metav1.CreateOptions{})
		o.Expect(err).NotTo(o.HaveOccurred())

		defer func() {
			deleteClusterRoleBinding(ctx, crbName)
			_ = clientset.CoreV1().Namespaces().Delete(ctx, testNS, metav1.DeleteOptions{})
		}()

		g.By("Setting up RBAC for network-tools pod")
		rbacCmd := osExec.CommandContext(ctx, "oc", "create", "clusterrolebinding", crbName,
			"--clusterrole=cluster-admin",
			fmt.Sprintf("--serviceaccount=%s:default", testNS))
		rbacOut, err := rbacCmd.CombinedOutput()
		o.Expect(err).NotTo(o.HaveOccurred(), "Failed to create ClusterRoleBinding: %s", string(rbacOut))

		g.By("Getting network-tools image from imagestream")
		imageCmd := osExec.CommandContext(ctx, "oc", "get", "istag", "network-tools:latest",
			"-n", "openshift", "-o", "jsonpath={.image.dockerImageReference}")
		imageOut, err := imageCmd.CombinedOutput()
		o.Expect(err).NotTo(o.HaveOccurred(), "Failed to get network-tools image: %s", string(imageOut))
		networkToolsImage := strings.TrimSpace(string(imageOut))
		o.Expect(networkToolsImage).NotTo(o.BeEmpty(), "network-tools image reference is empty")

		g.By(fmt.Sprintf("Creating network-tools pod with image %s", networkToolsImage))
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      podName,
				Namespace: testNS,
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{
					{
						Name:    containerName,
						Image:   networkToolsImage,
						Command: []string{"sleep", "3600"},
					},
				},
				RestartPolicy: corev1.RestartPolicyNever,
			},
		}
		_, err = clientset.CoreV1().Pods(testNS).Create(ctx, pod, metav1.CreateOptions{})
		o.Expect(err).NotTo(o.HaveOccurred())

		g.By("Waiting for network-tools pod to be ready")
		o.Eventually(func() bool {
			p, getErr := clientset.CoreV1().Pods(testNS).Get(ctx, podName, metav1.GetOptions{})
			if getErr != nil {
				return false
			}
			return p.Status.Phase == corev1.PodRunning
		}, 120, 5).Should(o.BeTrue(), "network-tools pod did not reach Running state")

		const networkToolsBin = "/opt/bin/network-tools"

		g.By("Testing ovn-get -h (help)")
		helpOutput, err := execCommandInPod(ctx, clientset, config, testNS, podName, containerName,
			[]string{networkToolsBin, "ovn-get", "-h"})
		o.Expect(err).NotTo(o.HaveOccurred(), "ovn-get -h failed: %s", helpOutput)
		o.Expect(helpOutput).To(o.ContainSubstring("leaders"), "Help output should mention 'leaders' command")
		o.Expect(helpOutput).To(o.ContainSubstring("mode"), "Help output should mention 'mode' command")

		g.By("Testing ovn-get leaders")
		leadersOutput, err := execCommandInPod(ctx, clientset, config, testNS, podName, containerName,
			[]string{networkToolsBin, "ovn-get", "leaders"})
		o.Expect(err).NotTo(o.HaveOccurred(), "ovn-get leaders failed: %s", leadersOutput)
		o.Expect(leadersOutput).To(o.ContainSubstring("leader"), "Leaders output should contain leader information")

		g.By("Testing ovn-get mode")
		modeOutput, err := execCommandInPod(ctx, clientset, config, testNS, podName, containerName,
			[]string{networkToolsBin, "ovn-get", "mode"})
		o.Expect(err).NotTo(o.HaveOccurred(), "ovn-get mode failed: %s", modeOutput)
		hasMode := strings.Contains(modeOutput, "multi-zone") ||
			strings.Contains(modeOutput, "interconnect") ||
			strings.Contains(modeOutput, "ovn-ic") ||
			strings.Contains(modeOutput, "legacy") ||
			strings.Contains(modeOutput, "single-zone")
		o.Expect(hasMode).To(o.BeTrue(), "Mode output should indicate cluster mode: %s", modeOutput)
	})

	g.It("67625-should trace pod-to-pod traffic successfully", func() {
		var err error
		const traceNS = "test-ovnkube-trace-67625"
		const crbName = "test-ovnkube-trace-67625-admin"

		g.By("Creating test namespace for trace pods")
		ns := &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name: traceNS,
				Labels: map[string]string{
					"pod-security.kubernetes.io/enforce": "privileged",
					"pod-security.kubernetes.io/audit":   "privileged",
					"pod-security.kubernetes.io/warn":    "privileged",
				},
			},
		}
		_, err = clientset.CoreV1().Namespaces().Create(ctx, ns, metav1.CreateOptions{})
		o.Expect(err).NotTo(o.HaveOccurred())

		defer func() {
			deleteClusterRoleBinding(ctx, crbName)
			_ = clientset.CoreV1().Namespaces().Delete(ctx, traceNS, metav1.DeleteOptions{})
		}()

		g.By("Setting up RBAC for trace runner pod")
		rbacCmd := osExec.CommandContext(ctx, "oc", "create", "clusterrolebinding", crbName,
			"--clusterrole=cluster-admin",
			fmt.Sprintf("--serviceaccount=%s:default", traceNS))
		rbacOut, err := rbacCmd.CombinedOutput()
		o.Expect(err).NotTo(o.HaveOccurred(), "Failed to create ClusterRoleBinding: %s", string(rbacOut))

		testImage := agnhostPullSpec()

		g.By("Creating source pod")
		srcPod := sleepPod("src-pod", testImage, false)
		_, err = clientset.CoreV1().Pods(traceNS).Create(ctx, srcPod, metav1.CreateOptions{})
		o.Expect(err).NotTo(o.HaveOccurred())

		g.By("Creating destination pod")
		dstPod := sleepPod("dst-pod", testImage, false)
		_, err = clientset.CoreV1().Pods(traceNS).Create(ctx, dstPod, metav1.CreateOptions{})
		o.Expect(err).NotTo(o.HaveOccurred())

		g.By("Waiting for pods to be Running")
		o.Eventually(func() bool {
			src, _ := clientset.CoreV1().Pods(traceNS).Get(ctx, "src-pod", metav1.GetOptions{})
			dst, _ := clientset.CoreV1().Pods(traceNS).Get(ctx, "dst-pod", metav1.GetOptions{})
			return src.Status.Phase == corev1.PodRunning && dst.Status.Phase == corev1.PodRunning
		}, 120, 5).Should(o.BeTrue(), "Pods did not reach Running state")

		for _, addrFamily := range clusterAddrFamilies(ctx, clientset) {
			g.By(fmt.Sprintf("Running ovnkube-trace from src to dst pod (%s)", addrFamily))
			output, err := runOVNKubeTrace(ctx, clientset, config, traceNS,
				traceNS, "src-pod",
				traceNS, "dst-pod",
				"tcp", "8080", addrFamily)
			o.Expect(err).NotTo(o.HaveOccurred(), "ovnkube-trace (%s) failed with output:\n%s", addrFamily, output)

			g.By(fmt.Sprintf("Verifying trace output shows packet delivery (%s)", addrFamily))
			o.Expect(output).To(o.ContainSubstring("indicates success"), "Trace should indicate success")
			o.Expect(output).NotTo(o.ContainSubstring("drop"), "Trace should not show packet drops")
		}
	})

	g.It("67648-should trace pod-to-hostnetworkpod traffic successfully", func() {
		var err error
		const traceNS = "test-ovnkube-trace-67648"
		const crbName = "test-ovnkube-trace-67648-admin"

		g.By("Creating test namespace")
		ns := &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name: traceNS,
				Labels: map[string]string{
					"pod-security.kubernetes.io/enforce": "privileged",
					"pod-security.kubernetes.io/audit":   "privileged",
					"pod-security.kubernetes.io/warn":    "privileged",
				},
			},
		}
		_, err = clientset.CoreV1().Namespaces().Create(ctx, ns, metav1.CreateOptions{})
		o.Expect(err).NotTo(o.HaveOccurred())

		defer func() {
			deleteClusterRoleBinding(ctx, crbName)
			_ = clientset.CoreV1().Namespaces().Delete(ctx, traceNS, metav1.DeleteOptions{})
		}()

		g.By("Setting up RBAC for trace runner pod")
		rbacCmd := osExec.CommandContext(ctx, "oc", "create", "clusterrolebinding", crbName,
			"--clusterrole=cluster-admin",
			fmt.Sprintf("--serviceaccount=%s:default", traceNS))
		rbacOut, err := rbacCmd.CombinedOutput()
		o.Expect(err).NotTo(o.HaveOccurred(), "Failed to create ClusterRoleBinding: %s", string(rbacOut))

		testImage := agnhostPullSpec()

		g.By("Creating source pod (regular overlay pod)")
		srcPod := sleepPod("src-pod", testImage, false)
		_, err = clientset.CoreV1().Pods(traceNS).Create(ctx, srcPod, metav1.CreateOptions{})
		o.Expect(err).NotTo(o.HaveOccurred())

		g.By("Creating destination host-network pod")
		dstPod := sleepPod("dst-hostnet-pod", testImage, true)
		_, err = clientset.CoreV1().Pods(traceNS).Create(ctx, dstPod, metav1.CreateOptions{})
		o.Expect(err).NotTo(o.HaveOccurred())

		g.By("Waiting for pods to be Running")
		o.Eventually(func() bool {
			src, _ := clientset.CoreV1().Pods(traceNS).Get(ctx, "src-pod", metav1.GetOptions{})
			dst, _ := clientset.CoreV1().Pods(traceNS).Get(ctx, "dst-hostnet-pod", metav1.GetOptions{})
			return src.Status.Phase == corev1.PodRunning && dst.Status.Phase == corev1.PodRunning
		}, 120, 5).Should(o.BeTrue(), "Pods did not reach Running state")

		for _, addrFamily := range clusterAddrFamilies(ctx, clientset) {
			g.By(fmt.Sprintf("Running ovnkube-trace from overlay pod to host-network pod (%s)", addrFamily))
			output, err := runOVNKubeTrace(ctx, clientset, config, traceNS,
				traceNS, "src-pod",
				traceNS, "dst-hostnet-pod",
				"tcp", "22", addrFamily)
			o.Expect(err).NotTo(o.HaveOccurred(), "ovnkube-trace (%s) failed with output:\n%s", addrFamily, output)

			g.By(fmt.Sprintf("Verifying trace shows routing to host network (%s)", addrFamily))
			o.Expect(output).NotTo(o.BeEmpty(), "Trace should produce output")
			o.Expect(output).To(o.ContainSubstring("indicates success"), "Trace should indicate success")
			o.Expect(output).NotTo(o.ContainSubstring("policy drop"), "Should not be blocked by policy")
		}
	})

})

func deleteClusterRoleBinding(ctx context.Context, crbName string) {
	var out []byte
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		cmd := osExec.CommandContext(ctx, "oc", "delete", "clusterrolebinding", crbName, "--ignore-not-found")
		out, err = cmd.CombinedOutput()
		if err == nil {
			return
		}
		time.Sleep(time.Second)
	}
	o.Expect(err).NotTo(o.HaveOccurred(),
		"failed to delete ClusterRoleBinding %s after retries (may leave cluster-admin binding): %s",
		crbName, string(out))
}

func agnhostPullSpec() string {
	img := deploymentconfig.Get().GetImage(deploymentconfigapi.Agnhost)
	o.Expect(img.PullSpec).NotTo(o.BeEmpty(), "agnhost pull spec from deploymentconfig is empty")
	return img.PullSpec
}

func sleepPod(name, image string, hostNetwork bool) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
		},
		Spec: corev1.PodSpec{
			HostNetwork: hostNetwork,
			Containers: []corev1.Container{
				{
					Name:    "test",
					Image:   image,
					Command: []string{"/agnhost", "pause"},
				},
			},
			RestartPolicy: corev1.RestartPolicyNever,
		},
	}
}

// clusterAddrFamilies returns ovnkube-trace -addr-family values for this cluster.
// IPv4-only → ["ip4"], IPv6-only → ["ip6"], dual-stack → both.
func clusterAddrFamilies(ctx context.Context, clientset *kubernetes.Clientset) []string {
	nodes, err := clientset.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	o.Expect(err).NotTo(o.HaveOccurred())

	hasV4, hasV6 := false, false
	for _, node := range nodes.Items {
		for _, addr := range node.Status.Addresses {
			if addr.Type != corev1.NodeInternalIP {
				continue
			}
			ip := net.ParseIP(addr.Address)
			if ip == nil {
				continue
			}
			if ip.To4() != nil {
				hasV4 = true
			} else {
				hasV6 = true
			}
		}
	}

	switch {
	case hasV4 && hasV6:
		return []string{"ip4", "ip6"}
	case hasV6:
		return []string{"ip6"}
	default:
		return []string{"ip4"}
	}
}

// runOVNKubeTrace creates a trace runner pod with the OVN image and executes ovnkube-trace.
// The traceNS must have a default SA with cluster-admin ClusterRoleBinding (set up by the caller).
func runOVNKubeTrace(ctx context.Context, clientset *kubernetes.Clientset, config *rest.Config,
	traceNS, srcNS, srcPod, dstNS, dstPod, protocol, port, addrFamily string) (string, error) {

	const tracePodName = "ovnkube-trace-runner"
	const traceContainer = "trace"

	ovnPods, err := clientset.CoreV1().Pods("openshift-ovn-kubernetes").List(ctx, metav1.ListOptions{
		LabelSelector: "app=ovnkube-node",
	})
	if err != nil {
		return "", fmt.Errorf("failed to list ovnkube-node pods: %v", err)
	}
	if len(ovnPods.Items) == 0 {
		return "", fmt.Errorf("no ovnkube-node pods found in openshift-ovn-kubernetes namespace")
	}

	var ovnImage string
	for _, container := range ovnPods.Items[0].Spec.Containers {
		if container.Name == "ovnkube-controller" || container.Name == "ovnkube-node" {
			ovnImage = container.Image
			break
		}
	}
	if ovnImage == "" {
		return "", fmt.Errorf("could not find ovnkube-controller or ovnkube-node container in pod %s", ovnPods.Items[0].Name)
	}

	// Unique name per addr-family so dual-stack loops do not collide.
	runnerName := fmt.Sprintf("%s-%s", tracePodName, addrFamily)
	tracePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      runnerName,
			Namespace: traceNS,
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{
					Name:    traceContainer,
					Image:   ovnImage,
					Command: []string{"sleep", "3600"},
				},
			},
			RestartPolicy: corev1.RestartPolicyNever,
		},
	}
	_, err = clientset.CoreV1().Pods(traceNS).Create(ctx, tracePod, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("failed to create trace runner pod: %v", err)
	}
	defer func() {
		_ = clientset.CoreV1().Pods(traceNS).Delete(ctx, runnerName, metav1.DeleteOptions{})
	}()

	for i := 0; i < 24; i++ {
		p, getErr := clientset.CoreV1().Pods(traceNS).Get(ctx, runnerName, metav1.GetOptions{})
		if getErr == nil && p.Status.Phase == corev1.PodRunning {
			break
		}
		if i == 23 {
			return "", fmt.Errorf("trace runner pod did not reach Running state within 120s")
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}

	traceCmd := []string{
		"ovnkube-trace",
		"-src-namespace", srcNS,
		"-src", srcPod,
		"-dst-namespace", dstNS,
		"-dst", dstPod,
		"-" + protocol,
		"-dst-port", port,
		"-addr-family", addrFamily,
		"-loglevel", "2",
	}

	return execCommandInPod(ctx, clientset, config, traceNS, runnerName, traceContainer, traceCmd)
}

func execCommandInPod(ctx context.Context, clientset *kubernetes.Clientset, config *rest.Config,
	namespace, podName, containerName string, command []string) (string, error) {

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		return "", err
	}

	req := clientset.CoreV1().RESTClient().Post().
		Resource("pods").
		Name(podName).
		Namespace(namespace).
		SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: containerName,
			Command:   command,
			Stdout:    true,
			Stderr:    true,
		}, runtime.NewParameterCodec(scheme))

	exec, err := remotecommand.NewSPDYExecutor(config, "POST", req.URL())
	if err != nil {
		return "", err
	}

	var stdout, stderr bytes.Buffer
	err = exec.StreamWithContext(ctx, remotecommand.StreamOptions{
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil {
		return stdout.String() + "\n" + stderr.String(), err
	}

	return stdout.String(), nil
}
