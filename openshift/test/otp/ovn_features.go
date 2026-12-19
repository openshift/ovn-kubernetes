// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package otp

import (
	"context"

	g "github.com/onsi/ginkgo/v2"
	o "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/deploymentconfig"
	deploymentconfigapi "github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/deploymentconfig/api"
)

var _ = g.Describe("[OTP] OVN Features", func() {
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

	g.It("45146-should create healthy pod with single-stack gateway on dual-stack cluster", func() {
		const testNS = "test-single-stack-gw-45146"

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
			g.By("Cleaning up test namespace")
			_ = clientset.CoreV1().Namespaces().Delete(ctx, testNS, metav1.DeleteOptions{})
		}()

		g.By("Creating pod with single-stack gateway routing annotations")
		// Simulates a gateway pod with single-stack routing on a dual-stack cluster
		// (BZ 1986708) — pod should remain healthy despite stack mismatch.
		testImage := agnhostPullSpec()
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "gw-single-stack-pod",
				Namespace: testNS,
				Annotations: map[string]string{
					"k8s.ovn.org/routing-namespaces": testNS,
					"k8s.ovn.org/routing-network":    "foo",
					// Single-stack IPv4 network status on potentially dual-stack cluster
					"k8s.v1.cni.cncf.io/network-status": `[{"name":"foo","interface":"net1","ips":["172.19.0.5"],"mac":"01:23:45:67:89:10"}]`,
				},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{
					{
						Name:    "test",
						Image:   testImage,
						Command: []string{"/agnhost", "pause"},
					},
				},
			},
		}

		_, err = clientset.CoreV1().Pods(testNS).Create(ctx, pod, metav1.CreateOptions{})
		o.Expect(err).NotTo(o.HaveOccurred())

		g.By("Waiting for pod to reach Running state (validating BZ 1986708 fix)")
		o.Eventually(func() corev1.PodPhase {
			p, err := clientset.CoreV1().Pods(testNS).Get(ctx, "gw-single-stack-pod", metav1.GetOptions{})
			if err != nil {
				return corev1.PodPending
			}
			return p.Status.Phase
		}, 60, 5).Should(o.Equal(corev1.PodRunning),
			"Pod with single-stack gateway should reach Running state on dual-stack cluster")

		g.By("Verifying pod is healthy with Ready condition")
		p, err := clientset.CoreV1().Pods(testNS).Get(ctx, "gw-single-stack-pod", metav1.GetOptions{})
		o.Expect(err).NotTo(o.HaveOccurred())

		hasReadyContainer := false
		for _, containerStatus := range p.Status.ContainerStatuses {
			if containerStatus.Ready {
				hasReadyContainer = true
				break
			}
		}
		o.Expect(hasReadyContainer).To(o.BeTrue(),
			"Pod should have at least one ready container, validating health despite single-stack GW")

		g.By("Verifying routing annotations are preserved")
		o.Expect(p.Annotations["k8s.ovn.org/routing-namespaces"]).To(o.Equal(testNS),
			"Routing namespace annotation should be preserved")
		o.Expect(p.Annotations["k8s.ovn.org/routing-network"]).To(o.Equal("foo"),
			"Routing network annotation should be preserved")
	})
})

func agnhostPullSpec() string {
	img := deploymentconfig.Get().GetImage(deploymentconfigapi.Agnhost)
	o.Expect(img.PullSpec).NotTo(o.BeEmpty(), "agnhost pull spec from deploymentconfig is empty")
	return img.PullSpec
}
