// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package oteutils

import (
	"context"
	"strconv"

	o "github.com/onsi/gomega"
	exutil "github.com/openshift/origin/test/extended/util"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/images"
)

// httpServerPort is the port the agnhost netexec HTTP server listens on, matching
// the port the Curl* connectivity helpers probe.
const httpServerPort = 8080

// CreateAgnhostPodOnNode creates an agnhost pod pinned to nodeName that serves
// HTTP on httpServerPort via "netexec". It replaces the former QE hello-pod
// template so the test needs no vendored testdata yaml and reuses the repo's
// standard test image. The pod carries the name=hello-pod label and is named so
// the existing WaitPodReady / CurlPod2Pod* helpers keep working unchanged.
func CreateAgnhostPodOnNode(oc *exutil.CLI, name, namespace, nodeName string) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels:    map[string]string{"name": "hello-pod"},
		},
		Spec: corev1.PodSpec{
			NodeName: nodeName,
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot:   ptr.To(true),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			Containers: []corev1.Container{{
				Name:    "agnhost",
				Image:   images.AgnHost(),
				Command: []string{"/agnhost", "netexec", "--http-port", strconv.Itoa(httpServerPort)},
				SecurityContext: &corev1.SecurityContext{
					AllowPrivilegeEscalation: ptr.To(false),
					Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
			}},
		},
	}
	_, err := oc.AdminKubeClient().CoreV1().Pods(namespace).Create(context.Background(), pod, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred(), "failed to create agnhost pod %s/%s", namespace, name)
}

// CreateDefaultDenyIngressPolicy creates a default-deny-ingress NetworkPolicy in
// namespace, replacing the vendored default-deny-ingress.yaml.
func CreateDefaultDenyIngressPolicy(oc *exutil.CLI, namespace string) {
	np := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "default-deny-ingress", Namespace: namespace},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		},
	}
	_, err := oc.AdminKubeClient().NetworkingV1().NetworkPolicies(namespace).Create(context.Background(), np, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred(), "failed to create default-deny-ingress policy in %s", namespace)
}

// CreateAllowFromSameNamespacePolicy creates an allow-from-same-namespace
// NetworkPolicy in namespace, replacing the vendored allow-from-same-namespace.yaml.
func CreateAllowFromSameNamespacePolicy(oc *exutil.CLI, namespace string) {
	np := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-from-same-namespace", Namespace: namespace},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}},
			}},
		},
	}
	_, err := oc.AdminKubeClient().NetworkingV1().NetworkPolicies(namespace).Create(context.Background(), np, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred(), "failed to create allow-from-same-namespace policy in %s", namespace)
}
