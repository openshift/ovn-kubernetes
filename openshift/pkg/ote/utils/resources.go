// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package oteutils

import (
	"context"

	o "github.com/onsi/gomega"
	exutil "github.com/openshift/origin/test/extended/util"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/images"
)

// httpServerPort is the container port exposed by the statefulset pods.
const httpServerPort = 8080

// CreateNetshootStatefulSet creates a single-replica statefulset of netshoot pods
// labeled name=test-pods. netshoot ships dig, which the egress DNS-resolution
// assertion relies on. It replaces the former QE statefulset-hello.yaml.
func CreateNetshootStatefulSet(oc *exutil.CLI, name, namespace string) {
	labels := map[string]string{"name": "test-pods"}
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: map[string]string{"app": name}},
		Spec: appsv1.StatefulSetSpec{
			Replicas:    ptr.To(int32(1)),
			ServiceName: name,
			Selector:    &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot:   ptr.To(true),
						SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
					},
					Containers: []corev1.Container{{
						Name:    "netshoot",
						Image:   images.Netshoot(),
						Command: []string{"sleep", "infinity"},
						Ports:   []corev1.ContainerPort{{Name: "web", ContainerPort: httpServerPort, Protocol: corev1.ProtocolTCP}},
						SecurityContext: &corev1.SecurityContext{
							AllowPrivilegeEscalation: ptr.To(false),
							Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
						},
					}},
				},
			},
		},
	}
	_, err := oc.AdminKubeClient().AppsV1().StatefulSets(namespace).Create(context.Background(), sts, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred(), "failed to create statefulset %s/%s", namespace, name)
}

// CreateEgressAllowAllPolicy creates an allow-all-egress NetworkPolicy selecting
// pods labeled name=podLabelName, replacing the vendored egress-allow-all.yaml.
func CreateEgressAllowAllPolicy(oc *exutil.CLI, namespace, podLabelName string) {
	np := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-all-egress", Namespace: namespace},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"name": podLabelName}},
			Egress:      []networkingv1.NetworkPolicyEgressRule{{}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		},
	}
	_, err := oc.AdminKubeClient().NetworkingV1().NetworkPolicies(namespace).Create(context.Background(), np, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred(), "failed to create networkpolicy %s in %s", np.Name, namespace)
}

// CreateProtectedNetworkPolicy creates a NetworkPolicy labeled for deletion
// protection, replacing the vendored np-blockdeletion.yaml.
func CreateProtectedNetworkPolicy(oc *exutil.CLI, name, namespace string) {
	np := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels:    map[string]string{"npprotection/blockdeletion": "true"},
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		},
	}
	_, err := oc.AdminKubeClient().NetworkingV1().NetworkPolicies(namespace).Create(context.Background(), np, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred(), "failed to create networkpolicy %s in %s", name, namespace)
}
