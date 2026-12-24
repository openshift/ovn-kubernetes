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
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/images"
)

// httpServerPort is the port the agnhost netexec HTTP server listens on and the
// target port the services route to.
const httpServerPort = 8080

// CreateAgnhostPod creates an agnhost netexec pod serving HTTP on httpServerPort.
// It replaces the former QE hello-sdn pod/template so the tests need no vendored
// testdata yaml and reuse the repo's standard test image. agnhost also ships curl,
// so these pods double as clients for in-cluster service connectivity checks.
func CreateAgnhostPod(oc *exutil.CLI, name, namespace string, labels map[string]string) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: labels},
		Spec: corev1.PodSpec{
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

// CreateNetshootPod creates a long-running netshoot pod. netshoot ships dig/nslookup,
// which the DNS-resolution checks need and agnhost does not provide. It replaces the
// former QE hello-sdn/test-pod templates for the DNS egress specs.
func CreateNetshootPod(oc *exutil.CLI, name, namespace string, labels map[string]string) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: labels},
		Spec: corev1.PodSpec{
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot:   ptr.To(true),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			Containers: []corev1.Container{{
				Name:    "netshoot",
				Image:   images.Netshoot(),
				Command: []string{"sleep", "infinity"},
				SecurityContext: &corev1.SecurityContext{
					AllowPrivilegeEscalation: ptr.To(false),
					Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
			}},
		},
	}
	_, err := oc.AdminKubeClient().CoreV1().Pods(namespace).Create(context.Background(), pod, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred(), "failed to create netshoot pod %s/%s", namespace, name)
}

// CreateClusterIPService creates a ClusterIP service exposing port 27017 and
// routing to the agnhost http port, replacing the vendored service templates.
func CreateClusterIPService(oc *exutil.CLI, name, namespace, selectorName, internalTrafficPolicy string) {
	itp := corev1.ServiceInternalTrafficPolicy(internalTrafficPolicy)
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeClusterIP,
			IPFamilyPolicy:        ptr.To(corev1.IPFamilyPolicyPreferDualStack),
			InternalTrafficPolicy: &itp,
			Selector:              map[string]string{"name": selectorName},
			Ports: []corev1.ServicePort{{
				Name:       "http",
				Protocol:   corev1.ProtocolTCP,
				Port:       27017,
				TargetPort: intstr.FromInt32(httpServerPort),
			}},
		},
	}
	_, err := oc.AdminKubeClient().CoreV1().Services(namespace).Create(context.Background(), svc, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred(), "failed to create service %s/%s", namespace, name)
}

func createNetworkPolicy(oc *exutil.CLI, namespace string, np *networkingv1.NetworkPolicy) {
	_, err := oc.AdminKubeClient().NetworkingV1().NetworkPolicies(namespace).Create(context.Background(), np, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred(), "failed to create networkpolicy %s in %s", np.Name, namespace)
}

// CreateEgressAllowAllPolicy creates an allow-all-egress NetworkPolicy selecting
// pods labeled name=podLabelName, replacing the vendored egress-allow-all.yaml.
func CreateEgressAllowAllPolicy(oc *exutil.CLI, namespace, podLabelName string) {
	createNetworkPolicy(oc, namespace, &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-all-egress", Namespace: namespace},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"name": podLabelName}},
			Egress:      []networkingv1.NetworkPolicyEgressRule{{}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		},
	})
}

// CreateIngressAllowAllPolicy creates an allow-all-ingress NetworkPolicy selecting
// pods labeled name=podLabelName, replacing the vendored ingress-allow-all.yaml.
func CreateIngressAllowAllPolicy(oc *exutil.CLI, namespace, podLabelName string) {
	createNetworkPolicy(oc, namespace, &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-all-ingress", Namespace: namespace},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"name": podLabelName}},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		},
	})
}

// CreateAllowToSameNamespacePolicy creates an allow-to-same-namespace egress
// NetworkPolicy, replacing the vendored allow-to-same-namespace.yaml.
func CreateAllowToSameNamespacePolicy(oc *exutil.CLI, namespace string) {
	createNetworkPolicy(oc, namespace, &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-to-same-namespace", Namespace: namespace},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{{
				To: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}},
			}},
		},
	})
}

// CreateAllowToOpenshiftDNSPolicy creates an allow-to-openshift-dns egress
// NetworkPolicy, replacing the vendored allow-to-openshift-dns.yaml.
func CreateAllowToOpenshiftDNSPolicy(oc *exutil.CLI, namespace string) {
	tcp := corev1.ProtocolTCP
	udp := corev1.ProtocolUDP
	dnsPort := intstr.FromInt32(5353)
	createNetworkPolicy(oc, namespace, &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-to-openshift-dns", Namespace: namespace},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{{
				To: []networkingv1.NetworkPolicyPeer{{
					NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "openshift-dns"}},
				}},
				Ports: []networkingv1.NetworkPolicyPort{
					{Protocol: &tcp, Port: &dnsPort},
					{Protocol: &udp, Port: &dnsPort},
				},
			}},
		},
	})
}

// CreateAllowFromAllNamespacesPolicy creates an allow-from-all-namespaces ingress
// NetworkPolicy on the agnhost http port, replacing allow-from-all-namespaces.yaml.
func CreateAllowFromAllNamespacesPolicy(oc *exutil.CLI, namespace string) {
	tcp := corev1.ProtocolTCP
	port := intstr.FromInt32(httpServerPort)
	createNetworkPolicy(oc, namespace, &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow-from-all-namespaces", Namespace: namespace},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &port}},
				From:  []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{}}},
			}},
		},
	})
}
