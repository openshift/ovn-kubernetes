// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package oteutils

import (
	"context"
	"strconv"

	o "github.com/onsi/gomega"
	exutil "github.com/openshift/origin/test/extended/util"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/images"
)

// httpServerPort is the port the agnhost netexec HTTP server listens on, matching
// the port the Curl*/VerifyPodConn* helpers probe.
const httpServerPort = 8080

// CreateAgnhostDaemonSet creates a DaemonSet of agnhost pods (one per Linux node)
// that each serve HTTP on httpServerPort via "netexec". It replaces the former QE
// hello-sdn DaemonSet so no QE image or testdata yaml is vendored; the pods carry
// the name=hello-pod label so the existing WaitForPodWithLabelReady /
// VerifyPodConnCrossNodesSpecNS helpers keep working unchanged.
func CreateAgnhostDaemonSet(oc *exutil.CLI, namespace string) {
	labels := map[string]string{"name": "hello-pod"}
	ds := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Name: "hello-daemonset", Namespace: namespace},
		Spec: appsv1.DaemonSetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					NodeSelector:                  map[string]string{"kubernetes.io/os": "linux"},
					TerminationGracePeriodSeconds: ptr.To(int64(10)),
					Tolerations:                   []corev1.Toleration{{Operator: corev1.TolerationOpExists}},
					SecurityContext: &corev1.PodSecurityContext{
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
			},
		},
	}
	_, err := oc.AdminKubeClient().AppsV1().DaemonSets(namespace).Create(context.Background(), ds, metav1.CreateOptions{})
	o.Expect(err).NotTo(o.HaveOccurred(), "failed to create agnhost DaemonSet in %s", namespace)
}
