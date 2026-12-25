// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package otp

import (
	"context"
	"regexp"
	"strings"

	g "github.com/onsi/ginkgo/v2"
	o "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// jwtCompact matches a typical JWT header.payload.signature blob (starts with eyJ…).
var jwtCompact = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)

// tokenField matches api-token / access_token / token assignments with a non-empty value.
// Word-boundary style prefix avoids false hits like DisableToken: true.
var tokenField = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_])((?:api|access)[_-]?token|"token"|'token'|token)\s*[:=]\s*("([^"]+)"|'([^']+)'|([^\s",}\\]+))`)

var _ = g.Describe("[OTP] SDN network segmentation security", func() {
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

	g.It("49216-should not expose API tokens in ovnkube-node logs", func() {
		g.By("Getting all ovnkube-node pods")
		pods, err := clientset.CoreV1().Pods("openshift-ovn-kubernetes").List(ctx, metav1.ListOptions{
			LabelSelector: "app=ovnkube-node",
		})
		o.Expect(err).NotTo(o.HaveOccurred())
		o.Expect(len(pods.Items)).To(o.BeNumerically(">", 0), "Expected at least one ovnkube-node pod")

		g.By("Checking logs from each ovnkube-node pod for token exposure")
		failedPods := []string{}
		logErrors := []string{}

		for _, pod := range pods.Items {
			logOptions := &corev1.PodLogOptions{
				Container: "ovnkube-controller",
				TailLines: int64Ptr(10000),
			}

			req := clientset.CoreV1().Pods("openshift-ovn-kubernetes").GetLogs(pod.Name, logOptions)
			logs, err := req.DoRaw(ctx)
			if err != nil {
				logErrors = append(logErrors, pod.Name+": "+err.Error())
				continue
			}

			if logExposesAPIToken(string(logs)) {
				failedPods = append(failedPods, pod.Name)
			}
		}

		o.Expect(logErrors).To(o.BeEmpty(),
			"must retrieve ovnkube-controller logs from every ovnkube-node pod; failures: %v", logErrors)
		o.Expect(failedPods).To(o.BeEmpty(),
			"API token material found in ovnkube-controller logs for pods: %v", failedPods)
	})
})

// logExposesAPIToken reports whether log text appears to contain live token material.
// JWT blobs are flagged regardless of surrounding field names.
func logExposesAPIToken(logs string) bool {
	for _, line := range strings.Split(logs, "\n") {
		if jwtCompact.MatchString(line) {
			return true
		}

		lower := strings.ToLower(line)
		if idx := strings.Index(lower, "bearer "); idx >= 0 {
			rest := strings.TrimSpace(line[idx+len("bearer "):])
			if secretValuePresent(rest) {
				return true
			}
		}

		if m := tokenField.FindStringSubmatch(line); m != nil {
			val := m[4] + m[5] + m[6] // one of the value capture groups is set
			if secretValuePresent(val) {
				return true
			}
		}
	}
	return false
}

func secretValuePresent(rest string) bool {
	rest = strings.TrimSpace(rest)
	if rest == "" || strings.EqualFold(rest, "null") || rest == `""` || rest == "''" {
		return false
	}
	if strings.HasPrefix(rest, `"`) || strings.HasPrefix(rest, `'`) {
		if len(rest) == 1 {
			return false
		}
		rest = strings.TrimSpace(rest[1:])
	}
	rest = strings.TrimRight(rest, `"',`)
	if rest == "" || strings.EqualFold(rest, "null") ||
		strings.EqualFold(rest, "true") || strings.EqualFold(rest, "false") {
		return false
	}
	lower := strings.ToLower(rest)
	// ovnkube config dumps include TokenFile paths next to empty Token fields.
	if strings.Contains(lower, "tokenfile") || strings.HasPrefix(rest, "/") {
		return false
	}
	// Real exposures: JWT compact form or a long opaque secret value.
	if jwtCompact.MatchString(rest) || strings.HasPrefix(lower, "eyj") {
		return true
	}
	return len(rest) >= 32
}

func int64Ptr(i int64) *int64 {
	return &i
}
