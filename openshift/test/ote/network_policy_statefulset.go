package ote

import (
	"strings"

	g "github.com/onsi/ginkgo/v2"
	o "github.com/onsi/gomega"
	exutil "github.com/openshift/origin/test/extended/util"

	e2eoutput "k8s.io/kubernetes/test/e2e/framework/pod/output"

	oteutils "github.com/ovn-kubernetes/ovn-kubernetes/openshift/pkg/ote/utils"
)

var _ = g.Describe("[sig-network] SDN networkpolicy statefulset", func() {
	defer g.GinkgoRecover()

	var oc = exutil.NewCLI("networking-networkpolicy-statefulset")

	g.BeforeEach(func() {
		networkType := oteutils.CheckNetworkType(oc)
		if !strings.Contains(networkType, "ovn") {
			g.Skip("Skip testing on non-ovn cluster!!!")
		}
	})

	g.It("[JIRA:Networking][OTP][ovn-kubernetes-ote] NetworkPolicy egress with statefulset test", func() {
		oc.SetupProject()
		ns := oc.Namespace()

		g.By("Create a statefulset")
		// netshoot ships dig, which the egress DNS-resolution assertion relies on.
		// A statefulset's first pod has the deterministic name <statefulset>-0.
		oteutils.CreateNetshootStatefulSet(oc, "hello", ns)
		oteutils.WaitPodReady(oc, ns, "hello-0")

		g.By("Create egress networkpolicy")
		oteutils.CreateEgressAllowAllPolicy(oc, ns, "test-pods")
		output, err := oc.Run("get").Args("networkpolicy").Output()
		o.Expect(err).NotTo(o.HaveOccurred())
		o.Expect(output).To(o.ContainSubstring("allow-all-egress"))

		g.By("Verify the statefulset pod can still resolve DNS (egress) after applying the egress networkpolicy")
		digOutput, err := e2eoutput.RunHostCmd(ns, "hello-0", "dig +search kubernetes.default")
		o.Expect(err).NotTo(o.HaveOccurred())
		o.Expect(digOutput).Should(o.ContainSubstring("status: NOERROR"), "DNS query for kubernetes.default should resolve successfully (NOERROR) from the statefulset pod")
		o.Expect(digOutput).Should(o.ContainSubstring("ANSWER SECTION"), "DNS query for kubernetes.default should return an address record")
	})
})
