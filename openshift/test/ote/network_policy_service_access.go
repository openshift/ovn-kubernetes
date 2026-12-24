package ote

import (
	"fmt"
	"os/exec"
	"strings"
	"time"

	g "github.com/onsi/ginkgo/v2"
	o "github.com/onsi/gomega"
	exutil "github.com/openshift/origin/test/extended/util"

	e2e "k8s.io/kubernetes/test/e2e/framework"
	e2eoutput "k8s.io/kubernetes/test/e2e/framework/pod/output"

	oteutils "github.com/ovn-kubernetes/ovn-kubernetes/openshift/pkg/ote/utils"
)

var _ = g.Describe("[sig-network] SDN networkpolicy service access", func() {
	defer g.GinkgoRecover()

	var oc = exutil.NewCLI("networking-networkpolicy-service")

	g.BeforeEach(func() {
		networkType := oteutils.CheckNetworkType(oc)
		if !strings.Contains(networkType, "ovn") {
			g.Skip("Skip testing on non-ovn cluster!!!")
		}
	})

	g.It("[JIRA:Networking][OTP][ovn-kubernetes-ote][FdpOvnOvs] 49076-service domain can be resolved when egress type is enabled", func() {
		g.By("create new namespace")
		oc.SetupProject()
		ns := oc.Namespace()

		g.By("create test pods")
		// netshoot ships dig, which the DNS-resolution assertions below rely on.
		oteutils.CreateNetshootPod(oc, "test-pod", ns, map[string]string{"name": "test-pods"})
		oteutils.CreateNetshootPod(oc, "hellosdn", ns, map[string]string{"name": "hellosdn"})
		oteutils.WaitPodReady(oc, ns, "test-pod")
		oteutils.WaitPodReady(oc, ns, "hellosdn")

		g.By("create egress and ingress type networkpolicy")
		oteutils.CreateEgressAllowAllPolicy(oc, ns, "test-pods")
		output, err := oc.Run("get").Args("networkpolicy").Output()
		o.Expect(err).NotTo(o.HaveOccurred())
		o.Expect(output).To(o.ContainSubstring("allow-all-egress"))
		oteutils.CreateIngressAllowAllPolicy(oc, ns, "hellosdn")
		output, err = oc.Run("get").Args("networkpolicy").Output()
		o.Expect(err).NotTo(o.HaveOccurred())
		o.Expect(output).To(o.ContainSubstring("allow-all-ingress"))

		g.By("check hellosdn pod can resolve the dns after applying the networkpolicy")
		digOutput, err := e2eoutput.RunHostCmd(ns, "hellosdn", "dig +search kubernetes.default")
		o.Expect(err).NotTo(o.HaveOccurred())
		o.Expect(digOutput).Should(o.ContainSubstring("status: NOERROR"), "DNS query for kubernetes.default should resolve successfully (NOERROR), not NXDOMAIN")
		o.Expect(digOutput).Should(o.ContainSubstring("ANSWER SECTION"), "DNS query for kubernetes.default should return an address record")
		o.Expect(digOutput).ShouldNot(o.ContainSubstring("connection timed out"))

		g.By("check test-pod can resolve the dns after applying the networkpolicy")
		digOutput, err = e2eoutput.RunHostCmd(ns, "test-pod", "dig +search kubernetes.default")
		o.Expect(err).NotTo(o.HaveOccurred())
		o.Expect(digOutput).Should(o.ContainSubstring("status: NOERROR"), "DNS query for kubernetes.default should resolve successfully (NOERROR), not NXDOMAIN")
		o.Expect(digOutput).Should(o.ContainSubstring("ANSWER SECTION"), "DNS query for kubernetes.default should return an address record")
		o.Expect(digOutput).ShouldNot(o.ContainSubstring("connection timed out"))
	})

	g.It("[JIRA:Networking][OTP][ovn-kubernetes-ote][FdpOvnOvs] 66085-Creating egress network policies for allowing to same namespace and openshift dns in namespace prevents the pod from reaching its own service", func() {
		var (
			podsInProject = []string{"hello-pod-1", "other-pod"}
			svcURL        string
		)

		g.By("Get first namespace and create another")
		oc.SetupProject()
		ns := oc.Namespace()

		g.By("Create set of pods with different labels")
		for _, podItem := range podsInProject {
			oteutils.CreateAgnhostPod(oc, podItem, ns, map[string]string{"name": "hello-pod"})
			oteutils.WaitPodReady(oc, ns, podItem)
		}
		g.By("Label the pods to ensure the pod does not serve the service")
		_, reLabelErr := oc.AsAdmin().WithoutNamespace().Run("label").Args("-n", ns, "--overwrite", "pod", podsInProject[1], "name=other-pod").Output()
		o.Expect(reLabelErr).NotTo(o.HaveOccurred())

		g.By("Create a service for one of the pods")
		oteutils.CreateClusterIPService(oc, "test-service", ns, "hello-pod", "Cluster")
		g.By("Check service status")
		svcOutput, err := oc.AsAdmin().WithoutNamespace().Run("get").Args("service", "-n", ns, "test-service").Output()
		o.Expect(err).NotTo(o.HaveOccurred())
		o.Expect(svcOutput).Should(o.ContainSubstring("test-service"))

		g.By("Obtain the service URL")
		svcURL = fmt.Sprintf("http://test-service.%s.svc:27017/hostname", ns)
		e2e.Logf("Service URL %s", svcURL)
		g.By("Check the connectivity to service from the pods in the namespace")
		for _, podItem := range podsInProject {
			pod := podItem
			o.Eventually(func() error {
				output, err := e2eoutput.RunHostCmd(ns, pod, "curl --connect-timeout 5 -s "+svcURL)
				if err != nil {
					return fmt.Errorf("curl failed: %v", err)
				}
				if strings.TrimSpace(output) == "" {
					return fmt.Errorf("expected a non-empty response from the service, got empty output")
				}
				return nil
			}, 30*time.Second, 2*time.Second).Should(o.Succeed(), "Service should be reachable from pod %s", pod)
		}

		g.By("Create the network policies in the namespace")
		g.By("Create the allow to same namespace policy in the namespace")
		oteutils.CreateAllowToSameNamespacePolicy(oc, ns)
		output, err := oc.Run("get").Args("networkpolicy").Output()
		o.Expect(err).NotTo(o.HaveOccurred())
		o.Expect(output).To(o.ContainSubstring("allow-to-same-namespace"))
		g.By("Create the allow to DNS policy in the namespace")
		oteutils.CreateAllowToOpenshiftDNSPolicy(oc, ns)
		output, err = oc.Run("get").Args("networkpolicy").Output()
		o.Expect(err).NotTo(o.HaveOccurred())
		o.Expect(output).To(o.ContainSubstring("allow-to-openshift-dns"))

		g.By("Create another pod to serve the service")
		oteutils.CreateAgnhostPod(oc, "hello-pod-2", ns, map[string]string{"name": "hello-pod"})
		oteutils.WaitPodReady(oc, ns, "hello-pod-2")
		podsInProject = append(podsInProject, "hello-pod-2")

		g.By("Check the connectivity to service again from the pods in the namespace")
		for _, eachPod := range podsInProject {
			pod := eachPod
			o.Eventually(func() error {
				output, err := e2eoutput.RunHostCmd(ns, pod, "curl --connect-timeout 5 -s "+svcURL)
				if err != nil {
					return fmt.Errorf("curl failed: %v", err)
				}
				if strings.TrimSpace(output) == "" {
					return fmt.Errorf("expected a non-empty response from the service, got empty output")
				}
				return nil
			}, 30*time.Second, 2*time.Second).Should(o.Succeed(), "Service should be reachable from pod %s", pod)
		}
	})

	g.It("[JIRA:Networking][OTP][ovn-kubernetes-ote][FdpOvnOvs] 68660-Exposed route of the service should be accessible when allowing inbound traffic from any namespace network policy is created.", func() {
		serviceName := "test-service-68660"

		g.By("Get namespace")
		oc.SetupProject()
		ns := oc.Namespace()

		g.By("Create a hello pod in namespace")
		oteutils.CreateAgnhostPod(oc, "hello-pod", ns, map[string]string{"name": "hello-pod"})
		oteutils.WaitPodReady(oc, ns, "hello-pod")
		g.By("Create a test service which is in front of the above pod")
		oteutils.CreateClusterIPService(oc, serviceName, ns, "hello-pod", "Local")

		g.By("Expose the service through a route")
		// Use a short route name so the generated route host stays within the
		// 63-character DNS label limit (service name + long namespace would exceed it).
		routeName := "route-68660"
		err := oc.AsAdmin().WithoutNamespace().Run("expose").Args("svc", serviceName, "--name", routeName, "-n", ns).Execute()
		o.Expect(err).NotTo(o.HaveOccurred())
		svcRoute, routeErr := oc.AsAdmin().Run("get").Args("route", routeName, "-n", ns, "-o=jsonpath={.spec.host}").Output()
		o.Expect(routeErr).NotTo(o.HaveOccurred())
		o.Expect(svcRoute).ShouldNot(o.Equal(""))

		g.By("Access the route before network policy creation")
		// agnhost netexec serves 200 on /healthz; "/" returns 404, so probe the
		// health endpoint through the route.
		routeHealthz := svcRoute + "/healthz"
		var svcErr error
		var routeCurlOutput []byte
		o.Eventually(func() string {
			routeCurlOutput, svcErr = exec.Command("bash", "-c", "curl -sI "+routeHealthz).Output()
			if svcErr != nil {
				e2e.Logf("Wait for service to be accessible through route, %v", svcErr)
			}
			return string(routeCurlOutput)
		}, "15s", "5s").Should(o.ContainSubstring("200 OK"), fmt.Sprintf("Service inaccessible through route %s", string(routeCurlOutput)))

		g.By("Create a network policy in namespace")
		oteutils.CreateAllowFromAllNamespacesPolicy(oc, ns)
		output, err := oc.Run("get").Args("networkpolicy").Output()
		o.Expect(err).NotTo(o.HaveOccurred())
		o.Expect(output).To(o.ContainSubstring("allow-from-all-namespaces"))

		g.By("Access the route after network policy creation")
		// Policy creation returns once the object exists, not once it is enforced,
		// so poll the route until it is reachable again.
		o.Eventually(func() string {
			routeCurlOutput, svcErr = exec.Command("bash", "-c", "curl -sI "+routeHealthz).Output()
			if svcErr != nil {
				e2e.Logf("Wait for service to be accessible through route, %v", svcErr)
			}
			return string(routeCurlOutput)
		}, "30s", "5s").Should(o.ContainSubstring("200 OK"), fmt.Sprintf("Service inaccessible through route %s", string(routeCurlOutput)))
	})
})
