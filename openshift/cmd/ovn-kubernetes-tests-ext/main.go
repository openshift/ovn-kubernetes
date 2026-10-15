// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/ovn-kubernetes/ovn-kubernetes/openshift/test"
	ocpdeploymentconfig "github.com/ovn-kubernetes/ovn-kubernetes/openshift/test/deploymentconfig"
	"github.com/ovn-kubernetes/ovn-kubernetes/openshift/test/generated"
	ocpinfraprovider "github.com/ovn-kubernetes/ovn-kubernetes/openshift/test/infraprovider"
	deploymentconfigapi "github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/deploymentconfig/api"

	// import ovn-kubernetes tests
	_ "github.com/ovn-kubernetes/ovn-kubernetes/test/e2e"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/allocators"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/deploymentconfig"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider"

	kclientset "k8s.io/client-go/kubernetes"

	"github.com/openshift-eng/openshift-tests-extension/pkg/cmd"
	"github.com/openshift-eng/openshift-tests-extension/pkg/extension"
	"github.com/openshift-eng/openshift-tests-extension/pkg/extension/extensiontests"
	"github.com/openshift-eng/openshift-tests-extension/pkg/ginkgo"
	"github.com/spf13/cobra"

	"k8s.io/apimachinery/pkg/util/sets"

	// ensure providers are initialised for configuring infra
	_ "k8s.io/kubernetes/test/e2e/framework/providers/aws"
	_ "k8s.io/kubernetes/test/e2e/framework/providers/azure"
	_ "k8s.io/kubernetes/test/e2e/framework/providers/gce"
	_ "k8s.io/kubernetes/test/e2e/framework/providers/kubemark"
	_ "k8s.io/kubernetes/test/e2e/framework/providers/openstack"
	_ "k8s.io/kubernetes/test/e2e/framework/providers/vsphere"

	// ensure that logging flags are part of the command line.
	_ "k8s.io/component-base/logs/testinit"
)

var ocpInfra *ocpinfraprovider.OpenshiftInfraProvider

const (
	// Feature labels used for test categorization and filtering
	featureLabelEVPN                  = "Feature:EVPN"
	featureLabelNetworkSegmentation   = "Feature:NetworkSegmentation"
	featureLabelVirtualMachineSupport = "Feature:VirtualMachineSupport"
	featureLabelEgressIP              = "Feature:EgressIP"
	featureLabelMACSecurity           = "Feature:MACSecurity"
	// Test constants used for test categorization and filtering
	EIPSecondaryNetworkTestPrefix = "secondary-host-eip"
	// nofloodMACBindingDescribe is the Describe text of the upstream no-flood
	// MAC binding mirroring specs that run against isolated external containers.
	nofloodMACBindingDescribe       = "MAC binding mirroring with ARP/NDP flood disabled"
	featureLabelNoOverlay           = "Feature:NoOverlay"
	featureLabelRouteAdvertisements = "Feature:RouteAdvertisements"

	// Upstream labels for the no-overlay specs needing, respectively, an
	// unencapsulated default network and a cluster internal BGP fabric.
	featureLabelNoOverlayDefaultNetwork = "Feature:NoOverlayDefaultNetwork"
	featureLabelNoOverlayManagedRouting = "Feature:NoOverlayManagedRouting"

	// defaultNetworkNoOverlaySuite matches the same specs by Describe text, for
	// as long as this tree predates the labels. Drop it once they land here.
	defaultNetworkNoOverlaySuite = "No-Overlay: Default network is enabled with no-overlay"
)

// Name fragments identifying specs that exercise no-overlay with managed
// routing, where ovn-kubernetes owns the BGP configuration. They need the
// cluster internal BGP fabric to be configured, see HasManagedBGP.
//
// featureLabelNoOverlayManagedRouting does not replace these: upstream nests
// these specs in the default network Describe, so they inherit its labels and
// carry none of their own.
//
// The leading space matters: without it "unmanaged routing", used by the specs
// that bring their own RouteAdvertisements, would match too.
var managedRoutingNameFragments = []string{
	" managed routing",
	" managed mode routing",
}

// isDefaultNetworkNoOverlaySpec reports whether the spec needs the cluster
// default network itself to be unencapsulated.
func isDefaultNetworkNoOverlaySpec(spec *extensiontests.ExtensionTestSpec) bool {
	return spec.Labels.Has(featureLabelNoOverlayDefaultNetwork) ||
		strings.Contains(spec.Name, defaultNetworkNoOverlaySuite)
}

// requiresManagedBGP reports whether the spec exercises managed routing.
func requiresManagedBGP(spec *extensiontests.ExtensionTestSpec) bool {
	if spec.Labels.Has(featureLabelNoOverlayManagedRouting) {
		return true
	}
	for _, fragment := range managedRoutingNameFragments {
		if strings.Contains(spec.Name, fragment) {
			return true
		}
	}
	return false
}

// shouldIncludeTest determines if a test should be included based on cluster capabilities
// and test labels. When ocpInfra is nil (no cluster access), all tests are included.
func shouldIncludeTest(spec *extensiontests.ExtensionTestSpec) bool {
	// Disable specs that are not explicitly assigned a lifecycle
	if spec.Lifecycle == "" {
		return false
	}
	// Exclude explicitly disabled tests
	if strings.Contains(spec.Name, "[Disabled:") {
		return false
	}

	// Without cluster access, include all eligible tests
	if ocpInfra == nil || !ocpInfra.HasClusterInfra() {
		return true
	}

	// EVPN tests: only include if EVPN is enabled in the cluster
	isEVPN := spec.Labels.Has(featureLabelEVPN)
	evpnEnabled := ocpInfra.CheckForEVPN()
	if !evpnEnabled && isEVPN {
		return false
	}

	// secondary-host-eip tests: only include on platforms with a
	// pre-configured secondary network (currently baremetal only)
	if strings.Contains(spec.Name, EIPSecondaryNetworkTestPrefix) && !ocpInfra.HasSecondaryHostEIPSupport() {
		return false
	}
	// EgressIP host-networked pods tests require opening ports (30000 to 32767) on cluster nodes,
	// which is not yet configured on bastion-based platforms.
	// They are also excluded on clusters with UDN ARP/NDP flood disabled: the
	// spec has failed there and, because failed specs keep their namespace
	// (DeleteNamespaceOnFailure=false in the ext harness), the leftover
	// primary UDN of its network joins the MAC binding mirror group and
	// breaks the exact-set assertions of the no-flood specs that follow.
	if strings.Contains(spec.Name, "Should validate the egress IP SNAT functionality against host-networked pods") &&
		(ocpInfra.IsCloudPlatform() || ocpInfra.IsArpfloodDisabled()) {
		return false
	}
	// The no-flood MAC binding mirroring specs need two external containers
	// with their own IP and MAC on the cluster's L2 network. On cloud
	// platforms the external containers share the bastion's IP, so the specs
	// could pass without exercising two distinct hosts.
	if strings.Contains(spec.Name, nofloodMACBindingDescribe) && ocpInfra.IsCloudPlatform() {
		return false
	}
	// On GCP, nodes have a /32 primary interface address
	// (k8s.ovn.org/node-primary-ifaddr: {"ipv4":"10.0.128.x/32"}), so
	// isOVNNetworkIP returns false for any EgressIP because no IP other
	// than the node's own can fall within a /32 network. This causes
	// BridgeEIPAddrManager to skip assigning the EIP to the bridge
	// interface, breaking IFA_PROTO verification. On OpenShift, network
	// segmentation is enabled by default so the IFA_PROTO check runs for
	// all network types including Cluster Default — hence the
	// "disabling egress nodes" test is also skipped for Cluster Default.
	// Tracking via https://redhat.atlassian.net/browse/OCPBUGS-122016.
	if ocpInfra.IsGCPPlatform() && spec.Labels.Has(featureLabelEgressIP) &&
		(spec.Labels.Has(featureLabelNetworkSegmentation) || strings.Contains(spec.Name, "Primary UDN") ||
			strings.Contains(spec.Name, "disabling egress nodes with egress-assignable label")) {
		return false
	}

	// BGP tests: only include if the cluster advertises routes through FRR and
	// an external FRR router is reachable to inspect those routes with. EVPN
	// specs are left to the stricter EVPN check above, so that this does not
	// become a second way for the blocking EVPN suite to disappear.
	if !isEVPN && spec.Labels.Has(featureLabelRouteAdvertisements) && !ocpInfra.CheckForRouteAdvertisements() {
		return false
	}

	// No-overlay tests: only include if the cluster can run networks
	// unencapsulated. Specs covering the cluster default network additionally
	// require that network to have been installed with transport=NoOverlay.
	if spec.Labels.Has(featureLabelNoOverlay) {
		if !ocpInfra.CheckForNoOverlay() {
			return false
		}
		if isDefaultNetworkNoOverlaySpec(spec) && !ocpInfra.IsDefaultNetworkNoOverlay() {
			return false
		}
		// Managed routing has ovn-kubernetes create the RouteAdvertisements and
		// the FRRConfiguration itself, which it only does once the cluster
		// internal BGP fabric is configured.
		if requiresManagedBGP(spec) && !ocpInfra.HasManagedBGP() {
			return false
		}
	}

	// FUP: not having to detect the environment, and just be able to
	// run what we want through the definition of the appropriate test
	// suites

	if spec.Labels.Has(featureLabelMACSecurity) && !ocpInfra.MACSecuritySupported() {
		return false
	}

	return true
}

func main() {
	// Create our registry of openshift-tests extensions
	extensionRegistry := extension.NewRegistry()
	ovnTestsExtension := extension.NewExtension("openshift", "payload", "ovn-kubernetes")
	// add ovn-kubernetes test suites into openshift suites
	// by default, we treat all tests as parallel and only expose tests as Serial if the appropriate label is added - "Serial"
	// No Parents: these tests run only in ovn-kubernetes/conformance/*, not the product-wide openshift/conformance/*.
	// To inject a subset later, label those tests and add a suite with Parents=[openshift/conformance/parallel] + a matching qualifier.
	ovnTestsExtension.AddSuite(extension.Suite{
		Name:        "ovn-kubernetes/conformance/serial",
		Parallelism: 1,
		Qualifiers:  []string{"name.contains('[Suite:ovn-kubernetes/conformance/serial') && !name.contains('[Suite:ovn-kubernetes/conformance/serial/virtualization')"},
	})

	ovnTestsExtension.AddSuite(extension.Suite{
		Name:       "ovn-kubernetes/conformance/parallel",
		Qualifiers: []string{"name.contains('[Suite:ovn-kubernetes/conformance/parallel') && !name.contains('[Suite:ovn-kubernetes/conformance/parallel/virtualization')"},
	})

	ovnTestsExtension.AddSuite(extension.Suite{
		Name:       "ovn-kubernetes/conformance/serial/virtualization",
		Qualifiers: []string{"name.contains('[Suite:ovn-kubernetes/conformance/serial/virtualization')"},
	})

	// Initialize cluster infra if kubeconfig is available. When no kubeconfig is present
	// (e.g. during "info" or "list tests"), ocpInfra stays nil and all tests are listed.
	// Must happen before BuildExtensionTestSpecsFromOpenShiftGinkgoSuite because Ginkgo
	// Entry() arguments are evaluated during tree construction, triggering UDN subnet
	// allocation which queries the infra provider for network exclusions.
	// Ensure calling methods do not log any output, as this can break test listing with
	// errors such as: "invalid character 'I' looking for beginning of value"
	cfg, cfgErr := getKubeConfig()
	// Set deployment config before infra provider initialization, because
	// ocpinfraprovider.New → configureTestEnvs calls deploymentconfig.Get().
	ocpDeploymentConfig, err := ocpdeploymentconfig.New(cfg)
	if err != nil {
		panic(err)
	}
	deploymentconfig.Set(ocpDeploymentConfig)
	var infraErr error
	if cfgErr == nil {
		infra, err := ocpinfraprovider.New(cfg)
		if err != nil {
			infraErr = err
		} else {
			ocpInfra = infra
		}
	}
	// Always set the infra provider so that tree-construction-time calls
	// (e.g. UDN subnet allocation) do not panic. When no cluster is
	// available, the provider returns safe zero-value defaults.
	if ocpInfra == nil {
		ocpInfra = &ocpinfraprovider.OpenshiftInfraProvider{}
	}
	infraprovider.Set(ocpInfra)

	specs, err := ginkgo.BuildExtensionTestSpecsFromOpenShiftGinkgoSuite(extensiontests.AllTestsIncludingVendored())
	if err != nil {
		panic(err)
	}

	// Select the external images used by the enabled OTE tests.
	deploymentconfig.Get().AddRequiredImage(deploymentconfigapi.Agnhost,
		deploymentconfigapi.FedoraKubevirtContainerDisk,
		deploymentconfigapi.Netshoot)
	if err := registerTestImages(ovnTestsExtension); err != nil {
		panic(err)
	}

	// Initialization for kube ginkgo test framework needs to run before all tests execute
	specs.AddBeforeAll(func() {
		if cfgErr != nil {
			panic(cfgErr)
		}
		if infraErr != nil {
			panic(infraErr)
		}
		if err := initializeTestFramework(os.Getenv("TEST_PROVIDER"), cfg); err != nil {
			panic(err)
		}
		client, err := kclientset.NewForConfig(cfg)
		if err != nil {
			panic(fmt.Sprintf("failed to create k8s clientset: %v", err))
		}
		if err := ocpInfra.EnableSecondaryForwarding(client); err != nil {
			panic(fmt.Sprintf("failed to enable secondary network forwarding: %v", err))
		}
		if err := allocators.InitPrimaryIPAllocator(client.CoreV1().Nodes()); err != nil {
			panic(fmt.Sprintf("failed to initialize node primary IP allocator: %v", err))
		}
	})

	informingTests := sets.New(test.InformingTests...)
	blockingTests := sets.New(test.BlockingTests...)

	specs.Walk(func(spec *extensiontests.ExtensionTestSpec) {
		for _, label := range getTestExtensionLabels() {
			spec.Labels.Insert(label)
		}

		// Exclude Network Segmentation and Kubevirt tests on SingleReplica topology (e.g., MicroShift, SNO)
		// These tests require at least 2 nodes and will fail on single-node deployments
		if spec.Labels.HasAny(featureLabelNetworkSegmentation, featureLabelVirtualMachineSupport) {
			spec.Exclude(extensiontests.TopologyEquals("SingleReplica"))
		}

		if annotations, ok := generated.AppendedAnnotations[spec.Name]; ok {
			spec.Name += " " + annotations
		}

		// prepend other labels by matching on existing spec labels
		for _, label := range getPrependLabels(spec.Labels) {
			spec.Labels.Insert(label)
		}

		spec.Name = generatePrependedLabelsStr(spec.Labels) + " " + spec.Name // prepend ginkgo labels to test name

		switch {
		case informingTests.Has(spec.Name):
			spec.Lifecycle = extensiontests.LifecycleInforming
		case blockingTests.Has(spec.Name):
			spec.Lifecycle = extensiontests.LifecycleBlocking
		default:
			spec.Lifecycle = ""
		}
	})

	specs = specs.Select(shouldIncludeTest)

	specs.AddAfterEach(func(res *extensiontests.ExtensionTestResult) {
		if res.Result != extensiontests.ResultFailed ||
			!strings.Contains(res.Error, ocpinfraprovider.ErrExternalInfraNotAvailable) {
			return
		}
		res.Result = extensiontests.ResultSkipped
		// Preserve the original failure as the skip reason. Consumers build the
		// JUnit skip message from Details and Output, not from Error, so the
		// reason would otherwise be lost.
		res.AddDetails("skip-reason", res.Error)
		res.Output = fmt.Sprintf("%s\nSKIPPED: %s", res.Output, res.Error)
	})

	ovnTestsExtension.AddSpecs(specs)
	extensionRegistry.Register(ovnTestsExtension)
	root := &cobra.Command{
		Long: "OVN-Kubernetes tests extension for OpenShift",
	}
	root.AddCommand(
		cmd.DefaultExtensionCommands(extensionRegistry)...,
	)
	if err := func() error {
		return root.Execute()
	}(); err != nil {
		os.Exit(1)
	}
}
