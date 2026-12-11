// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package infraprovider

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	ocpdeploymentconfig "github.com/ovn-kubernetes/ovn-kubernetes/openshift/test/deploymentconfig"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/deploymentconfig"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/images"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/api"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/engine/container"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/engine/container/network"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/engine/testcontext"
)

// TestMain sets the OpenShift deployment config as main() does, without
// cluster access: images.AgnHost() reads it.
func TestMain(m *testing.M) {
	ocpDeploymentConfig, err := ocpdeploymentconfig.New(nil)
	if err != nil {
		panic(err)
	}
	deploymentconfig.Set(ocpDeploymentConfig)
	os.Exit(m.Run())
}

// noHypervisorRunner is the command runner for unit tests with no hypervisor.
// Run returns "no hypervisor", which shows the provider called podman.
type noHypervisorRunner struct{}

func (noHypervisorRunner) Run(string, ...string) (string, error) {
	return "", errors.New("no hypervisor")
}

// recordingRunner records hypervisor commands and answers network ls/create.
type recordingRunner struct {
	mu        sync.Mutex
	cmds      []string
	listJSON  string
	createOut string
	createErr error
}

func (r *recordingRunner) Run(bin string, args ...string) (string, error) {
	r.mu.Lock()
	r.cmds = append(r.cmds, bin+" "+strings.Join(args, " "))
	r.mu.Unlock()
	if len(args) >= 2 && args[0] == "network" && args[1] == "ls" {
		if r.listJSON == "" {
			return "[]", nil
		}
		return r.listJSON, nil
	}
	if len(args) >= 2 && args[0] == "network" && args[1] == "create" {
		if r.createErr != nil {
			return r.createOut, r.createErr
		}
		return "", nil
	}
	return "", errors.New("no hypervisor")
}

func (r *recordingRunner) commandLog() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.cmds, "\n")
}

func testMachineNetwork() api.Network {
	return &network.ContainerEngineNetwork{
		NetName: bmPrimaryNetworkName,
		Configs: []network.ContainerEngineNetworkConfig{{Subnet: "192.168.111.0/24"}},
	}
}

func testBaseInfra(r api.Runner) *baseInfra {
	return &baseInfra{
		runner:             r,
		engine:             container.NewEngine("podman", r),
		primaryNetworkName: bmPrimaryNetworkName,
		hostNetworkInfo:    &api.NetworkInterface{InfName: "ostestbm", IPv4: "192.168.111.1", IPv4Prefix: "192.168.111.0/24"},
		machineNetwork:     testMachineNetwork(),
		externalContainers: map[string]api.ExternalContainer{},
	}
}

// TestBaremetalProviderRejectsNetworkAttachOnIsolatedContainers checks that
// attach and detach are refused for a container created on ovnk-e2e-isolated.
// A node name is not one of those containers and reaches the base provider.
func TestBaremetalProviderRejectsNetworkAttachOnIsolatedContainers(t *testing.T) {
	base := testBaseInfra(noHypervisorRunner{})
	iso := newIsolatedContainers(noHypervisorRunner{}, base.machineNetwork, base.hostNetworkInfo)
	iso.created["noflood-ext-0-abcde"] = struct{}{}
	iso.created["eip-host"] = struct{}{}
	p := (&baremetalInfra{base: base, isolated: iso}).GetExternalContainerContextProvider(&testcontext.TestContext{})
	primary := &network.ContainerEngineNetwork{NetName: bmPrimaryNetworkName}
	for _, instance := range []string{"noflood-ext-0-abcde", "eip-host"} {
		if _, err := p.AttachNetwork(primary, instance); err == nil || !strings.Contains(err.Error(), "not supported") {
			t.Fatalf("AttachNetwork on %q: expected the unsupported error, got %v", instance, err)
		}
		if err := p.DetachNetwork(primary, instance); err == nil || !strings.Contains(err.Error(), "not supported") {
			t.Fatalf("DetachNetwork on %q: expected the unsupported error, got %v", instance, err)
		}
	}
	if _, err := p.AttachNetwork(primary, "worker-0"); err == nil || strings.Contains(err.Error(), "not supported") {
		t.Fatalf("AttachNetwork on a node: expected a base provider error, got %v", err)
	}
	if err := p.DetachNetwork(primary, "worker-0"); err == nil || strings.Contains(err.Error(), "not supported") {
		t.Fatalf("DetachNetwork on a node: expected a base provider error, got %v", err)
	}
}

// TestBaremetalProviderMatchesBaseWithoutFixture checks that the baremetal
// context provider, now used even without a secondary network, behaves like
// the base provider for the secondary shortcuts when that fixture is absent.
// Primary create is covered by TestBaremetalPrimaryContainerUsesIsolatedNetwork.
// (DeleteNetwork is left out: the engine retries a failing delete for 10s,
// and without the network both return nil.)
func TestBaremetalProviderMatchesBaseWithoutFixture(t *testing.T) {
	secondary := &network.ContainerEngineNetwork{NetName: bmSecondaryNetworkName}
	ops := map[string]func(p api.ExternalContainerContextProvider) (interface{}, error){
		"CreateNetwork secondarynetwork": func(p api.ExternalContainerContextProvider) (interface{}, error) {
			return p.CreateNetwork(bmSecondaryNetworkName, bmSecondaryIPv4Subnet)
		},
		"AttachNetwork secondarynetwork": func(p api.ExternalContainerContextProvider) (interface{}, error) {
			return p.AttachNetwork(secondary, "worker-0")
		},
		"DetachNetwork secondarynetwork": func(p api.ExternalContainerContextProvider) (interface{}, error) {
			return nil, p.DetachNetwork(secondary, "worker-0")
		},
		"CreateExternalContainer secondarynetwork": func(p api.ExternalContainerContextProvider) (interface{}, error) {
			return p.CreateExternalContainer(api.ExternalContainer{Name: "eip-sec", Image: images.AgnHost(), Network: secondary})
		},
	}
	base := testBaseInfra(noHypervisorRunner{})
	bm := &baremetalInfra{
		base:     base,
		isolated: newIsolatedContainers(noHypervisorRunner{}, base.machineNetwork, base.hostNetworkInfo),
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			ctx := &testcontext.TestContext{}
			gotV, gotErr := op(bm.GetExternalContainerContextProvider(ctx))
			wantV, wantErr := op(&baseContextProvider{parent: base, engine: base.engine.WithTestContext(ctx)})
			if got, want := fmt.Sprintf("%v, %v", gotV, gotErr), fmt.Sprintf("%v, %v", wantV, wantErr); got != want {
				t.Fatalf("baremetal provider differs from the base provider:\n got %s\nwant %s", got, want)
			}
		})
	}
}

// TestBaremetalPrimaryContainerUsesIsolatedNetwork checks that a primary
// container is created on ovnk-e2e-isolated rather than with --network host.
func TestBaremetalPrimaryContainerUsesIsolatedNetwork(t *testing.T) {
	rec := &recordingRunner{createErr: errors.New("no hypervisor")}
	base := testBaseInfra(rec)
	p := (&baremetalInfra{base: base, isolated: newIsolatedContainers(rec, base.machineNetwork, base.hostNetworkInfo)}).GetExternalContainerContextProvider(&testcontext.TestContext{})
	_, err := p.CreateExternalContainer(api.ExternalContainer{
		Name: "eip-host", Image: images.AgnHost(),
		Network: &network.ContainerEngineNetwork{NetName: bmPrimaryNetworkName},
	})
	if err == nil || !strings.Contains(err.Error(), "isolated container") {
		t.Fatalf("primary create: expected the isolated-container error, got %v", err)
	}
	log := rec.commandLog()
	if strings.Contains(log, "--network host") || strings.Contains(log, "--network=host") {
		t.Fatalf("primary create used host networking:\n%s", log)
	}
	if !strings.Contains(log, isolatedNetworkName) {
		t.Fatalf("primary create did not attempt %s:\n%s", isolatedNetworkName, log)
	}
}

// TestBaremetalIsolatedInterfaceLookup checks that a container created on
// ovnk-e2e-isolated is inspected there when the spec asks for ostestbm_net.
// frr keeps its static ostestbm_net addresses, and lbclient stays on ostestbm_net.
func TestBaremetalIsolatedInterfaceLookup(t *testing.T) {
	rec := &recordingRunner{}
	base := testBaseInfra(rec)
	iso := newIsolatedContainers(rec, base.machineNetwork, base.hostNetworkInfo)
	iso.created["eip-host"] = struct{}{}
	bm := &baremetalInfra{base: base, isolated: iso}
	primary := &network.ContainerEngineNetwork{NetName: bmPrimaryNetworkName}

	_, err := bm.GetExternalContainerNetworkInterface(api.ExternalContainer{Name: "eip-host"}, primary)
	if err == nil || !strings.Contains(err.Error(), isolatedNetworkName) {
		t.Fatalf("lookup of a primary container: expected %s, got %v", isolatedNetworkName, err)
	}

	// frr is pre-created on ostestbm_net and is answered without podman.
	before := rec.commandLog()
	got, err := bm.GetExternalContainerNetworkInterface(api.ExternalContainer{Name: externalFRRContainerName}, primary)
	if err != nil {
		t.Fatalf("frr lookup: %v", err)
	}
	if got.IPv4 != frrContainerPrimaryNetIPv4 {
		t.Fatalf("frr lookup IPv4 = %q, want %q", got.IPv4, frrContainerPrimaryNetIPv4)
	}
	if rec.commandLog() != before {
		t.Fatalf("frr lookup ran podman:\n%s", rec.commandLog())
	}

	_, err = bm.GetExternalContainerNetworkInterface(api.ExternalContainer{Name: "lbclient"}, primary)
	if err == nil || !strings.Contains(err.Error(), bmPrimaryNetworkName) || strings.Contains(err.Error(), isolatedNetworkName) {
		t.Fatalf("lbclient lookup: expected %s and not %s, got %v", bmPrimaryNetworkName, isolatedNetworkName, err)
	}
}
