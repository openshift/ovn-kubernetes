// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package infraprovider

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/api"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/engine/container"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider/engine/testcontext"
)

// fakeRunner records the command and args passed to Run.
type fakeRunner struct {
	lastCommand string
	lastArgs    []string
	runFn       func(command string, args ...string) (string, error)
}

func (f *fakeRunner) Run(command string, args ...string) (string, error) {
	f.lastCommand = command
	f.lastArgs = args
	if f.runFn != nil {
		return f.runFn(command, args...)
	}
	return "", nil
}

func TestExtractDevFromRouteJSON(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{
			name:  "valid route with dev",
			input: `[{"dst":"default","gateway":"10.0.0.1","dev":"eth0","protocol":"dhcp","metric":100}]`,
			want:  "eth0",
		},
		{
			name:  "empty routes",
			input: `[]`,
			want:  "",
		},
		{
			name:    "missing dev field",
			input:   `[{"dst":"default","gateway":"10.0.0.1"}]`,
			wantErr: true,
		},
		{
			name:    "malformed JSON",
			input:   `not json`,
			wantErr: true,
		},
		{
			name:  "multiple routes picks first",
			input: `[{"dev":"eth0","metric":100},{"dev":"eth1","metric":200}]`,
			want:  "eth0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := extractDevFromRouteJSON(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("extractDevFromRouteJSON() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("extractDevFromRouteJSON() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseInterfaceAddresses(t *testing.T) {
	tests := []struct {
		name       string
		devName    string
		jsonStr    string
		wantIPv4   string
		wantIPv6   string
		wantPrefix string
		wantErr    bool
	}{
		{
			name:     "IPv4 only",
			devName:  "eth0",
			jsonStr:  `[{"ifname":"eth0","address":"aa:bb:cc:dd:ee:ff","addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24}]}]`,
			wantIPv4: "10.0.0.5",
		},
		{
			name:     "IPv6 only (non-link-local)",
			devName:  "eth0",
			jsonStr:  `[{"ifname":"eth0","address":"aa:bb:cc:dd:ee:ff","addr_info":[{"family":"inet6","local":"2001:db8::1","prefixlen":64}]}]`,
			wantIPv6: "2001:db8::1",
		},
		{
			name:     "dual-stack",
			devName:  "eth0",
			jsonStr:  `[{"ifname":"eth0","address":"aa:bb:cc:dd:ee:ff","addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24},{"family":"inet6","local":"2001:db8::1","prefixlen":64}]}]`,
			wantIPv4: "10.0.0.5",
			wantIPv6: "2001:db8::1",
		},
		{
			name:     "link-local IPv6 skipped",
			devName:  "eth0",
			jsonStr:  `[{"ifname":"eth0","address":"aa:bb:cc:dd:ee:ff","addr_info":[{"family":"inet6","local":"fe80::1","prefixlen":64},{"family":"inet6","local":"2001:db8::1","prefixlen":64}]}]`,
			wantIPv6: "2001:db8::1",
		},
		{
			name:    "only link-local IPv6",
			devName: "eth0",
			jsonStr: `[{"ifname":"eth0","address":"aa:bb:cc:dd:ee:ff","addr_info":[{"family":"inet6","local":"fe80::1","prefixlen":64}]}]`,
		},
		{
			name:    "empty addr_info",
			devName: "eth0",
			jsonStr: `[{"ifname":"eth0","address":"aa:bb:cc:dd:ee:ff","addr_info":[]}]`,
		},
		{
			name:    "empty links array",
			devName: "eth0",
			jsonStr: `[]`,
			wantErr: true,
		},
		{
			name:    "malformed JSON",
			devName: "eth0",
			jsonStr: `{invalid`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseInterfaceAddresses(tt.devName, tt.jsonStr)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseInterfaceAddresses() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if got.IPv4 != tt.wantIPv4 {
				t.Errorf("IPv4 = %q, want %q", got.IPv4, tt.wantIPv4)
			}
			if got.IPv6 != tt.wantIPv6 {
				t.Errorf("IPv6 = %q, want %q", got.IPv6, tt.wantIPv6)
			}
			if got.InfName != tt.devName {
				t.Errorf("InfName = %q, want %q", got.InfName, tt.devName)
			}
		})
	}
}

func TestBuildMachineNetwork(t *testing.T) {
	tests := []struct {
		name    string
		netName string
		netInfo *api.NetworkInterface
		wantV4  string
		wantV6  string
		wantErr bool
	}{
		{
			name:    "nil netInfo",
			netName: "host",
			netInfo: nil,
			wantErr: true,
		},
		{
			name:    "IPv4 only",
			netName: "host",
			netInfo: &api.NetworkInterface{IPv4Prefix: "10.0.0.0/24"},
			wantV4:  "10.0.0.0/24",
		},
		{
			name:    "IPv6 only",
			netName: "host",
			netInfo: &api.NetworkInterface{IPv6Prefix: "2001:db8::/64"},
			wantV6:  "2001:db8::/64",
		},
		{
			name:    "dual-stack",
			netName: "host",
			netInfo: &api.NetworkInterface{IPv4Prefix: "10.0.0.0/24", IPv6Prefix: "2001:db8::/64"},
			wantV4:  "10.0.0.0/24",
			wantV6:  "2001:db8::/64",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			net, err := buildMachineNetwork(tt.netName, tt.netInfo)
			if (err != nil) != tt.wantErr {
				t.Fatalf("buildMachineNetwork() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if net == nil {
				t.Fatal("buildMachineNetwork() returned nil network")
				return
			}
			if net.Name() != tt.netName {
				t.Errorf("Name() = %q, want %q", net.Name(), tt.netName)
			}
			gotV4, gotV6, err := net.IPv4IPv6Subnets()
			if err != nil {
				t.Fatalf("IPv4IPv6Subnets() error = %v", err)
			}
			if gotV4 != tt.wantV4 {
				t.Errorf("IPv4 subnet = %q, want %q", gotV4, tt.wantV4)
			}
			if gotV6 != tt.wantV6 {
				t.Errorf("IPv6 subnet = %q, want %q", gotV6, tt.wantV6)
			}
		})
	}
}

func TestSudoRunner(t *testing.T) {
	inner := &fakeRunner{}
	sr := &sudoRunner{inner: inner}

	_, _ = sr.Run("podman", "run", "--name", "test")

	if inner.lastCommand != "sudo" {
		t.Errorf("expected command %q, got %q", "sudo", inner.lastCommand)
	}
	wantArgs := []string{"podman", "run", "--name", "test"}
	if len(inner.lastArgs) != len(wantArgs) {
		t.Fatalf("expected %d args, got %d", len(wantArgs), len(inner.lastArgs))
	}
	for i, a := range wantArgs {
		if inner.lastArgs[i] != a {
			t.Errorf("arg[%d] = %q, want %q", i, inner.lastArgs[i], a)
		}
	}
}

func TestInfrastructureNetworkExclusions(t *testing.T) {
	tests := []struct {
		name           string
		hostNetInfo    *api.NetworkInterface
		wantV4Count    int
		wantV6Count    int
		wantV4Contains string
		wantV6Contains string
	}{
		{
			name:        "nil hostNetworkInfo",
			hostNetInfo: nil,
			wantV4Count: 0,
			wantV6Count: 0,
		},
		{
			name:           "IPv4 only",
			hostNetInfo:    &api.NetworkInterface{IPv4Prefix: "10.0.0.5/24"},
			wantV4Count:    1,
			wantV6Count:    0,
			wantV4Contains: "10.0.0.0/24",
		},
		{
			name:           "IPv6 only",
			hostNetInfo:    &api.NetworkInterface{IPv6Prefix: "2001:db8::1/64"},
			wantV4Count:    0,
			wantV6Count:    1,
			wantV6Contains: "2001:db8::/64",
		},
		{
			name:           "dual-stack",
			hostNetInfo:    &api.NetworkInterface{IPv4Prefix: "192.168.1.10/16", IPv6Prefix: "fd00::5/120"},
			wantV4Count:    1,
			wantV6Count:    1,
			wantV4Contains: "192.168.0.0/16",
			wantV6Contains: "fd00::/120",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &baseInfra{hostNetworkInfo: tt.hostNetInfo}
			ipv4, ipv6 := b.InfrastructureNetworkExclusions()
			if ipv4.Len() != tt.wantV4Count {
				t.Errorf("IPv4 set length = %d, want %d", ipv4.Len(), tt.wantV4Count)
			}
			if ipv6.Len() != tt.wantV6Count {
				t.Errorf("IPv6 set length = %d, want %d", ipv6.Len(), tt.wantV6Count)
			}
			if tt.wantV4Contains != "" && !ipv4.Has(tt.wantV4Contains) {
				t.Errorf("IPv4 set should contain %q, got %v", tt.wantV4Contains, ipv4.UnsortedList())
			}
			if tt.wantV6Contains != "" && !ipv6.Has(tt.wantV6Contains) {
				t.Errorf("IPv6 set should contain %q, got %v", tt.wantV6Contains, ipv6.UnsortedList())
			}
		})
	}
}

func TestHostNetworkedContainerCleanup(t *testing.T) {
	primaryNetwork, err := buildMachineNetwork("host", &api.NetworkInterface{IPv4Prefix: "192.0.2.0/24"})
	if err != nil {
		t.Fatalf("failed to build primary network: %v", err)
	}
	secondaryNetwork, err := buildMachineNetwork(bmSecondaryNetworkName, &api.NetworkInterface{IPv4Prefix: "198.51.100.0/24"})
	if err != nil {
		t.Fatalf("failed to build secondary network: %v", err)
	}

	for _, tt := range []struct {
		name           string
		extPort        uint16
		deleteErr      error
		secondary      bool
		wantCached     bool
		wantEvents     []string
		wantCleanupErr bool
	}{
		{name: "port-bearing container is deleted before release", extPort: 12000, wantEvents: []string{"delete", "release"}},
		{name: "bare-metal secondary listener is deleted before release", extPort: 12000, secondary: true, wantEvents: []string{"delete", "release"}},
		{name: "failed deletion retains the port", extPort: 12000, deleteErr: errors.New("delete failed"), wantCached: true, wantEvents: []string{"delete"}, wantCleanupErr: true},
		{name: "container without a port remains cached", wantCached: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var events []string
			containerName := "external-client"
			if tt.extPort != 0 {
				containerName += "-12000"
			}
			externalContainer := api.ExternalContainer{
				Name:    containerName,
				Network: primaryNetwork,
				ExtPort: tt.extPort,
			}
			if tt.secondary {
				externalContainer.Network = secondaryNetwork
			}
			testContext := &testcontext.TestContext{}
			runner := &fakeRunner{runFn: func(command string, args ...string) (string, error) {
				events = append(events, "delete")
				return "", tt.deleteErr
			}}
			engine := container.NewEngine(containerRuntime, runner)
			base := &baseInfra{
				engine:             engine,
				primaryNetworkName: primaryNetwork.Name(),
				externalContainers: map[string]api.ExternalContainer{externalContainer.Name: externalContainer},
			}
			baseProvider := &baseContextProvider{
				parent:  base,
				engine:  engine.WithTestContext(testContext),
				cleanup: testContext,
			}
			var provider api.ExternalContainerContextProvider = baseProvider
			if tt.secondary {
				provider = &baremetalContextProvider{base: baseProvider, bm: &baremetalInfra{
					base: base, secondaryNetwork: secondaryNetwork, secondaryHostNetInfo: &api.NetworkInterface{IPv4: "198.51.100.10"},
				}}
			}
			if tt.extPort != 0 {
				testContext.AddExternalContainerPortCleanUpFn(tt.extPort, func() error {
					events = append(events, "release")
					return nil
				})
			}

			if _, err := provider.CreateExternalContainer(externalContainer); err != nil {
				t.Fatalf("CreateExternalContainer() error = %v", err)
			}
			if err := testContext.CleanUp(); (err != nil) != tt.wantCleanupErr {
				t.Fatalf("CleanUp() error = %v, want error = %v", err, tt.wantCleanupErr)
			}
			_, cached := base.externalContainers[externalContainer.Name]
			if cached != tt.wantCached {
				t.Fatalf("cached after cleanup = %v, want %v", cached, tt.wantCached)
			}
			if !reflect.DeepEqual(events, tt.wantEvents) {
				t.Fatalf("cleanup events = %v, want %v", events, tt.wantEvents)
			}
		})
	}
}

func TestHostNetworkedContainerPortIdentity(t *testing.T) {
	primaryNetwork, err := buildMachineNetwork("host", &api.NetworkInterface{IPv4Prefix: "192.0.2.0/24"})
	if err != nil {
		t.Fatalf("failed to build primary network: %v", err)
	}

	runner := &fakeRunner{runFn: func(command string, args ...string) (string, error) {
		if len(args) > 1 && args[0] == "container" && args[1] == "inspect" {
			return "", errors.New("container not found")
		}
		return "", nil
	}}
	engine := container.NewEngine(containerRuntime, runner)
	base := &baseInfra{
		engine:             engine,
		runner:             runner,
		hostNetworkInfo:    &api.NetworkInterface{IPv4: "192.0.2.10"},
		primaryNetworkName: primaryNetwork.Name(),
		externalContainers: map[string]api.ExternalContainer{
			"external-client": {Name: "external-client", ExtPort: 11999},
		},
	}

	var contexts []*testcontext.TestContext
	for _, port := range []uint16{12000, 12001} {
		ctx := &testcontext.TestContext{}
		contexts = append(contexts, ctx)
		provider := &baseContextProvider{parent: base, engine: engine.WithTestContext(ctx), cleanup: ctx}
		created, err := provider.CreateExternalContainer(api.ExternalContainer{
			Name: "external-client", Image: "agnhost", Network: primaryNetwork, ExtPort: port,
		})
		if err != nil {
			t.Fatalf("CreateExternalContainer() for port %d error = %v", port, err)
		}
		wantName := fmt.Sprintf("external-client-%d", port)
		if created.Name != wantName || created.ExtPort != port {
			t.Fatalf("created container = (%q, %d), want (%q, %d)", created.Name, created.ExtPort, wantName, port)
		}
	}

	if len(base.externalContainers) != 3 {
		t.Fatalf("cached containers = %v, want stale container plus two port-specific containers", base.externalContainers)
	}
	if err := contexts[0].CleanUp(); err != nil {
		t.Fatalf("first context cleanup error = %v", err)
	}
	if _, ok := base.externalContainers["external-client-12001"]; !ok {
		t.Fatal("first context cleanup removed the second context's container")
	}
	if err := contexts[1].CleanUp(); err != nil {
		t.Fatalf("second context cleanup error = %v", err)
	}
	if len(base.externalContainers) != 1 {
		t.Fatalf("cached containers after cleanup = %v, want only the stale container", base.externalContainers)
	}
}
