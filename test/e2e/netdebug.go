// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package e2e

// Troubleshooting helper for the connectivity suites.
//
// When a connectivity spec fails there is nothing left to look at: the suite
// tears its networks down and all the report carries is the curl exit code.
// This file dumps, on failure and before any teardown runs, the state that
// answers "where did the packet stop" - the host routing tables and nftables
// rules of every node, the OVN northbound contents, what FRR learned and
// advertised, what the client and server pods see, and a live tcpdump taken
// while the failing probe is replayed.
//
// Everything lands under $ARTIFACT_DIR/network-debug/<spec>/, which is the
// directory CI (prow/ci-operator) exports, so the capture survives the job.
// Read it in this order:
//
//	probe.txt           the failing curl, replayed, with its output
//	tcpdump/*.txt       what each node saw while that probe ran (.pcap too)
//	nodes/<node>.txt    ip route/rule/neigh, nft, OVS flows, conntrack
//	frr/<node>.txt      BGP sessions, received and advertised prefixes
//	ovn/<node>.txt      northbound routes, policies, NAT, load balancers
//	pods/*.txt          routing as seen from inside the client/server pods
//	cluster/*.yaml      CUDNs, RouteAdvertisements, FRRConfigurations, pods
//	logs/*.log          ovnkube-node and frr-k8s logs of the nodes involved
//
// The collection is deliberately broad and not cheap, so it is budgeted: at
// most debugMaxDumps dumps per test process (OVN_TEST_DEBUG_MAX_DUMPS), each
// bounded by debugDumpDeadline, and skipped entirely when
// OVN_TEST_DEBUG_DISABLE is set.

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/onsi/ginkgo/v2"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/kubernetes/test/e2e/framework"
	e2ekubectl "k8s.io/kubernetes/test/e2e/framework/kubectl"
	e2epodoutput "k8s.io/kubernetes/test/e2e/framework/pod/output"

	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/deploymentconfig"
	"github.com/ovn-kubernetes/ovn-kubernetes/test/e2e/infraprovider"
)

const (
	// debugDirEnv overrides where the dump is written. Otherwise the CI
	// artifact directory is used, see debugArtifactDir.
	debugDirEnv = "OVN_TEST_DEBUG_DIR"
	// debugMaxDumpsEnv caps how many dumps one test process takes.
	debugMaxDumpsEnv = "OVN_TEST_DEBUG_MAX_DUMPS"
	// debugDisableEnv, when set to anything, turns the collection off.
	debugDisableEnv = "OVN_TEST_DEBUG_DISABLE"

	// debugMaxDumps is the default budget. The OpenShift test runner gives
	// each spec its own process, so this is per failing spec; a suite run
	// in a single process (kind) stops dumping after this many failures.
	debugMaxDumps = 1

	// debugDumpDeadline bounds the whole collection. A dump that runs long
	// eats the suite's own timeout, so what is not collected by then is
	// dropped rather than allowed to hold the run up.
	debugDumpDeadline = 6 * time.Minute

	// debugCaptureDuration is how long tcpdump runs on each node. The probe
	// is replayed for the whole window, which absorbs the time `oc debug`
	// takes to get the capture started.
	debugCaptureDuration = 30 * time.Second

	// debugPcapMarker separates the three sections the capture script prints.
	debugPcapTextMarker = "===== TCPDUMP TEXT ====="
	debugPcapB64Marker  = "===== TCPDUMP PCAP BASE64 ====="
)

var (
	debugDumpMu    sync.Mutex
	debugDumpCount int
)

// debugGo runs fn on its own goroutine, marking wg done and swallowing a
// panic. A panic on a goroutine takes the whole test process down, and the
// collection is not worth losing the run over.
func debugGo(wg *sync.WaitGroup, what string, fn func()) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				framework.Logf("network debug: %s panicked, ignoring: %v", what, r)
			}
		}()
		fn()
	}()
}

// debugDumpAllowed reports whether another dump fits in this process' budget,
// counting it when it does.
func debugDumpAllowed() bool {
	if os.Getenv(debugDisableEnv) != "" {
		return false
	}
	max := debugMaxDumps
	if v := os.Getenv(debugMaxDumpsEnv); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil {
			max = parsed
		}
	}
	debugDumpMu.Lock()
	defer debugDumpMu.Unlock()
	if debugDumpCount >= max {
		return false
	}
	debugDumpCount++
	return true
}

// debugArtifactDir returns a directory CI exports. ci-operator sets
// ARTIFACT_DIR on every step container and collects everything under it;
// the upstream kind lanes pass --report-dir instead.
func debugArtifactDir() string {
	candidates := []string{
		os.Getenv(debugDirEnv),
		os.Getenv("ARTIFACT_DIR"),
		os.Getenv("ARTIFACTS"),
		framework.TestContext.ReportDir,
		// Where ci-operator mounts the artifact volume, in case the
		// variable did not make it through to the test process.
		"/logs/artifacts",
	}
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if err := os.MkdirAll(candidate, 0o755); err != nil {
			continue
		}
		return candidate
	}
	return os.TempDir()
}

var debugPathUnsafe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// debugSanitizePath turns a string into something usable as a path element,
// clipped to max characters. Callers that append a suffix meant to survive -
// a timestamp that keeps two runs of the same spec apart - have to clip the
// part before it themselves: clipping here again would cut the suffix off,
// and the spec descriptions in these suites are long enough to collide on
// their first hundred characters.
func debugSanitizePath(s string, max int) string {
	s = debugPathUnsafe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > max {
		s = s[:max]
	}
	s = strings.Trim(s, "-")
	if s == "" {
		s = "unnamed"
	}
	return s
}

// netDebug writes a tree of files, one per command, under a directory of its
// own. Every collector tolerates its command failing: a dump that gives up on
// the first missing binary is worth nothing.
type netDebug struct {
	ctx context.Context
	f   *framework.Framework
	dir string
	mu  sync.Mutex
}

// newNetDebug prepares the dump directory for the current spec. ctx bounds
// the whole collection.
func newNetDebug(ctx context.Context, f *framework.Framework, label string) *netDebug {
	dir := filepath.Join(debugArtifactDir(), "network-debug", debugSanitizePath(label, 160))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		framework.Logf("network debug: cannot create %s: %v, falling back to a temporary directory", dir, err)
		dir, _ = os.MkdirTemp("", "network-debug-")
	}
	framework.Logf("network debug: collecting into %s", dir)
	return &netDebug{ctx: ctx, f: f, dir: dir}
}

// expired reports whether the collection ran out of its deadline.
func (d *netDebug) expired() bool {
	select {
	case <-d.ctx.Done():
		return true
	default:
		return false
	}
}

// write stores body under the dump directory, creating intermediate
// directories. Concurrent collectors share the directory, hence the lock.
func (d *netDebug) write(relPath, body string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	full := filepath.Join(d.dir, relPath)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		framework.Logf("network debug: cannot create %s: %v", filepath.Dir(full), err)
		return
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		framework.Logf("network debug: cannot write %s: %v", full, err)
	}
}

// writeBytes is write for binary content such as a pcap.
func (d *netDebug) writeBytes(relPath string, body []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	full := filepath.Join(d.dir, relPath)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		framework.Logf("network debug: cannot create %s: %v", filepath.Dir(full), err)
		return
	}
	if err := os.WriteFile(full, body, 0o644); err != nil {
		framework.Logf("network debug: cannot write %s: %v", full, err)
	}
}

// collect runs fn and appends its output, or its error, to relPath.
func (d *netDebug) collect(relPath, title string, fn func() (string, error)) {
	if d.expired() {
		return
	}
	out, err := fn()
	section := fmt.Sprintf("\n===== %s =====\n%s\n", title, out)
	if err != nil {
		section += fmt.Sprintf("[error: %v]\n", err)
	}
	d.mu.Lock()
	full := filepath.Join(d.dir, relPath)
	_ = os.MkdirAll(filepath.Dir(full), 0o755)
	file, ferr := os.OpenFile(full, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if ferr == nil {
		_, _ = file.WriteString(section)
		_ = file.Close()
	} else {
		framework.Logf("network debug: cannot append to %s: %v", full, ferr)
	}
	d.mu.Unlock()
}

// kubectl stores the output of an oc/kubectl invocation. An empty namespace
// means a cluster scoped query.
func (d *netDebug) kubectl(relPath, namespace string, args ...string) {
	d.collect(relPath, "kubectl "+strings.Join(args, " "), func() (string, error) {
		return e2ekubectl.RunKubectl(namespace, args...)
	})
}

// debugShellQuote wraps s so a POSIX shell sees it as one literal word.
func debugShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// debugBatchScript turns a list of shell commands into a single script that
// labels and runs each of them, never stopping on a failure. Batching matters:
// on OpenShift every node command is an `oc debug node` pod, so running thirty
// of them one by one would cost minutes per node.
func debugBatchScript(cmds []string) string {
	var b strings.Builder
	b.WriteString("set +e\n")
	for _, cmd := range cmds {
		fmt.Fprintf(&b, "printf '\\n===== %%s =====\\n' %s\n", debugShellQuote(cmd))
		b.WriteString(cmd + " 2>&1\n")
	}
	// The caller only sees a non-zero exit code, and the last command's one
	// is meaningless here.
	b.WriteString("exit 0\n")
	return b.String()
}

// nodeBatch runs cmds on a node in one shot and stores the combined output.
func (d *netDebug) nodeBatch(relPath, nodeName string, cmds []string) {
	d.collect(relPath, "host state on "+nodeName, func() (string, error) {
		return infraprovider.Get().ExecK8NodeCommand(nodeName, []string{"bash", "-c", debugBatchScript(cmds)})
	})
}

// ovnkubeNodePod finds the ovnkube-node pod on a node. It is the way to run
// a network tool in the node's own network namespace: the pod is privileged
// and host networked, and its image carries tcpdump, conntrack and the rest,
// none of which are installed on an RHCOS host - `oc debug node` there finds
// no tcpdump at all.
func (d *netDebug) ovnkubeNodePod(nodeName string) (namespace, name string, err error) {
	namespace = deploymentconfig.Get().OVNKubernetesNamespace()
	pods, err := d.f.ClientSet.CoreV1().Pods(namespace).List(d.ctx, metav1.ListOptions{
		FieldSelector: "spec.nodeName=" + nodeName,
		LabelSelector: "app=ovnkube-node",
	})
	if err != nil {
		return "", "", err
	}
	if len(pods.Items) == 0 {
		return "", "", fmt.Errorf("no ovnkube-node pod on node %s", nodeName)
	}
	return namespace, pods.Items[0].Name, nil
}

// execOnNodeNetns runs a shell script in the node's network namespace,
// through the ovnkube-node pod, falling back to the host itself when the pod
// cannot be reached. The returned string says which of the two ran, since a
// capture taken in the wrong place is worse than none.
func (d *netDebug) execOnNodeNetns(nodeName, script string) (string, error) {
	namespace, pod, err := d.ovnkubeNodePod(nodeName)
	if err == nil {
		out, execErr := e2ekubectl.RunKubectl(namespace, "exec", pod, "-c", getNodeContainerName(),
			"--", "bash", "-c", script)
		if execErr == nil {
			return out, nil
		}
		err = fmt.Errorf("exec in %s/%s: %w", namespace, pod, execErr)
	}
	framework.Logf("network debug: falling back to the host for %s: %v", nodeName, err)
	out, hostErr := infraprovider.Get().ExecK8NodeCommand(nodeName, []string{"bash", "-c", script})
	if hostErr != nil {
		return out, fmt.Errorf("%v; host fallback: %w", err, hostErr)
	}
	return out, nil
}

// hostDebugCommands is the host side of the dump: addressing, every routing
// table including the per-VRF ones a no-overlay CUDN uses, the neighbour
// caches that tell an unresolved next hop from a missing route, the nftables
// and OVS state services go through, and conntrack.
func hostDebugCommands(bridge string, targets []string) []string {
	cmds := []string{
		"date -u",
		"uname -a",
		"ip -d link show",
		"ip -4 addr show",
		"ip -6 addr show",
		"ip -4 route show table all",
		"ip -6 route show table all",
		"ip -4 rule show",
		"ip -6 rule show",
		"ip -4 neigh show",
		"ip -6 neigh show",
		"ip link show type vrf",
		`for vrf in $(ip -o link show type vrf | awk -F'[:@ ]+' '{print $2}'); do echo "--- vrf $vrf ---"; ip -4 route show vrf "$vrf"; ip -6 route show vrf "$vrf"; done`,
		// accept_redirects/send_redirects matter here: a per-UDN VRF carries
		// a default route to the external gateway but no connected route for
		// the machine network, so every new flow from a UDN pod to another
		// node's IP is sent to the gateway and draws an ICMP redirect back.
		// Whether the redirect is accepted, and what it caches, decides
		// where the second packet of that flow goes.
		"sysctl -a 2>/dev/null | grep -E 'forwarding|rp_filter|accept_ra|accept_redirects|send_redirects|accept_local|arp_announce|arp_ignore|disable_ipv6|route_localnet|bridge-nf'",
		"ip route show cache",
		`for vrf in $(ip -o link show type vrf | awk -F'[:@ ]+' '{print $2}'); do echo "--- vrf $vrf ---"; ip route show cache vrf "$vrf"; done`,
		"ip -s -s link show " + bridge,
		"nft list ruleset",
		"iptables-save",
		"ip6tables-save",
		"ovs-vsctl show",
		"ovs-vsctl list-ports " + bridge,
		"ovs-ofctl dump-flows " + bridge,
		"ovs-ofctl -O OpenFlow15 dump-groups " + bridge,
		"ovs-appctl fdb/show " + bridge,
		"ovs-appctl dpctl/dump-flows -m | head -n 2000",
		"ss -H -tuln",
	}
	// Per target, the kernel's own answer to "how would you send this",
	// which is the shortest path to a missing or wrong route. ip route get
	// is run in the default VRF and in each VRF, since a no-overlay CUDN
	// routes in its own.
	for _, target := range targets {
		quoted := debugShellQuote(target)
		cmds = append(cmds,
			fmt.Sprintf("ip route get %s", quoted),
			fmt.Sprintf(`for vrf in $(ip -o link show type vrf | awk -F'[:@ ]+' '{print $2}'); do echo "--- vrf $vrf ---"; ip route get %s vrf "$vrf"; done`, quoted),
			fmt.Sprintf("ping -c 2 -W 1 %s", quoted),
			fmt.Sprintf("ip route show cache %s", quoted),
			// The OVN integration bridge carries every pod flow and has far
			// too many to dump whole, so only the ones naming the target.
			fmt.Sprintf("ovs-ofctl dump-flows br-int | grep -F %s | head -n 200", quoted),
		)
	}
	return cmds
}

// netnsDebugCommands are the ones that need a tool an RHCOS host does not
// carry, so they run in the ovnkube-node pod instead. conntrack is the one
// that matters: it says whether a flow was seen at all, which direction got
// as far as the node, and what it was translated to.
func netnsDebugCommands(targets []string) []string {
	cmds := []string{
		"conntrack -L -f ipv4 2>&1 | head -n 2000",
		"conntrack -L -f ipv6 2>&1 | head -n 2000",
		"conntrack -S",
		"tcpdump -D",
		"nstat -az | head -n 120",
	}
	for _, target := range targets {
		quoted := debugShellQuote(target)
		cmds = append(cmds, fmt.Sprintf("conntrack -L 2>/dev/null | grep -F %s", quoted))
	}
	return cmds
}

// frrDebugCommands asks FRR what it peers with, what it learned and what it
// sent, in the default VRF and in every CUDN VRF.
func frrDebugCommands() []string {
	return []string{
		"show running-config",
		"show bgp summary",
		"show bgp vrf all summary",
		"show bgp neighbors",
		"show bgp ipv4 unicast",
		"show bgp ipv6 unicast",
		"show bgp vrf all ipv4 unicast",
		"show bgp vrf all ipv6 unicast",
		"show ip route",
		"show ipv6 route",
		"show ip route vrf all",
		"show ipv6 route vrf all",
		"show bgp ipv4 unicast neighbors",
		"show bgp l2vpn evpn",
		"show vrf",
	}
}

// frrBatch dumps FRR state from the frr-k8s pod on a node. vtysh takes any
// number of -c, so the whole set costs a single exec.
func (d *netDebug) frrBatch(nodeName string) {
	ns := deploymentconfig.Get().FRRK8sNamespace()
	relPath := filepath.Join("frr", nodeName+".txt")
	d.collect(relPath, "FRR state on "+nodeName, func() (string, error) {
		pods, err := d.f.ClientSet.CoreV1().Pods(ns).List(d.ctx, metav1.ListOptions{
			FieldSelector: "spec.nodeName=" + nodeName,
			LabelSelector: "app=frr-k8s",
		})
		if err != nil {
			return "", err
		}
		if len(pods.Items) == 0 {
			return "no frr-k8s pod on this node", nil
		}
		pod := pods.Items[0]
		var out strings.Builder
		for _, cmd := range frrDebugCommands() {
			args := []string{"exec", pod.Name, "-c", frrContainerName, "--", "vtysh", "-c", cmd}
			result, err := e2ekubectl.RunKubectl(ns, args...)
			fmt.Fprintf(&out, "\n----- vtysh %s -----\n%s\n", cmd, result)
			if err != nil {
				fmt.Fprintf(&out, "[error: %v]\n", err)
			}
			if d.expired() {
				out.WriteString("\n[deadline reached, stopping FRR collection]\n")
				break
			}
		}
		return out.String(), nil
	})
}

// ovnDebugCommands reads the northbound database, where a no-overlay or BGP
// problem shows up as a missing static route, a policy sending traffic the
// wrong way, or a SNAT that should not be there.
func ovnDebugCommands() [][]string {
	return [][]string{
		{"ovn-nbctl", "--timeout=20", "show"},
		{"ovn-nbctl", "--timeout=20", "list", "Logical_Router_Static_Route"},
		{"ovn-nbctl", "--timeout=20", "list", "Logical_Router_Policy"},
		{"ovn-nbctl", "--timeout=20", "list", "NAT"},
		{"ovn-nbctl", "--timeout=20", "list", "Logical_Router_Port"},
		{"ovn-nbctl", "--timeout=20", "lb-list"},
		{"ovn-nbctl", "--timeout=20", "list", "Gateway_Chassis"},
		// The SNAT rules that send a UDN pod to a node IP out as the node's
		// own address match on an address set of node IPs, so the rule alone
		// does not say which destinations it covers. Without the sets, a
		// pod-to-node-IP failure cannot be told apart from a rule that is
		// there but does not match the node being probed.
		{"ovn-nbctl", "--timeout=20", "list", "Address_Set"},
		{"ovn-sbctl", "--timeout=20", "show"},
	}
}

// ovnBatch dumps the OVN databases through the ovnkube-node pod of a node.
func (d *netDebug) ovnBatch(nodeName string) {
	ns := deploymentconfig.Get().OVNKubernetesNamespace()
	relPath := filepath.Join("ovn", nodeName+".txt")
	d.collect(relPath, "OVN databases from "+nodeName, func() (string, error) {
		pods, err := d.f.ClientSet.CoreV1().Pods(ns).List(d.ctx, metav1.ListOptions{
			FieldSelector: "spec.nodeName=" + nodeName,
			LabelSelector: "app=ovnkube-node",
		})
		if err != nil {
			return "", err
		}
		if len(pods.Items) == 0 {
			return "no ovnkube-node pod on this node", nil
		}
		pod := pods.Items[0]
		// The northbound client lives in the nbdb container on OpenShift and
		// in the single node container on kind; ovn-sbctl needs the sbdb one
		// where the databases are split. Both are tried and failures are kept
		// in the dump rather than hidden.
		containers := []string{deploymentconfig.Get().NBDBContainerName(), "sbdb"}
		var out strings.Builder
		for _, cmd := range ovnDebugCommands() {
			for _, container := range containers {
				args := append([]string{"exec", pod.Name, "-c", container, "--"}, cmd...)
				result, err := e2ekubectl.RunKubectl(ns, args...)
				if err != nil {
					// Only report the failure of the last candidate
					// container: the first one not having the socket is the
					// normal case, not a finding.
					if container == containers[len(containers)-1] {
						fmt.Fprintf(&out, "\n----- %s (%s) -----\n[error: %v]\n", strings.Join(cmd, " "), container, err)
					}
					continue
				}
				fmt.Fprintf(&out, "\n----- %s (%s) -----\n%s\n", strings.Join(cmd, " "), container, result)
				break
			}
			if d.expired() {
				out.WriteString("\n[deadline reached, stopping OVN collection]\n")
				break
			}
		}
		return out.String(), nil
	})
}

// podBatch runs the routing commands inside a pod, which is the only way to
// tell "the pod has no route" from "the node dropped it".
func (d *netDebug) podBatch(namespace, podName string) {
	cmds := []string{
		"ip -4 addr show",
		"ip -6 addr show",
		"ip -4 route show",
		"ip -6 route show",
		"ip -4 neigh show",
		"ip -6 neigh show",
		"cat /etc/resolv.conf",
	}
	d.collect(filepath.Join("pods", namespace+"_"+podName+".txt"), "pod "+namespace+"/"+podName, func() (string, error) {
		stdout, stderr, err := e2epodoutput.RunHostCmdWithFullOutput(namespace, podName, debugBatchScript(cmds))
		return stdout + stderr, err
	})
}

// podProbe runs an arbitrary shell command in a pod and returns its output,
// used to replay the failing curl.
func podProbe(namespace, podName, cmd string) (string, error) {
	stdout, stderr, err := e2epodoutput.RunHostCmdWithFullOutput(namespace, podName, cmd)
	return stdout + stderr, err
}

// debugCaptureScript records on one node for the given duration, then prints
// the capture twice: decoded for reading, and base64 so a real pcap can be
// reconstructed on the other side.
func debugCaptureScript(filter string, duration time.Duration) string {
	return fmt.Sprintf(`set +e
f=$(mktemp /tmp/ovnk-netdebug-XXXXXX.pcap)
timeout %d tcpdump -i any -nn -s 160 -c 3000 -U -w "$f" %s >/tmp/ovnk-netdebug-tcpdump.log 2>&1
echo "===== TCPDUMP STDERR ====="
cat /tmp/ovnk-netdebug-tcpdump.log
echo "%s"
tcpdump -r "$f" -nne -vvv 2>&1 | head -n 5000
echo "%s"
base64 -w0 "$f"
echo
rm -f "$f" /tmp/ovnk-netdebug-tcpdump.log
exit 0
`, int(duration.Seconds()), debugShellQuote(filter), debugPcapTextMarker, debugPcapB64Marker)
}

// captureWhile runs tcpdump on every node while probe is replayed, so the
// capture holds the failing traffic rather than an idle cluster. The probe
// keeps running until the last capture returns, which also covers the time
// `oc debug` needs to get tcpdump started.
func (d *netDebug) captureWhile(nodes []string, filter string, probe func() (string, error)) {
	if d.expired() {
		return
	}
	framework.Logf("network debug: capturing %q on %v for %s while replaying the probe", filter, nodes, debugCaptureDuration)
	script := debugCaptureScript(filter, debugCaptureDuration)

	var wg sync.WaitGroup
	done := make(chan struct{})
	for _, node := range nodes {
		nodeName := node
		debugGo(&wg, "tcpdump on "+nodeName, func() {
			out, err := d.execOnNodeNetns(nodeName, script)
			if err != nil {
				out += fmt.Sprintf("\n[error: %v]\n", err)
			}
			text, pcap := splitCaptureOutput(out)
			d.write(filepath.Join("tcpdump", nodeName+".txt"), text)
			if len(pcap) > 0 {
				d.writeBytes(filepath.Join("tcpdump", nodeName+".pcap"), pcap)
			}
		})
	}

	go func() {
		wg.Wait()
		close(done)
	}()

	if probe != nil {
		var probes strings.Builder
		attempt, succeeded := 0, 0
	loop:
		for {
			select {
			case <-done:
				break loop
			case <-d.ctx.Done():
				break loop
			default:
			}
			attempt++
			started := time.Now()
			out, err := probe()
			if err == nil {
				succeeded++
			}
			// Only the first few are worth keeping; the rest just drive
			// traffic for the capture.
			if attempt <= 10 {
				fmt.Fprintf(&probes, "\n----- attempt %d at %s, took %s, error: %v -----\n%s\n",
					attempt, started.UTC().Format(time.RFC3339), time.Since(started).Truncate(time.Millisecond), err, out)
			}
			time.Sleep(time.Second)
		}
		// The headline: a probe that passes here but failed the spec means
		// the path came up late rather than never, which is a different bug
		// from the one a connectivity failure usually suggests.
		fmt.Fprintf(&probes, "\nreplay verdict: %d of %d probes succeeded after the spec had already failed\n", succeeded, attempt)
		d.write("probe.txt", probes.String())
	}
	<-done
}

// splitCaptureOutput takes the capture script's output apart into the
// readable part and the decoded pcap.
func splitCaptureOutput(out string) (string, []byte) {
	idx := strings.Index(out, debugPcapB64Marker)
	if idx < 0 {
		return out, nil
	}
	text := out[:idx]
	encoded := strings.TrimSpace(out[idx+len(debugPcapB64Marker):])
	// The node command appends its own trailing noise; keep the leading
	// base64 run and drop whatever follows.
	if cut := strings.IndexAny(encoded, " \n\r\t"); cut >= 0 {
		encoded = encoded[:cut]
	}
	pcap, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return text + fmt.Sprintf("\n[pcap decode failed: %v]\n", err), nil
	}
	return text, pcap
}

// connectivityAttempt is the probe a spec was running when it failed, kept so
// the dump can replay it and aim the capture at the right address.
type connectivityAttempt struct {
	// clientNamespace is empty when the client is a node rather than a pod.
	clientNamespace string
	clientName      string
	// clientNode is the node the traffic leaves from, a pod's node or the
	// client node itself.
	clientNode string
	// target is the argument curl was given, host:port plus a path.
	target string
	// targetNode is the node the target address belongs to, when known: the
	// node of a server pod, or the node whose IP a nodeport probe used.
	targetNode     string
	expectedOutput string
	expectErr      bool
	curlCmd        string
}

// targetHostPort splits the curl target back into an address and a port,
// dropping the path. Returns empty strings when it cannot be parsed.
func (a *connectivityAttempt) targetHostPort() (string, string) {
	hostPort := a.target
	if idx := strings.Index(hostPort, "/"); idx >= 0 {
		hostPort = hostPort[:idx]
	}
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		return "", ""
	}
	return host, port
}

// captureFilter aims tcpdump at the failing flow. ICMP is always included:
// for a connection that is refused rather than dropped, the unreachable
// message is the answer, and it is the one thing the curl exit code hides.
func (a *connectivityAttempt) captureFilter() string {
	host, port := a.targetHostPort()
	var terms []string
	if host != "" {
		terms = append(terms, fmt.Sprintf("host %s", host))
	}
	if port != "" {
		terms = append(terms, fmt.Sprintf("port %s", port))
	}
	if len(terms) == 0 {
		return "icmp or icmp6"
	}
	return fmt.Sprintf("(%s) or icmp or icmp6", strings.Join(terms, " and "))
}

// replay rebuilds the failing probe as a callable, so the capture has traffic
// to record. A node client goes through the infra provider, a pod client
// through exec, matching how the spec ran it.
func (a *connectivityAttempt) replay() func() (string, error) {
	if a.clientNamespace != "" {
		cmd := a.curlCmd
		if cmd == "" {
			cmd = fmt.Sprintf("curl -g -q -s -v --max-time 1 --insecure %s", a.target)
		}
		return func() (string, error) { return podProbe(a.clientNamespace, a.clientName, cmd) }
	}
	if a.clientName == "" {
		return nil
	}
	return func() (string, error) {
		return infraprovider.Get().ExecK8NodeCommand(a.clientName,
			[]string{"curl", "-g", "-q", "-s", "-v", "--max-time", "1", "--insecure", a.target})
	}
}

// clientNodeName is the node traffic leaves from: the client itself when the
// probe runs on a node, or the node hosting the client pod. Best effort, the
// dump works without it.
func clientNodeName(f *framework.Framework, clientName, clientNamespace string) string {
	if clientNamespace == "" {
		return clientName
	}
	pod, err := f.ClientSet.CoreV1().Pods(clientNamespace).Get(context.Background(), clientName, metav1.GetOptions{})
	if err != nil {
		return ""
	}
	return pod.Spec.NodeName
}

// targetNodeName is the node a probe target belongs to: the node owning the
// address for a nodeport probe, or the node hosting the pod that answers it.
// Returns empty for a service IP or anything else it cannot place, which
// makes the dump capture on every node instead.
func targetNodeName(nodes *corev1.NodeList, pods []*corev1.Pod, target string) string {
	hostPort := target
	if idx := strings.Index(hostPort, "/"); idx >= 0 {
		hostPort = hostPort[:idx]
	}
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		return ""
	}
	if nodes != nil {
		for i := range nodes.Items {
			v4, v6 := getNodeAddresses(&nodes.Items[i])
			if host == v4 || host == v6 {
				return nodes.Items[i].Name
			}
		}
	}
	// A pod target carries the address of one of the run's own pods, either
	// on the default network or on the UDN attachment.
	for _, pod := range pods {
		if pod == nil {
			continue
		}
		for _, podIP := range pod.Status.PodIPs {
			if podIP.IP == host {
				return pod.Spec.NodeName
			}
		}
		if strings.Contains(pod.Annotations[podNetworkAnnotation], `"`+host+`/`) {
			return pod.Spec.NodeName
		}
	}
	return ""
}

// netDebugInput is what a suite hands the dump about its own setup.
type netDebugInput struct {
	// nodes are captured and dumped in full.
	nodes []corev1.Node
	// namespaces hold the workloads of the run; their pods, services and
	// endpoints are dumped.
	namespaces []string
	// pods are dumped from the inside.
	pods []*corev1.Pod
	// attempt is the failing probe, replayed under tcpdump. Optional.
	attempt *connectivityAttempt
	// allAttempts are every probe the spec issued, usually the same check
	// once per IP family. All of them are re-run: "v4 works and v6 does
	// not" is the single most useful thing to know about a dual stack
	// failure, and the report only ever names the family that failed.
	allAttempts []*connectivityAttempt
	// extraNotes is written verbatim at the top of the dump, for whatever
	// the suite knows and the cluster does not say (which network is which,
	// which mode the run is in).
	extraNotes string
}

// dumpNetworkDebug collects everything listed at the top of this file. It
// never fails the spec: a dump that turns a connectivity failure into a
// teardown failure hides the thing it was added to explain.
func dumpNetworkDebug(f *framework.Framework, label string, in netDebugInput) {
	defer func() {
		if r := recover(); r != nil {
			framework.Logf("network debug: collection panicked, ignoring: %v", r)
		}
	}()
	if !debugDumpAllowed() {
		framework.Logf("network debug: dump budget exhausted for this process, skipping")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), debugDumpDeadline)
	defer cancel()

	d := newNetDebug(ctx, f, label)
	start := time.Now()
	defer func() {
		framework.Logf("network debug: collection finished in %s, artifacts in %s", time.Since(start).Truncate(time.Second), d.dir)
	}()

	// Summary first: it is what tells the reader which addresses in the
	// capture below matter.
	var summary strings.Builder
	fmt.Fprintf(&summary, "spec: %s\n", label)
	fmt.Fprintf(&summary, "collected: %s\n", time.Now().UTC().Format(time.RFC3339))
	if in.extraNotes != "" {
		fmt.Fprintf(&summary, "\n%s\n", in.extraNotes)
	}
	if a := in.attempt; a != nil {
		client := a.clientName
		if a.clientNamespace != "" {
			client = a.clientNamespace + "/" + a.clientName
		}
		fmt.Fprintf(&summary, "\nfailing probe\n  client: %s (node %s)\n  target: %s (node %s)\n  expected to fail: %t\n  expected output: %q\n  capture filter: %s\n",
			client, a.clientNode, a.target, a.targetNode, a.expectErr, a.expectedOutput, a.captureFilter())
	}
	if len(in.allAttempts) > 1 {
		summary.WriteString("\nall probes of this spec, in order\n")
		for i, a := range in.allAttempts {
			if a == nil {
				continue
			}
			client := a.clientName
			if a.clientNamespace != "" {
				client = a.clientNamespace + "/" + a.clientName
			}
			fmt.Fprintf(&summary, "  %d. %s (node %s) -> %s (node %s), expected to fail: %t\n",
				i+1, client, a.clientNode, a.target, a.targetNode, a.expectErr)
		}
	}
	summary.WriteString("\nnodes\n")
	for _, node := range in.nodes {
		v4, v6 := getNodeAddresses(&node)
		fmt.Fprintf(&summary, "  %s v4=%s v6=%s\n", node.Name, v4, v6)
	}
	for _, pod := range in.pods {
		if pod == nil {
			continue
		}
		fmt.Fprintf(&summary, "pod %s/%s on %s ips=%v annotations=%v\n",
			pod.Namespace, pod.Name, pod.Spec.NodeName, pod.Status.PodIPs, pod.Annotations)
	}
	d.write("summary.txt", summary.String())

	// The capture goes first, while the cluster is still in the state that
	// failed and before the slower collectors have had a chance to disturb
	// anything.
	if a := in.attempt; a != nil {
		// Both ends of the flow are what matters, but when the far end is
		// not known every node is captured rather than guessing: a probe
		// that leaves the client node and is never seen anywhere is itself
		// the answer.
		captureNodes := dedupeNonEmpty(a.clientNode, a.targetNode)
		if a.targetNode == "" || len(captureNodes) == 0 {
			captureNodes = nodeNames(in.nodes)
		}
		d.captureWhile(captureNodes, a.captureFilter(), a.replay())
	}

	// Cluster objects. Cheap, and the first thing to check when a route is
	// missing is whether anything asked for it.
	ovnkNamespace := deploymentconfig.Get().OVNKubernetesNamespace()
	frrNamespace := deploymentconfig.Get().FRRK8sNamespace()
	d.kubectl("cluster/nodes.yaml", "", "get", "nodes", "-o", "yaml")
	d.kubectl("cluster/clusteruserdefinednetworks.yaml", "", "get", "clusteruserdefinednetworks", "-o", "yaml")
	d.kubectl("cluster/userdefinednetworks.yaml", "", "get", "userdefinednetworks", "-A", "-o", "yaml")
	d.kubectl("cluster/routeadvertisements.yaml", "", "get", "routeadvertisements", "-o", "yaml")
	d.kubectl("cluster/frrconfigurations.yaml", "", "get", "frrconfigurations", "-A", "-o", "yaml")
	d.kubectl("cluster/frrnodestates.yaml", "", "get", "frrnodestates", "-o", "yaml")
	d.kubectl("cluster/network-operator.yaml", "", "get", "network.operator", "cluster", "-o", "yaml")
	d.kubectl("cluster/ovnk-pods.txt", ovnkNamespace, "get", "pods", "-o", "wide")
	d.kubectl("cluster/frrk8s-pods.txt", frrNamespace, "get", "pods", "-o", "wide")
	for _, namespace := range in.namespaces {
		if namespace == "" {
			continue
		}
		d.kubectl(filepath.Join("cluster", namespace+".yaml"), namespace, "get", "pods,services,endpointslices", "-o", "yaml")
		d.kubectl(filepath.Join("cluster", namespace+"-events.txt"), namespace, "get", "events", "--sort-by=.lastTimestamp")
	}

	// Inside the workloads.
	for _, pod := range in.pods {
		if pod == nil {
			continue
		}
		d.podBatch(pod.Namespace, pod.Name)
	}

	// Each flow as the client itself sees it. curl's exit code says "it did
	// not work"; -v plus the route lookup and an ICMP probe say whether the
	// client had a route at all, whether anything answered, and whether the
	// answer was a reset or an unreachable. One section per probe the spec
	// made, so the IP family that worked sits next to the one that did not.
	probed := in.allAttempts
	if len(probed) == 0 && in.attempt != nil {
		probed = []*connectivityAttempt{in.attempt}
	}
	for _, a := range probed {
		if a == nil || a.clientNamespace == "" {
			continue
		}
		host, port := a.targetHostPort()
		cmds := []string{
			"ip -4 route show",
			"ip -6 route show",
		}
		if host != "" {
			cmds = append(cmds,
				"ip route get "+debugShellQuote(host),
				"ping -c 3 -W 1 "+debugShellQuote(host),
			)
		}
		if host != "" && port != "" {
			cmds = append(cmds, fmt.Sprintf("nc -z -v -w 2 %s %s", debugShellQuote(host), debugShellQuote(port)))
		}
		cmds = append(cmds, "curl -g -q -s -v --max-time 3 --insecure "+debugShellQuote(a.target))
		d.collect("probe-detail.txt", fmt.Sprintf("from pod %s/%s to %s (expected to fail: %t)", a.clientNamespace, a.clientName, a.target, a.expectErr), func() (string, error) {
			return podProbe(a.clientNamespace, a.clientName, debugBatchScript(cmds))
		})
	}

	// Host, FRR and OVN state of every node, in parallel: each node's batch
	// is one `oc debug` pod and they do not interfere.
	bridge := deploymentconfig.Get().ExternalBridgeName()
	var targets []string
	if a := in.attempt; a != nil {
		if host, _ := a.targetHostPort(); host != "" {
			targets = append(targets, host)
		}
	}
	hostCmds := hostDebugCommands(bridge, targets)
	netnsCmds := netnsDebugCommands(targets)
	var wg sync.WaitGroup
	for _, node := range in.nodes {
		nodeName := node.Name
		debugGo(&wg, "host dump of "+nodeName, func() {
			d.nodeBatch(filepath.Join("nodes", nodeName+".txt"), nodeName, hostCmds)
			d.collect(filepath.Join("nodes", nodeName+".txt"), "conntrack and counters on "+nodeName, func() (string, error) {
				return d.execOnNodeNetns(nodeName, debugBatchScript(netnsCmds))
			})
		})
		debugGo(&wg, "FRR dump of "+nodeName, func() { d.frrBatch(nodeName) })
		debugGo(&wg, "OVN dump of "+nodeName, func() { d.ovnBatch(nodeName) })
	}
	wg.Wait()

	// Logs last: they are the bulkiest part and the least likely to change
	// while the rest is collected. Only the nodes the failing flow touched,
	// to keep the upload small; the rest of the dump already covers every
	// node.
	logNodes := nodeNames(in.nodes)
	if a := in.attempt; a != nil {
		if involved := dedupeNonEmpty(a.clientNode, a.targetNode); len(involved) > 0 {
			logNodes = involved
		}
	}
	for _, node := range logNodes {
		d.componentLogs(node)
	}
}

// componentLogs saves the tail of the ovnkube-node and frr-k8s logs of a node.
func (d *netDebug) componentLogs(nodeName string) {
	type source struct {
		namespace  string
		selector   string
		containers []string
		dir        string
	}
	// Kept to the two containers that explain a routing decision, and to a
	// tail rather than the whole log: a dump that uploads tens of megabytes
	// per failing spec gets in the way of reading it.
	sources := []source{
		{
			namespace:  deploymentconfig.Get().OVNKubernetesNamespace(),
			selector:   "app=ovnkube-node",
			containers: []string{getNodeContainerName(), "ovn-controller"},
			dir:        "logs",
		},
		{
			namespace:  deploymentconfig.Get().FRRK8sNamespace(),
			selector:   "app=frr-k8s",
			containers: []string{"controller", frrContainerName},
			dir:        "logs",
		},
	}
	for _, src := range sources {
		pods, err := d.f.ClientSet.CoreV1().Pods(src.namespace).List(d.ctx, metav1.ListOptions{
			FieldSelector: "spec.nodeName=" + nodeName,
			LabelSelector: src.selector,
		})
		if err != nil || len(pods.Items) == 0 {
			continue
		}
		pod := pods.Items[0]
		for _, container := range src.containers {
			if d.expired() {
				return
			}
			relPath := filepath.Join(src.dir, fmt.Sprintf("%s_%s_%s.log", nodeName, pod.Name, container))
			d.collect(relPath, fmt.Sprintf("logs %s/%s -c %s", src.namespace, pod.Name, container), func() (string, error) {
				return e2ekubectl.RunKubectl(src.namespace, "logs", pod.Name, "-c", container, "--tail=1500")
			})
		}
	}
}

// nodeNames is the names of a node list.
func nodeNames(nodes []corev1.Node) []string {
	names := make([]string, 0, len(nodes))
	for _, node := range nodes {
		names = append(names, node.Name)
	}
	return names
}

// dedupeNonEmpty keeps the distinct non-empty values, in order.
func dedupeNonEmpty(values ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

// currentSpecLabel names the dump directory after the running spec, with a
// timestamp so that two specs whose descriptions agree on their first
// characters, or a retry of the same spec, do not land in one directory. The
// name is clipped here, before the timestamp is appended, so the timestamp
// is never what gets cut.
func currentSpecLabel() string {
	report := ginkgo.CurrentSpecReport()
	name := report.FullText()
	if name == "" {
		name = "unknown-spec"
	}
	return fmt.Sprintf("%s_%s", debugSanitizePath(name, 120), time.Now().UTC().Format("150405.000"))
}
