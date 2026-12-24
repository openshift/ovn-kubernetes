// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package infraprovider

import (
	"strings"

	"github.com/onsi/ginkgo/v2"
	"k8s.io/kubernetes/test/e2e/framework"
)

// Watch the VM-facing ports before Podman creates the target. The bridge
// itself sees announcements, but may never see unicast probes to the old
// MAC. A second capture inside the new netns shows delivery and replies.
func (f *isolatedContainers) traceARP(ip, side, name string) {
	dir, err := f.runner.Run("mktemp", "-d", "/tmp/eip-arp.XXXXXXXX")
	if err != nil {
		framework.Logf("EIP-ARP %s mktemp failed: %v", side, err)
		return
	}
	dir = strings.TrimSpace(dir)
	ginkgo.DeferCleanup(func() {
		out, err := f.runner.Run("bash", "-c", collectARP, "collect", dir)
		framework.Logf("EIP-ARP %s target=%s capture err=%v\n%s", side, ip, err, out)
	})
	out, err := f.runner.Run("bash", "-c", startARP, "capture", dir, ip, side, name)
	framework.Logf("EIP-ARP %s target=%s start err=%v\n%s", side, ip, err, out)
}

// Limit both lifetime and volume even if the test process is interrupted.
// Keep each capture's diagnostics and drop counters with its packets.
const startARP = `
set -eu
cd "$1"
export TZ=UTC LC_ALL=C
filter="arp and host $2"
(
    trap '' HUP
    trap 'touch done' EXIT
    capture() {
        label=$1
        shift
        timeout -k 3 900 "$@" -p -nn -tttt -e -l -c 128 -s 96 "$filter" > "$label.log" 2>&1 &
    }
    if [[ "$3" == bridge ]]; then
        capture bridge tcpdump -i "$4"
        while read -r port _; do
            dev=${port%%@*}
            capture "from-$dev" tcpdump -Q in -i "$dev"
            filter="arp src host $2" capture "to-$dev" tcpdump -Q out -i "$dev"
        done < <(ip -br link show master "$4")
    else
        pid=$(podman inspect --format '{{.State.Pid}}' "$4")
        [[ "$pid" -gt 0 ]]
        capture target nsenter -t "$pid" -n tcpdump -i eth0
    fi
    for i in {1..40}; do
        if ! grep -L 'listening on' ./*.log | grep -q .; then break; fi
        sleep .05
    done
    touch ready
    for i in {1..1800}; do
        [[ ! -f stop ]] || break
        sleep .5
    done
    for job in $(jobs -pr); do kill -TERM "$job" || true; done
    wait
) </dev/null >supervisor 2>&1 &
for i in {1..60}; do [[ ! -f ready && ! -f done ]] || break; sleep .05; done
date -u --iso-8601=ns
cat supervisor
grep -H 'listening on' ./*.log || echo 'no listeners'
`

const collectARP = `
set -eu
cd "$1"
touch stop
for i in {1..50}; do [[ ! -f done ]] || break; sleep .1; done
date -u --iso-8601=ns
cat supervisor
grep -H '^' ./*.log || true
if [[ -f done ]]; then
    rm -f -- ./*.log supervisor stop ready done
    rmdir "$1"
else
    echo "incomplete capture in $1"
fi
`
