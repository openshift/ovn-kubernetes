// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

// TestRequiresManagedBGP pins the name matching that decides which no-overlay
// specs run on a lane configured for managed routing. Such a lane brings up no
// external FRR router, so shouldIncludeTest exempts these specs from the check
// for one; a fragment that stops matching would silently empty the only lane
// that covers managed routing.
//
// The names are the ones the extension produces, prepended labels included, as
// taken from a run of the ovn-kubernetes/conformance/parallel suite.
func TestRequiresManagedBGP(t *testing.T) {
	tests := []struct {
		name     string
		specName string
		want     bool
	}{
		{
			name:     "managed CUDN spec",
			specName: "[Feature:NetworkSegmentation][Feature:NoOverlay][Feature:RouteAdvertisements][FeatureGate:NoOverlayMode][ovn-kubernetes-ote][sig-network] No-Overlay: CUDN with managed routing should create the managed RouteAdvertisements and FRRConfiguration for a managed CUDN",
			want:     true,
		},
		{
			name:     "managed isolation spec",
			specName: "[Feature:NoOverlay][Feature:RouteAdvertisements][FeatureGate:NoOverlayMode][ovn-kubernetes-ote][sig-network] BGP: isolation between advertised networks Layer3 no-overlay SNAT disabled managed routing connectivity between networks pod to pod on the same network and same node should work",
			want:     true,
		},
		{
			name:     "managed mode default network spec",
			specName: "[Feature:NoOverlay][Feature:NoOverlayDefaultNetwork][FeatureGate:NoOverlayMode][ovn-kubernetes-ote][sig-network] No-Overlay: Default network is enabled with no-overlay when managed mode routing is enabled should reconcile RA CR if manually deleted in managed mode",
			want:     true,
		},
		{
			name:     "unmanaged isolation spec is not managed",
			specName: "[Feature:NoOverlay][Feature:RouteAdvertisements][FeatureGate:NoOverlayMode][ovn-kubernetes-ote][sig-network] BGP: isolation between advertised networks Layer3 no-overlay SNAT disabled unmanaged routing connectivity between networks pod to pod on the same network and same node should work",
			want:     false,
		},
		{
			name:     "overlay isolation spec is not managed",
			specName: "[Feature:RouteAdvertisements][ovn-kubernetes-ote][sig-network] BGP: isolation between advertised networks Layer3 connectivity between networks pod to pod on the same network and same node should work",
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := requiresManagedBGP(tt.specName); got != tt.want {
				t.Errorf("requiresManagedBGP(%q) = %t, want %t", tt.specName, got, tt.want)
			}
		})
	}
}
