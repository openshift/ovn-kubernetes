// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package ops

import (
	"testing"

	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/nbdb"
)

// TestGetACLSampleFeature pins the owner-type to sample-feature mapping,
// including the NetpolNodeReply companion ACL provisioned alongside the
// management-port ACLs: dropping an owner type from the mapping silently
// loses its samples, so any removal must fail here.
func TestGetACLSampleFeature(t *testing.T) {
	testCases := []struct {
		ownerType ownerType
		expected  SampleFeature
	}{
		{AdminNetworkPolicyOwnerType, AdminNetworkPolicySample},
		{BaselineAdminNetworkPolicyOwnerType, AdminNetworkPolicySample},
		{MulticastNamespaceOwnerType, MulticastSample},
		{MulticastClusterOwnerType, MulticastSample},
		{NetpolNodeOwnerType, NetworkPolicySample},
		{NetpolNodeReplyOwnerType, NetworkPolicySample},
		{NetworkPolicyOwnerType, NetworkPolicySample},
		{NetpolNamespaceOwnerType, NetworkPolicySample},
		{EgressFirewallOwnerType, EgressFirewallSample},
		{UDNIsolationOwnerType, UDNIsolationSample},
	}
	for _, tc := range testCases {
		acl := &nbdb.ACL{
			ExternalIDs: map[string]string{
				OwnerTypeKey.String(): string(tc.ownerType),
			},
		}
		if got := getACLSampleFeature(acl); got != tc.expected {
			t.Errorf("owner type %q: expected sample feature %q, got %q",
				tc.ownerType, tc.expected, got)
		}
	}
	// unknown or missing owner types must not map to any sample feature
	for _, owner := range []string{"", "unknown"} {
		acl := &nbdb.ACL{
			ExternalIDs: map[string]string{
				OwnerTypeKey.String(): owner,
			},
		}
		if got := getACLSampleFeature(acl); got != "" {
			t.Errorf("owner type %q: expected empty sample feature, got %q", owner, got)
		}
	}
}
