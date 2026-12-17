// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux
// +build linux

package node

// OCP HACK: OpenShift-only support for the local-with-fallback Service annotation in
// the node gateway rules.
//
// An externalTrafficPolicy=Local Service with this annotation behaves like
// externalTrafficPolicy=Cluster on nodes without a local endpoint. The services
// controller implements this in the OVN load balancers
// (pkg/ovn/controller/services/lb_config.go): on such a node, the ETP masquerade VIP
// targets endpoints on other nodes. In local gateway mode the host DNATs NodePort and
// ingress traffic to that VIP without SNAT, so a remote endpoint would reply through
// its own node and the connection would hang. For those Service ports and IP families
// the host must use its clusterIP rules, whose replies return through this node.

import (
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/knftables"

	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/config"
	"github.com/ovn-kubernetes/ovn-kubernetes/go-controller/pkg/util"
)

// localWithFallbackAnnotation is the key checked by the services controller. Only its
// presence matters, not its value.
const localWithFallbackAnnotation = "traffic-policy.network.alpha.openshift.io/local-with-fallback"

func hasLocalWithFallbackAnnotation(service *corev1.Service) bool {
	_, ok := service.Annotations[localWithFallbackAnnotation]
	return ok
}

// usesLocalWithFallback reports whether the annotation changes the host rules of the
// Service. In shared gateway mode the gateway router applies the fallback with SNAT,
// so the host rules stay as they are.
func usesLocalWithFallback(service *corev1.Service) bool {
	return config.Gateway.Mode == config.GatewayModeLocal && util.ServiceExternalTrafficPolicyLocal(service) &&
		hasLocalWithFallbackAnnotation(service)
}

// etpLocalFallsBackToCluster reports whether the host must skip the ETP=Local DNAT and
// no-SNAT rules for one IP family of a Service port, because the Service uses
// local-with-fallback and this node has no eligible endpoint for that port and family.
// A node with only an IPv4 endpoint keeps the ETP=Local rules for IPv4 and uses the
// clusterIP rules for IPv6. The node switch load balancer falls back per target port
// instead: while a rolling update moves a named port to a new target port, a node
// with a local endpoint only on the old target port keeps these rules even though
// the masquerade VIP also targets remote endpoints on the new one.
func etpLocalFallsBackToCluster(service *corev1.Service, svcPort corev1.ServicePort,
	localEndpoints util.PortToLBEndpoints, isIPv6 bool) bool {
	if !usesLocalWithFallback(service) {
		return false
	}
	lbEndpoints := localEndpoints[util.GetServicePortKey(svcPort.Protocol, svcPort.Name)]
	if isIPv6 {
		return len(lbEndpoints.GetV6Destinations()) == 0
	}
	return len(lbEndpoints.GetV4Destinations()) == 0
}

// localWithFallbackChanged reports whether a Service update changes whether the
// annotation applies to the host rules. Changing only the annotation value, and adding
// or removing the annotation in shared gateway mode, needs no reconciliation.
func localWithFallbackChanged(oldSvc, newSvc *corev1.Service) bool {
	return usesLocalWithFallback(oldSvc) != usesLocalWithFallback(newSvc)
}

// localWithFallbackDeleteRules returns the rules that the Service would have without
// the annotation, so that deleting its rules also removes ETP=Local objects that were
// installed before the annotation was added. The cached Service can already have the
// annotation while those objects are still installed: AddEndpointSlice caches the
// informer's Service even when its rules do not change. If the Service is then
// deleted, or its network is removed, before the Service update is handled, its rules
// are deleted using that cached copy.
func localWithFallbackDeleteRules(service *corev1.Service, localEndpoints util.PortToLBEndpoints) []knftables.Object {
	if !usesLocalWithFallback(service) {
		return nil
	}
	plain := service.DeepCopy()
	delete(plain.Annotations, localWithFallbackAnnotation)
	return getGatewayNFTRules(plain, localEndpoints, false)
}
