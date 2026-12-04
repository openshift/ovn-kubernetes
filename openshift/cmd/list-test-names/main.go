// SPDX-FileCopyrightText: Copyright The OVN-Kubernetes Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"slices"

	"github.com/ovn-kubernetes/ovn-kubernetes/openshift/test"
)

func main() {
	for _, testName := range slices.Sorted(slices.Values(test.BlockingTests)) {
		fmt.Println(testName)
	}
}
