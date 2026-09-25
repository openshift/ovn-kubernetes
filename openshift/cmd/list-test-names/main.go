package main

import (
	"fmt"
	"slices"

	"github.com/ovn-org/ovn-kubernetes/openshift/test"
)

func main() {
	for _, testName := range slices.Sorted(slices.Values(test.BlockingTests)) {
		fmt.Println(testName)
	}
}
