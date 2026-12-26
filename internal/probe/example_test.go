package probe_test

import (
	"context"
	"fmt"

	"github.com/0x71pp17/mcp-controlplane-scan/internal/probe"
)

// ExampleRun shows the shape of a scan. In practice BaseURL is a live loopback
// control plane you own; here the target is unreachable on purpose, so no check
// reports a finding and all four report inconclusive.
func ExampleRun() {
	findings, inconclusive := probe.Run(context.Background(), probe.Target{
		BaseURL: "http://127.0.0.1:0",
	})
	fmt.Println(len(findings), len(inconclusive))
	// Output: 0 4
}
