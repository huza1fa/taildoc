package collector

import (
	"context"
	"fmt"
	"strings"
	"time"

	"tailscale.com/client/tailscale/v2"

	"github.com/huza1fa/taildoc/internal/auth"
)

// flowWindow keeps each response within the SDK's one-minute request timeout.
// The API has no paging, so a busy tailnet could otherwise never finish.
const flowWindow = 6 * time.Hour

// CollectFlows streams network flow logs between since and until to handler.
// Connections spanning two windows can be delivered twice.
func CollectFlows(ctx context.Context, since, until time.Time, handler tailscale.NetworkFlowLogHandler) error {
	creds, _, err := auth.Resolve()
	if err != nil {
		return err
	}
	if creds == nil {
		return fmt.Errorf("not authenticated: set TS_ACCESS_TOKEN or run `taildoc auth login`")
	}
	client, err := auth.Client(creds)
	if err != nil {
		return err
	}
	return collectFlowsFrom(ctx, client, since, until, handler)
}

func collectFlowsFrom(ctx context.Context, client *tailscale.Client, since, until time.Time, handler tailscale.NetworkFlowLogHandler) error {
	for start := since; start.Before(until); start = start.Add(flowWindow) {
		end := start.Add(flowWindow)
		if end.After(until) {
			end = until
		}
		err := client.Logging().GetNetworkFlowLogs(ctx, tailscale.NetworkFlowLogsRequest{Start: start, End: end}, handler)
		// The SDK rejects a null list, which only means the window was quiet.
		if err != nil && !strings.HasSuffix(err.Error(), "logs array start, got <nil>") {
			return fmt.Errorf("reading network flow logs (they need a Premium or Enterprise plan, must be turned on in the admin console, and need the logs:network:read scope): %w", err)
		}
	}
	return nil
}
