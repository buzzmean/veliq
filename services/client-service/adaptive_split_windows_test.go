//go:build windows

package clientservice

import (
	"context"
	"net"
	"testing"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
)

func TestAdaptiveSplitBrowserRoute(t *testing.T) {
	for _, successful := range []int{1, 2, 3} {
		c, cur, q, p := browserAutoLocalFixture(t)
		c.adaptiveSplitV1 = true
		server, roots := youtubeTLSHTTPFixture(t, q.Host)
		attempts := 0
		raw, _, err := c.openBrowserPlan(context.Background(), cur, q, p, func(ctx context.Context, req browserproxy.Request, plan browserproxy.Plan) (net.Conn, error) {
			attempts++
			if plan.Policy.Action == flowpolicy.RelayRequired || plan.Policy.Action == flowpolicy.Relay ||
				(attempts == 1 && plan.Policy.Reason != "ADAPTIVE_DIRECT_FIRST") ||
				(attempts > 1 && plan.Policy.Action != flowpolicy.DirectPlus) {
				t.Fatalf("attempt %d: %+v", attempts, plan.Policy)
			}
			if attempts < successful {
				return automaticSilentSocket(), nil
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
		})
		if err != nil {
			t.Fatal(err)
		}
		automaticTLSExchange(t, raw, q, roots)
		raw.Close()
		if attempts != successful {
			t.Fatalf("got %d attempts, expected %d", attempts, successful)
		}
	}
}
