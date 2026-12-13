package clientservice

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
)

func TestContinuityTLSRestrictions(t *testing.T) {
	c, _, _ := safeFixture(t, true)
	for _, host := range []string{"", "localhost", "*.discord.com", "example.com", "127.0.0.1", "discord.com.invalid"} {
		if _, err := c.continuityEndpoint(host); err == nil {
			t.Fatal("unexpected scope", host)
		}
	}
	for _, tc := range []string{"wrong-name", "owner", "disabled", "direct", "loopback", "wrong-port", "relay-down", "shutdown"} {
		t.Run(tc, func(t *testing.T) {
			a, err := c.continuityEndpoint("discord.com")
			if err != nil {
				t.Fatal(err)
			}
			var plans, opens atomic.Int32
			entered := make(chan struct{})
			a.authorize = func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) {
				close(entered)
				if tc == "owner" {
					return browserproxy.Owner{}, browserproxy.ErrOwnerSID
				}
				return browserproxy.Owner{Profile: "fixture", PID: 1, Birth: 2}, nil
			}
			a.plan = func(_ context.Context, q browserproxy.Request) (browserproxy.Plan, error) {
				plans.Add(1)
				p := browserproxy.Plan{Enabled: true, Destination: netip.MustParseAddrPort("93.184.216.34:443"), Policy: flowpolicy.Result{Action: flowpolicy.RelayRequired, Source: "force_relay", Fallback: flowpolicy.Required, RelayID: primaryRelayID}}
				switch tc {
				case "disabled":
					p.Enabled = false
				case "direct":
					p.Policy.Action = flowpolicy.Direct
				case "loopback":
					p.Destination = netip.MustParseAddrPort("127.0.0.1:443")
				case "wrong-port":
					p.Destination = netip.MustParseAddrPort("93.184.216.34:80")
				}
				return p, nil
			}
			a.open = func(context.Context, browserproxy.Request, browserproxy.Plan) (net.Conn, error) {
				opens.Add(1)
				return nil, errors.New("relay unavailable")
			}
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- a.serve(ctx, ln) }()
			raw, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("no worker")
			}
			if tc != "shutdown" {
				host := "discord.com"
				if tc == "wrong-name" {
					host = "sub.discord.com"
				}
				if err = tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}).HandshakeContext(ctx); err == nil || ctx.Err() != nil {
					t.Fatal("expected prompt refusal", err)
				}
			}
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("worker survived shutdown")
			}
			wantPlan, wantOpen := int32(1), int32(0)
			if tc == "wrong-name" || tc == "owner" || tc == "shutdown" {
				wantPlan = 0
			}
			if tc == "relay-down" {
				wantOpen = 1
			}
			if plans.Load() != wantPlan || opens.Load() != wantOpen {
				t.Fatalf("plans %d opens %d", plans.Load(), opens.Load())
			}
		})
	}
}
