package clientservice

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	wp "github.com/buzzmean/veliq/platform/windows"
)

// Keep the address and client fixed across all three phases. Only evaluate
// plans, never dial an upstream or modify the system resolver.
func TestOwnerConnectPauseMatrix(t *testing.T) {
	for _, tc := range []struct {
		name           string
		strict, shared bool
		want           flowpolicy.Action
	}{
		{"ordinary", false, false, flowpolicy.Direct},
		{"fail_closed", true, false, flowpolicy.Block},
		{"shared_address", false, true, flowpolicy.Block},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, id, q := compatConnectFixture(t)
			id.Path = "C:/Program Files/PowerShell/7/pwsh.exe"
			q.Owner.Exe = id.Path
			now := time.Now()
			c.network.Store(&wp.NetworkContext{Fingerprint: "fixture", ObservedAt: now})
			if tc.strict {
				c.mu.Lock()
				c.settings.Failover = "BLOCK"
				c.mu.Unlock()
			}
			if tc.shared {
				c.browser.domains.replace("fixture", []wp.DNSCacheEntry{{Name: "chatgpt.com", Address: "192.0.2.43", TTL: 60}}, nil, now)
			}
			var evidence proxyEvidence
			paused := c.antiCheat.view.Load()
			s, err := browserproxy.Listen(c.ctx, browserproxy.Config{
				OnDiagnostic: evidence.observe,
				Authorize:    func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) { return q.Owner, nil },
				Plan: func(ctx context.Context, req browserproxy.Request) (browserproxy.Plan, error) {
					return c.authorityPlanForOwner(ctx, id, req)
				},
				Open: func(context.Context, browserproxy.Request, browserproxy.Plan) (net.Conn, error) {
					a, b := net.Pipe()
					go func() { defer b.Close(); _, _ = io.Copy(b, b) }()
					return a, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			for i, state := range []*AntiCheatStatus{{}, paused, {}} {
				c.antiCheat.view.Store(state)
				plan, err := c.authorityPlanForOwner(context.Background(), id, q)
				want := flowpolicy.Direct
				if i == 1 {
					want = tc.want
				}
				t.Logf("phase=%d action=%s source=%s fallback=%s", i, plan.Policy.Action, plan.Policy.Source, plan.Policy.Fallback)
				if err != nil || plan.Policy.Action != want {
					t.Fatalf("want %s, error %v", want, err)
				}
				conn, e := net.DialTimeout("tcp", s.Address(), time.Second)
				if e != nil {
					t.Fatal(e)
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(4 * time.Second))
				if _, e = io.WriteString(conn, "CONNECT "+q.Host+":443 HTTP/1.1\r\nHost: "+q.Host+":443\r\n\r\n"); e != nil {
					t.Fatal(e)
				}
				resp, e := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "CONNECT"})
				if e != nil {
					t.Fatal(e)
				}
				code, stage := 200, ""
				if want == flowpolicy.Block {
					code, stage = 502, "policy"
				}
				if resp.StatusCode != code || resp.Header.Get("Veliq-Proxy-Stage") != stage {
					t.Fatalf("phase %d: %s stage %q", i, resp.Status, resp.Header.Get("Veliq-Proxy-Stage"))
				}
				conn.Close()
				resp.Body.Close()
			}
			guards := evidence.guardSnapshot()
			if tc.want == flowpolicy.Block {
				key := pauseAddress
				if tc.strict {
					key = pauseStrictFallback
				}
				if len(guards) != 1 || guards["other."+key] != 1 || evidence.snapshot()["other.compat_block"] != 1 {
					t.Fatalf("guard=%v total=%v", guards, evidence.snapshot())
				}
			} else if len(guards) != 0 {
				t.Fatal(guards)
			}
		})
	}
}
