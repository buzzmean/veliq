package clientservice

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/optimizer"
	"github.com/buzzmean/veliq/core/routing"
	wp "github.com/buzzmean/veliq/platform/windows"
)

// Learning the same DIRECT route must not remove multi-address recovery.
// The first address is shared with a protected name and must stay ineligible.
func TestPauseLearnedDirectSecondAddress(t *testing.T) {
	for _, tc := range []struct {
		name         string
		both, strict bool
	}{{"ordinary", false, false}, {"both_restricted", true, false}, {"strict", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			c, id, q := compatConnectFixture(t)
			id.Path = "C:/fixture/client.exe"
			q.Owner.Exe = id.Path
			now := time.Now()
			c.network.Store(&wp.NetworkContext{Fingerprint: "n", ObservedAt: now})
			a, b := [4]byte{93, 184, 216, 34}, [4]byte{93, 184, 216, 35}
			c.BrowserResolver = proxyAddressResolver(t, a, b)
			rows := []wp.DNSCacheEntry{{Name: "chatgpt.com", Address: netip.AddrFrom4(a).String(), TTL: 60}}
			if tc.both {
				rows = append(rows, wp.DNSCacheEntry{Name: "chatgpt.com", Address: netip.AddrFrom4(b).String(), TTL: 60})
			}
			c.browser.domains.replace("n", rows, nil, now)
			if tc.strict {
				c.mu.Lock()
				c.settings.Failover = "BLOCK"
				c.mu.Unlock()
			}
			p, ok := c.automaticProfile(id)
			if !ok {
				t.Fatal("missing AUTO")
			}
			key := c.learnKey(p, "n", "tcp", q.Host, q.Port)
			if err := c.AutoLearned.Record(flowpolicy.Learned{Key: key, Result: flowpolicy.Result{Action: flowpolicy.Direct, Source: "verified_trial", Fallback: flowpolicy.FailOpen}, Success: true, Score: 1, Observed: now, Expires: now.Add(time.Minute)}, now); err != nil {
				t.Fatal(err)
			}
			got, err := c.authorityPlanForOwner(c.ctx, id, q)
			if err != nil {
				t.Fatal(err)
			}
			if tc.both || tc.strict {
				if got.Policy.Action != flowpolicy.Block {
					t.Fatal("restriction lost", got.Policy)
				}
			} else if got.Policy.Action != flowpolicy.Direct || got.Policy.Source != "learned" || got.Destination != netip.AddrPortFrom(netip.AddrFrom4(b), 443) {
				t.Fatal("second address not selected", got.Policy, got.Destination)
			}
			// Check the public CONNECT response as well as the planner. The
			// fixture has no dial path to any address outside the process.
			var opens atomic.Int32
			s, err := browserproxy.Listen(c.ctx, browserproxy.Config{
				Authorize: func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) { return q.Owner, nil },
				Plan: func(ctx context.Context, req browserproxy.Request) (browserproxy.Plan, error) {
					return c.authorityPlanForOwner(ctx, id, req)
				},
				Open: func(_ context.Context, _ browserproxy.Request, plan browserproxy.Plan) (net.Conn, error) {
					opens.Add(1)
					if plan.Destination != got.Destination || plan.Policy != got.Policy || plan.Policy.Action != flowpolicy.Direct {
						return nil, errors.New("unexpected plan at OPEN")
					}
					client, server := net.Pipe()
					go func() { defer server.Close(); _, _ = io.Copy(server, server) }()
					return client, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			conn, err := net.DialTimeout("tcp", s.Address(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.WriteString(conn, "CONNECT "+q.Host+":443 HTTP/1.1\r\nHost: "+q.Host+":443\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
			if err != nil {
				t.Fatal(err)
			}
			if tc.both || tc.strict {
				if resp.StatusCode != 502 || resp.Header.Get("Veliq-Proxy-Stage") != "policy" || opens.Load() != 0 {
					t.Fatal("forbidden OPEN", resp.Status, opens.Load())
				}
				return
			}
			if resp.StatusCode != 200 || opens.Load() != 1 {
				t.Fatal(resp.Status, opens.Load())
			}
			if _, err := io.WriteString(conn, "test"); err != nil {
				t.Fatal(err)
			}
			var reply [4]byte
			if _, err := io.ReadFull(br, reply[:]); err != nil || string(reply[:]) != "test" {
				t.Fatal("missing CONNECT response", err)
			}
		})
	}
}

type pauseSlowRelay struct {
	routing.Relay
	calls    atomic.Int32
	deadline time.Time
	failFast bool
}

func (r *pauseSlowRelay) OpenTCP(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
	r.calls.Add(1)
	r.deadline, _ = ctx.Deadline()
	if r.failFast {
		return nil, errors.New("fixture unavailable")
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func pauseRelayPair(t *testing.T) (*Controller, browserproxy.Request, *pauseSlowRelay, *overlapRelay) {
	t.Helper()
	c, _, q := compatConnectFixture(t)
	q.Host = "chatgpt.com"
	primary := new(pauseSlowRelay)
	backup := new(overlapRelay)
	c.relayPrimary.primary = "fixture-primary"
	c.Engine.SetExactRelay(primaryRelayID, "fixture-primary", primary)
	c.Engine.SetExactRelay("FI", "fixture-fi", backup)
	for i := 1; i <= 4; i++ {
		c.Selector.Observe(optimizer.RouteMeasurement{RouteID: "FI", RouteAddress: "fixture-fi", Network: "fixture", Available: true, ObservedAt: time.Now().Add(time.Duration(i-5) * time.Second), RTT: 25 * time.Millisecond, Samples: 5, Stability: 1})
	}
	if len(c.relayCandidates("fixture")) != 2 {
		t.Fatal("fixture setup")
	}
	return c, q, primary, backup
}

// One unresponsive relay cannot consume the entire resolver deadline if the
// selector has a fresh authenticated alternative on the same network.
func TestPauseDoHCanOpenOnSecondRelay(t *testing.T) {
	c, q, primary, backup := pauseRelayPair(t)
	ctx, cancel := context.WithTimeout(c.ctx, 600*time.Millisecond)
	defer cancel()
	dst := netip.MustParseAddrPort("8.8.8.8:443")
	conn, err := c.openForceRelay(ctx, q, dst, "fixture", "force_relay_dns")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if primary.calls.Load() != 1 || backup.opened.Load() != 1 || ctx.Err() != nil {
		t.Fatal("missing backup")
	}
	if c.forceRelayCooldown.active(relayCooldownKey{"fixture", q.Host, primaryRelayID, "fixture-primary"}, time.Now()) {
		t.Fatal("resolver failure penalized origin")
	}
	conn.SetDeadline(time.Now().Add(time.Second))
	if _, err = conn.Write([]byte("dns")); err != nil {
		t.Fatal(err)
	}
	var buf [3]byte
	if _, err = io.ReadFull(conn, buf[:]); err != nil || string(buf[:]) != "dns" {
		t.Fatal("missing reply", err)
	}
	if got := c.traffic.Snapshot(time.Now()).Session; len(got) != 1 || got[0].Relay != "FI" || got[0].Service != "dns" || got[0].Sent != 3 || got[0].Received != 3 {
		t.Fatalf("DNS accounting: %+v", got)
	}
}

func TestPauseDoHDeadlineGuards(t *testing.T) {
	dst := netip.MustParseAddrPort("8.8.8.8:443")
	for _, tc := range []string{"origin_cooldown", "resolver_cooldown", "origin_open", "cancelled"} {
		t.Run(tc, func(t *testing.T) {
			c, q, primary, backup := pauseRelayPair(t)
			primary.failFast = true
			ctx, cancel := context.WithTimeout(c.ctx, time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			reason := "force_relay_dns"
			key := relayCooldownKey{"fixture", q.Host, "FI", "fixture-fi"}
			switch tc {
			case "resolver_cooldown":
				key.host += "\x00dns:" + dst.String()
				c.forceRelayCooldown.record(key, time.Now())
			case "origin_cooldown":
				c.forceRelayCooldown.record(key, time.Now())
			case "origin_open":
				reason = "force_relay"
			case "cancelled":
				cancel()
			}
			conn, err := c.openForceRelay(ctx, q, dst, "fixture", reason)
			if conn != nil {
				conn.Close()
			}
			if tc == "cancelled" {
				if !errors.Is(err, context.Canceled) || primary.calls.Load() != 0 || backup.opened.Load() != 0 {
					t.Fatal("request outlived caller", err)
				}
				return
			}
			if !primary.deadline.Equal(deadline) {
				t.Fatal("unnecessary early timeout", deadline.Sub(primary.deadline))
			}
			if tc == "origin_open" {
				if err != nil || conn == nil || backup.opened.Load() != 1 {
					t.Fatal("origin fallback lost", err)
				}
			} else if err == nil || conn != nil || backup.opened.Load() != 0 {
				t.Fatal("used unavailable backup")
			}
		})
	}
}
