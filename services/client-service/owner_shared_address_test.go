package clientservice

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/profiles"
	"github.com/buzzmean/veliq/core/routing"
	wp "github.com/buzzmean/veliq/platform/windows"
)

type sharedTestRelay struct {
	routing.Relay
	fail   bool
	onOpen func()
	calls  atomic.Int32
}

func (r *sharedTestRelay) OpenTCP(_ context.Context, _ netip.AddrPort) (net.Conn, error) {
	r.calls.Add(1)
	if r.fail {
		return nil, errors.New("fixture relay refused")
	}
	if r.onOpen != nil {
		r.onOpen()
	}
	a, b := net.Pipe()
	go func() { defer b.Close(); _ = b.SetDeadline(time.Now().Add(3 * time.Second)); _, _ = io.CopyN(b, b, 4) }()
	return a, nil
}

func TestSharedOwnerAddressWire(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint("refused=", fail), func(t *testing.T) {
			c, id, seed := sharedOwnerFixture(t)
			relay := &sharedTestRelay{fail: fail}
			c.Engine.SetRelay("VPS-01", relay)
			var sent, received atomic.Uint64
			c.Engine.SetTrafficObserver(func(f routing.Flow, tx, rx uint64) {
				if f.Route.RelayID != "VPS-01" || f.OriginReason != sharedOwnerRelay || f.ApplicationID == "owner-system-passthrough" ||
					f.PinnedPolicy == nil || !f.PinnedPolicy.BlockOnFailure || !f.PinnedPolicy.ImplicitRelay {
					t.Error("relay attribution or admission pin lost")
				}
				sent.Add(tx)
				received.Add(rx)
			})
			result := make(chan browserproxy.Record, 1)
			s, err := browserproxy.Listen(c.ctx, browserproxy.Config{
				Authorize: func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) {
					return seed.Owner, nil
				},
				Plan: func(ctx context.Context, req browserproxy.Request) (browserproxy.Plan, error) {
					return c.authorityPlanForOwner(ctx, id, req)
				},
				Open: func(ctx context.Context, req browserproxy.Request, first browserproxy.Plan) (net.Conn, error) {
					fresh, e := c.authorityPlanForOwner(ctx, id, req)
					if e != nil || fresh.Policy != first.Policy || fresh.Network != first.Network ||
						fresh.Destination != netip.MustParseAddrPort("93.184.216.34:443") || fresh.SharedAddresses != 2 {
						return nil, errors.New("changed plan")
					}
					return c.openSharedOwner(ctx, id, req, fresh)
				},
				OnDiagnostic: func(r browserproxy.Record) { result <- r },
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
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			if _, err = fmt.Fprintf(conn, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", seed.Host, seed.Host); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
			if err != nil {
				t.Fatal(err)
			}
			if fail {
				if response.StatusCode != 502 || relay.calls.Load() != 1 || len(c.Engine.Snapshot()) != 0 {
					t.Fatal("relay refusal escaped or leaked", response.Status, relay.calls.Load())
				}
			} else {
				if response.StatusCode != 200 || relay.calls.Load() != 1 {
					t.Fatal(response.Status, relay.calls.Load())
				}
				if _, err = io.WriteString(conn, "ping"); err != nil {
					t.Fatal(err)
				}
				var reply [4]byte
				if _, err = io.ReadFull(reader, reply[:]); err != nil || string(reply[:]) != "ping" {
					t.Fatal("tunnel", err)
				}
			}
			conn.Close()
			select {
			case r := <-result:
				var p proxyEvidence
				p.observeSharedAddress(r)
				key := "other.relay_bound"
				if fail {
					key = "other.open_failed"
				} else if sent.Load() != 4 || received.Load() != 4 {
					t.Fatal("accounting", sent.Load(), received.Load())
				}
				if stat := p.sharedSnapshot(); stat[key] != 1 || len(stat) != 1 {
					t.Fatal("outcome", r.Result, stat)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("no completed tunnel record")
			}
		})
	}
}

func TestSharedOwnerGuards(t *testing.T) {
	for _, name := range []string{"no_relay", "account", "strict", "manual_profile", "other_owner", "ambiguous", "hint", "wrong_ingress", "not_https", "other_port", "no_birth", "game", "private_name", "no_pause", "not_suspended", "non_loopback", "source_zero", "disabled", "mismatch"} {
		t.Run(name, func(t *testing.T) {
			c, id, q := sharedOwnerFixture(t)
			switch name {
			case "no_relay":
				c.browser.readiness.mu.Lock()
				c.browser.readiness.relay = func() bool { return false }
				c.browser.readiness.mu.Unlock()
			case "account":
				c.activation.networkBlocked.Store(true)
			case "strict":
				c.mu.Lock()
				c.settings.Failover = "BLOCK"
				c.mu.Unlock()
			case "manual_profile":
				if err := c.Profiles.Upsert(profiles.Profile{ID: "stored", Name: "Stored", Executables: []string{"ordinary.exe"}, Mode: profiles.Block}); err != nil {
					t.Fatal(err)
				}
			case "other_owner":
				q.Owner.Profile = "registered"
			case "ambiguous":
				q.OriginAmbiguous = true
			case "hint":
				q.HintOnly = true
			case "wrong_ingress":
				q.Ingress = "NATIVE_TCP"
			case "not_https":
				q.Secure = false
			case "other_port":
				q.Port = 8443
			case "no_birth":
				q.Owner.Birth = 0
			case "game":
				id.Path = "C:/fixture/cod.exe"
				q.Owner.Exe = id.Path
			case "private_name":
				q.Host = "fixture.internal"
			case "no_pause":
				c.antiCheat.view.Store(&AntiCheatStatus{})
			case "not_suspended":
				c.antiCheat.view.Store(&AntiCheatStatus{Active: true})
			case "non_loopback":
				q.Source = netip.MustParseAddrPort("192.168.10.4:5654")
			case "source_zero":
				q.Source = netip.MustParseAddrPort("127.0.0.1:0")
			case "disabled":
				c.mu.Lock()
				c.settings.Automatic = false
				c.mu.Unlock()
			case "mismatch":
				q.Owner.PID++
			}
			got, err := c.authorityPlanForOwner(c.ctx, id, q)
			if err != nil || got.Policy.Source == sharedOwnerRelay {
				t.Fatal(name, got.Policy, err)
			}
			switch name {
			case "no_relay", "strict", "account", "manual_profile", "non_loopback", "hint", "ambiguous", "source_zero", "wrong_ingress", "other_owner", "no_birth", "private_name", "mismatch", "not_suspended":
				if got.Policy.Action != flowpolicy.Block {
					t.Fatal("expected blocked plan", got.Policy)
				}
			}
		})
	}
}

func TestSharedOwnerRecheck(t *testing.T) {
	for _, name := range []string{"network_before", "network_during", "subscription_during", "invalid_pin", "address", "owner", "disabled", "resumed"} {
		t.Run(name, func(t *testing.T) {
			c, id, q := sharedOwnerFixture(t)
			plan, err := c.authorityPlanForOwner(c.ctx, id, q)
			if err != nil || plan.Policy.Source != sharedOwnerRelay {
				t.Fatal("precondition", err, plan)
			}
			relay := new(sharedTestRelay)
			c.Engine.SetRelay("VPS-01", relay)
			changeNetwork := func() { c.network.Store(&wp.NetworkContext{Fingerprint: "other", ObservedAt: time.Now()}) }
			switch name {
			case "network_before":
				changeNetwork()
			case "network_during":
				relay.onOpen = changeNetwork
			case "subscription_during":
				relay.onOpen = func() { c.subscription.suspended.Store(true) }
			case "invalid_pin":
				plan.Policy.Fallback = flowpolicy.FailOpen
			case "address":
				plan.Destination = netip.MustParseAddrPort("127.0.0.1:443")
			case "owner":
				q.Owner.Birth++
			case "disabled":
				plan.Enabled = false
			case "resumed":
				c.antiCheat.view.Store(&AntiCheatStatus{})
			}
			conn, err := c.openSharedOwner(c.ctx, id, q, plan)
			if conn != nil {
				conn.Close()
				t.Fatal("scope change accepted")
			}
			if err == nil || len(c.Engine.Snapshot()) != 0 || relay.calls.Load() != 0 && relay.onOpen == nil {
				t.Fatal("no rejection or leaked reservation", err, relay.calls.Load())
			}
		})
	}
}

func sharedOwnerFixture(t *testing.T) (*Controller, wp.ProcessIdentity, browserproxy.Request) {
	t.Helper()
	c, id, q := compatConnectFixture(t)
	id.Path = "C:/fixture/ordinary.exe"
	q.Owner.Exe = id.Path
	now := time.Now()
	c.network.Store(&wp.NetworkContext{Fingerprint: "fixture", ObservedAt: now})
	c.BrowserResolver = proxyAddressResolver(t, [4]byte{93, 184, 216, 34}, [4]byte{93, 184, 216, 35})
	c.browser.domains.replace("fixture", []wp.DNSCacheEntry{
		{Name: "chatgpt.com", Address: "93.184.216.34", TTL: 60},
		{Name: "chatgpt.com", Address: "93.184.216.35", TTL: 60},
	}, nil, now)
	c.browser.readiness.mu.Lock()
	c.browser.readiness.relay = func() bool { return true }
	c.browser.readiness.mu.Unlock()
	return c, id, q
}

func TestSharedOwnerAddressFallback(t *testing.T) {
	c, id, q := sharedOwnerFixture(t)
	got, err := c.authorityPlanForOwner(c.ctx, id, q)
	if err != nil || got.Policy.Action != flowpolicy.RelayRequired || got.Policy.Fallback != flowpolicy.Required ||
		got.Policy.Source != "owner_shared_address" || got.Policy.RelayID != "VPS-01" || got.Network != "fixture" {
		t.Fatal("no fail-closed relay plan", got.Policy, got.Network, err)
	}
	if d := c.Classify(id, wp.Tuple{Protocol: "tcp", Source: q.Source, Destination: got.Destination}); !d.Block {
		t.Fatal("changed the native capture decision")
	}
}

func TestSharedOwnerDistinctAddressBudget(t *testing.T) {
	c, id, q := sharedOwnerFixture(t)
	a, b := [4]byte{93, 184, 216, 34}, [4]byte{93, 184, 216, 36}
	c.BrowserResolver = proxyAddressResolver(t, a, a, a, a, a, a, a, a, b)
	got, err := c.authorityPlanForOwner(c.ctx, id, q)
	if err != nil || got.Policy.Action != flowpolicy.Direct || got.Destination.Addr() != netip.AddrFrom4(b) {
		t.Fatal("safe address lost behind duplicates", got.Policy, got.Destination, err)
	}
}

func TestRevokedOwnerListenerCannotPromoteEmptyDriverDecision(t *testing.T) {
	c, id, q := sharedOwnerFixture(t)
	p, err := c.authorityPlanForOwner(c.ctx, id, q)
	if err != nil || p.Policy.Source != sharedOwnerRelay {
		t.Fatal("missing live plan")
	}
	c.activation.networkBlocked.Store(true)
	d := c.classifyRequest(id, wp.Tuple{Protocol: "tcp", Source: q.Source, Destination: p.Destination}, nil)
	if d.Block || !d.Route.Direct() || d.Route.Local() || d.Policy.Action != "" {
		t.Fatal("ordinary Windows flow changed")
	}
	after, err := c.authorityPlanForOwner(c.ctx, id, q)
	if err != nil || after.Policy.Action != flowpolicy.Block || after.Policy.Source != "owner_inactive" || after.Enabled || after.Destination.IsValid() {
		t.Fatal("stale proxy accepted new traffic")
	}
	if conn, _, err := c.authorityOpenPlan(c.ctx, q, p); conn != nil || err == nil || err.Error() != "OWNER_PROXY_INACTIVE" {
		t.Fatal("late OPEN after revocation")
	}
}
