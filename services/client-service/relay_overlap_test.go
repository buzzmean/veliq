package clientservice

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/routing"
)

type overlapRelay struct {
	routing.Relay
	bad            netip.AddrPort
	failed, opened atomic.Int32
}

func (r *overlapRelay) OpenTCP(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
	if dst == r.bad {
		r.failed.Add(1)
		return nil, errors.New("fixture endpoint unavailable")
	}
	r.opened.Add(1)
	a, b := net.Pipe()
	go func() { defer b.Close(); io.Copy(b, b) }()
	return a, nil
}
func TestRelayDNSFailureDuringWarzone(t *testing.T) {
	c, _, _ := safeFixture(t, true)
	ctx, cancel := context.WithTimeout(c.ctx, 6*time.Second)
	defer cancel()
	c.antiCheat.observe(c, time.Now(), []string{"bootstrapper.exe"}, nil)
	waitAntiCheatStop(t, c.antiCheat)
	addr := func(n byte) netip.AddrPort { return netip.AddrPortFrom(netip.AddrFrom4([4]byte{157, 240, 1, n}), 443) }
	relay := &overlapRelay{bad: addr(1)}
	c.relayPrimary.primary = "fixture-primary"
	c.Engine.SetExactRelay(primaryRelayID, c.relayPrimary.primary, relay)
	lookup := func(context.Context, string, browserproxy.DNSOpen) (browserproxy.DNSAnswer, error) {
		return browserproxy.DNSAnswer{Addresses: []netip.Addr{addr(4).Addr()}}, nil
	}
	game, err := c.openWarzoneOrigin(ctx, netip.AddrPortFrom(netip.IPv4Unspecified(), 50001), browserproxy.Owner{PID: 4, Exe: "cod.exe"}, warzoneDomains[0], lookup)
	if err != nil {
		t.Fatal(err)
	}
	defer game.Close()
	exchange := func(conn net.Conn) {
		t.Helper()
		conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write([]byte{7}); err != nil {
			t.Fatal(err)
		}
		var p [1]byte
		if _, err := io.ReadFull(conn, p[:]); err != nil || p[0] != 7 {
			t.Fatal("missing exchange")
		}
	}
	exchange(game)
	q := browserproxy.Request{Owner: browserproxy.Owner{PID: 7, Birth: 9, Exe: "codex.exe", Profile: "fixture"}, Source: netip.AddrPortFrom(netip.IPv4Unspecified(), 50002), Host: "chatgpt.com", Port: 443, Secure: true}
	c.BrowserResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no fixture DNS") }}
	c.BrowserAlternativeDNS = func(ctx context.Context, _ string, open browserproxy.DNSOpen) (browserproxy.DNSAnswer, error) {
		if stream, e := open(ctx, relay.bad); e == nil {
			stream.Close()
			return browserproxy.DNSAnswer{}, errors.New("unexpected first resolver")
		}
		stream, e := open(ctx, addr(2))
		if e != nil {
			return browserproxy.DNSAnswer{}, e
		}
		exchange(stream)
		stream.Close()
		return browserproxy.DNSAnswer{Addresses: []netip.Addr{addr(3).Addr()}}, nil
	}
	plan, matched, err := c.proxyPriorityPlan(ctx, q, true, "fixture")
	if err != nil || !matched || plan.Policy.Action != flowpolicy.RelayRequired {
		t.Fatal("backup resolver unreachable", err, relay.failed.Load(), relay.opened.Load())
	}
	chat, err := c.openPriorityProxy(ctx, q, plan)
	if err != nil {
		t.Fatal(err)
	}
	defer chat.Close()
	exchange(chat)
	exchange(game)
	if relay.failed.Load() != 1 || relay.opened.Load() != 3 {
		t.Fatal("unexpected relay opens")
	}
}

func TestRelayDNSCooldownScope(t *testing.T) {
	c, _, _ := safeFixture(t, true)
	c.relayPrimary.primary = "fixture-primary"
	bad := netip.AddrPortFrom(netip.AddrFrom4([4]byte{157, 240, 1, 1}), 443)
	relay := &overlapRelay{bad: bad}
	c.Engine.SetExactRelay(primaryRelayID, c.relayPrimary.primary, relay)
	q := browserproxy.Request{Owner: browserproxy.Owner{PID: 7, Birth: 9, Exe: "codex.exe", Profile: "fixture"}, Source: netip.AddrPortFrom(netip.IPv4Unspecified(), 50003), Host: "chatgpt.com", Port: 443, Secure: true}
	for range 2 {
		if conn, err := c.openForceRelay(c.ctx, q, bad, "fixture", "force_relay_dns"); err == nil {
			conn.Close()
			t.Fatal("failed resolver opened")
		}
	}
	if relay.failed.Load() != 1 {
		t.Fatal("ignored provider cooldown")
	}
	c.forceRelayCooldown.record(relayCooldownKey{"fixture", q.Host, primaryRelayID, c.relayPrimary.primary}, time.Now())
	other := netip.AddrPortFrom(bad.Addr().Next(), 443)
	for _, reason := range []string{"force_relay", "force_relay_dns"} {
		if conn, err := c.openForceRelay(c.ctx, q, other, "fixture", reason); err == nil {
			conn.Close()
			t.Fatal("ignored service cooldown")
		}
	}
	if relay.opened.Load() != 0 {
		t.Fatal("unexpected OPEN")
	}
}
