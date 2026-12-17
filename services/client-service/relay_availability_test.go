package clientservice

import (
	"context"
	"io"
	"net/netip"
	"testing"
	"time"
)

func TestContinuityUsesLiveStandbyWithoutEchoOrAlias(t *testing.T) {
	c, _, q := compatConnectFixture(t)
	q.Host = "chatgpt.com"
	p, primary, standby, now := primarySelectionFixture(t)
	c.relayPrimary = p.runtime
	primary.healthy = false
	primary.fail = true
	c.Engine.SetExactRelay(primaryRelayID, p.primaryAddress, primary)
	c.Engine.SetExactRelay(p.standbyIdentity(), p.standbyAddress, standby)
	dst := netip.MustParseAddrPort("192.0.2.33:443")
	ctx, cancel := context.WithTimeout(c.ctx, 2*time.Second)
	defer cancel()
	conn, err := c.openForceRelay(ctx, q, dst, "new-network", "force_relay")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if primary.opens != 0 || standby.opens != 1 {
		t.Fatal("cold primary contacted", primary.opens, standby.opens)
	}
	primary.healthy, primary.fail = true, false
	*now = now.Add(time.Second)
	if nodes := c.relayCandidates("new-network"); len(nodes) != 2 || nodes[0].id != p.standbyIdentity() {
		t.Fatal("ignored recovery hold", nodes)
	}
	*now = now.Add(31 * time.Second)
	if nodes := c.relayCandidates("new-network"); len(nodes) != 2 || nodes[0].id != primaryRelayID {
		t.Fatal("did not return to recovered primary", nodes)
	}
	q.Source = netip.AddrPortFrom(q.Source.Addr(), q.Source.Port()+1)
	next, err := c.openForceRelay(ctx, q, dst, "new-network", "force_relay")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if primary.opens != 1 || standby.opens != 1 {
		t.Fatal("opened wrong path")
	}
	if err = conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	send := make(chan error, 1)
	go func() { _, e := standby.peers[0].Write([]byte("retained")); send <- e }()
	var b [8]byte
	if _, e := io.ReadFull(conn, b[:]); e != nil || string(b[:]) != "retained" {
		t.Fatal("live flow moved", e)
	}
	if e := <-send; e != nil {
		t.Fatal(e)
	}
}

func TestContinuityUsesOnlyCurrentAuthenticatedEndpoints(t *testing.T) {
	c, _, q := compatConnectFixture(t)
	q.Host = "gateway.discord.gg"
	p, primary, standby, _ := primarySelectionFixture(t)
	c.relayPrimary = p.runtime
	primary.healthy, standby.healthy = false, false
	primary.fail, standby.fail = true, true
	c.Engine.SetExactRelay(primaryRelayID, p.primaryAddress, primary)
	c.Engine.SetExactRelay(p.standbyIdentity(), p.standbyAddress, standby)
	other := new(overlapRelay)
	c.Engine.SetExactRelay("DE", "current", other)
	source := &readinessSession{done: make(chan struct{})}
	c.acceptanceRelays["DE"] = acceptanceRelaySource{session: source, address: "current", generation: 8}
	dst := netip.MustParseAddrPort("192.0.2.37:443")
	check := func(succeed bool) {
		t.Helper()
		conn, err := c.openForceRelay(c.ctx, q, dst, "", "force_relay")
		if conn != nil {
			defer conn.Close()
		}
		if succeed != (err == nil) || succeed != (conn != nil) {
			t.Fatal("unexpected availability", err)
		}
		if succeed {
			bound, ok := conn.(interface{ BoundRelayID() string })
			if !ok || bound.BoundRelayID() != "DE" {
				t.Fatal("wrong authenticated destination")
			}
		}
	}
	check(true)
	if primary.opens+standby.opens != 0 || other.opened.Load() != 1 {
		t.Fatal("stale route consumed an attempt")
	}
	c.Engine.SetExactRelay("DE", "replacement", other)
	check(false)
	close(source.done)
	if nodes := c.relayCandidates(""); len(nodes) != 2 {
		t.Fatal("closed endpoints reported ready", nodes)
	}
	if other.opened.Load() != 1 {
		t.Fatal("retired generation authorized")
	}
}

func TestPauseOriginDeadlineRetainsBackup(t *testing.T) {
	c, q, primary, backup := pauseRelayPair(t)
	q.Ingress = "CONTINUITY_TLS"
	ctx, cancel := context.WithTimeout(c.ctx, 800*time.Millisecond)
	defer cancel()
	dst := netip.MustParseAddrPort("192.0.2.88:443")
	conn, err := c.openForceRelay(ctx, q, dst, "fixture", "force_relay")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if ctx.Err() != nil || primary.calls.Load() != 1 || backup.opened.Load() != 1 {
		t.Fatal("no time for standby")
	}
	key := relayCooldownKey{"fixture", q.Host, primaryRelayID, "fixture-primary"}
	if c.forceRelayCooldown.active(key, time.Now().Add(4*time.Second)) {
		t.Fatal("path outage penalized recovery")
	}
	c.forceRelayCooldown.record(key, time.Now())
	c.forceRelayCooldown.hold(key, time.Now(), 3*time.Second)
	if !c.forceRelayCooldown.active(key, time.Now().Add(45*time.Second)) {
		t.Fatal("shortened a service cooldown")
	}
	if bound, ok := conn.(interface{ BoundRelayID() string }); !ok || bound.BoundRelayID() != "FI" {
		t.Fatal("wrong fallback")
	}
}
