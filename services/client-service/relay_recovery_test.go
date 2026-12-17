package clientservice

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/optimizer"
	"github.com/buzzmean/veliq/core/profiles"
	"github.com/buzzmean/veliq/core/routing"
)

func TestNewApplicationTCPRecoversWithoutMovingOtherFlows(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	primary, first, second, _ := primarySelectionFixture(t)
	c.relayPrimary = primary.runtime
	first.fail, second.fail = true, true
	first.healthy, second.healthy = false, false
	c.Engine.SetRelay("VPS-01", primary)
	third := new(overlapRelay)
	c.Engine.SetExactRelay("DE", "registered", third)
	// Measurements for the previous address are still current by time.
	// Dropping the new pool because the IDs match would lose the last route.
	for i := 1; i <= 4; i++ {
		c.Selector.Observe(optimizer.RouteMeasurement{RouteID: "DE", RouteAddress: "old-peer", Network: "test", Available: true, ObservedAt: time.Now().Add(time.Duration(i-5) * time.Second), RTT: 25 * time.Millisecond, Samples: 5, Stability: 1})
	}
	if len(c.Selector.HealthyRelays(time.Now(), "test")) == 0 {
		t.Fatal("missing old measurement")
	}
	s := &readinessSession{done: make(chan struct{})}
	c.acceptanceRelays["DE"] = acceptanceRelaySource{address: "registered", session: s}
	ctx, cancel := context.WithTimeout(c.ctx, 4*time.Second)
	defer cancel()
	f := routing.Flow{
		PID: 7, Network: "test", Source: netip.MustParseAddrPort("192.0.2.31:53112"),
		Destination: netip.MustParseAddrPort("203.0.113.61:443"), OriginDomain: "chatgpt.com",
		PinnedPolicy: &routing.Policy{Route: routing.Route{RelayID: "VPS-01"}, BlockOnFailure: true, ImplicitRelay: true},
	}
	port := f.Source.Port()
	open := func(profile, exe, want string) net.Conn {
		t.Helper()
		port++
		f.Source = netip.AddrPortFrom(f.Source.Addr(), port)
		f.ProcessPath = "C:/fixture/" + exe
		f.ApplicationID = profile
		if profile == "" {
			discovered, ok := discoveryProfileForPath(f.ProcessPath)
			if !ok {
				t.Fatal("test discovery")
			}
			f.ApplicationID = discovered.ID
		}
		conn, err := c.Engine.OpenTCP(ctx, f)
		if want == "" {
			if err == nil || conn != nil {
				t.Fatalf("%s leaked a connection", exe)
			}
			return nil
		}
		if err != nil || conn == nil {
			t.Fatalf("%s: %v", exe, err)
		}
		t.Cleanup(func() { conn.Close() })
		if bound, ok := conn.(interface{ BoundRelayID() string }); !ok || bound.BoundRelayID() != want {
			t.Fatalf("%s did not pin %s", exe, want)
		}
		return conn
	}
	for _, exe := range []string{"chrome.exe", "msedge.exe"} {
		p := profiles.Profile{ID: "recovery-" + exe, Name: exe, Mode: profiles.Auto, Executables: []string{exe}, BrowserTransport: "native", Custom: true}
		if err := c.Profiles.Upsert(p); err != nil {
			t.Fatal(err)
		}
		open(p.ID, exe, "DE")
	}
	open("discord", "Discord.exe", "DE")
	old := open("chatgpt-desktop", "ChatGPT.exe", "DE")
	open("", "codex.exe", "DE")
	if first.opens+second.opens != 0 || third.opened.Load() != 5 {
		t.Fatal("waited on a cold provider")
	}
	open("cs2", "cs2.exe", "")
	open("", "valorant.exe", "")
	open("wrong-identity", "codex.exe", "")
	f.PinnedPolicy.ImplicitRelay = false
	open("discord", "Discord.exe", "")
	f.PinnedPolicy.ImplicitRelay = true
	key := relayCooldownKey{f.Network, f.OriginDomain, "DE", "registered"}
	c.forceRelayCooldown.record(key, time.Now())
	open("chatgpt-desktop", "ChatGPT.exe", "")
	f.OriginDomain = "gateway.discord.gg"
	c.Engine.SetExactRelay("DE", "retired", third)
	open("discord", "Discord.exe", "")
	c.Engine.SetExactRelay("DE", "registered", third)
	close(s.done)
	open("discord", "Discord.exe", "")
	if third.opened.Load() != 5 {
		t.Fatal("recovered restricted, stale or unavailable flow")
	}
	second.fail, second.healthy = false, true
	open("discord", "Discord.exe", "VPS-01")
	if err := old.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Write([]byte("retained")); err != nil {
		t.Fatal(err)
	}
	var buf [8]byte
	if _, err := io.ReadFull(old, buf[:]); err != nil || string(buf[:]) != "retained" {
		t.Fatal("old connection disrupted", err)
	}
}
