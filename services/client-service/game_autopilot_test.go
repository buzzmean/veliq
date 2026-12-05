package clientservice

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/optimizer"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestGameAutopilotPassive(t *testing.T) {
	a := newGameAutopilot(Manifest{UniversalGameAutopilotV1: true})
	for name, want := range map[string]bool{`C:\Games\TslGame.exe`: true, `C:\Steam\steamapps\common\demo\game.exe`: true, `C:\Epic Games\Launcher.exe`: false, `C:\Riot Games\vgc.exe`: false, `C:\apps\other.exe`: false} {
		if a.game(name) != want {
			t.Fatal(name)
		}
	}
	a.network("n")

	tuple := wp.Tuple{Protocol: "udp", Destination: netip.MustParseAddrPort("192.0.2.1:2000")}
	f := a.watch(wp.ProcessIdentity{Path: "TslGame.exe"}, tuple, "n")
	f.Sent()
	f.Sent()
	f.Sent()
	if s := a.status(time.Now().Add(4 * time.Second)); s.Last.Reason != "UDP_NO_REPLY" {
		t.Fatal(s)
	}
	f.Reply(false)
	if s := a.status(time.Now()); s.Last.Step != "DIRECT" || s.Last.Reason != "DIRECT_REPLY" {
		t.Fatal(s)
	}
	retryTuple := tuple
	retryTuple.Source = netip.MustParseAddrPort("192.0.2.1:50010")
	next := a.watch(wp.ProcessIdentity{Path: "TslGame.exe"}, retryTuple, "n")
	if _, ok := a.retry(next, time.Now().Add(5*time.Second)); ok {
		t.Fatal("ответившая игра ушла с DIRECT")
	}
	if a.status(time.Now().Add(11*time.Minute)).Entries != 0 {
		t.Fatal("запись пережила TTL")
	}
	a.network("next")
	f.Sent()
	if s := a.status(time.Now()); s.Entries != 0 {
		t.Fatal(s)
	}
}
func TestGameAutopilotRelayQuality(t *testing.T) {
	for _, v := range []struct {
		rtt  time.Duration
		loss float64
		ok   bool
	}{{80, 0, true}, {150, 0, true}, {150, .03, true}, {180, 0, false}, {80, .05, false}} {
		sel := optimizer.New(optimizer.DefaultParameters())
		now := time.Now()
		for i := range 5 {
			at := now.Add(time.Duration(i-5) * time.Second)
			m := optimizer.RouteMeasurement{RouteID: "r", RouteAddress: "r:443", Network: "n", RTT: v.rtt * time.Millisecond, Samples: 8, Available: true, ObservedAt: at, Loss: v.loss}
			for range 8 {
				m.Probes = append(m.Probes, optimizer.ProbeSample{At: at, RTT: m.RTT, Outcome: optimizer.Reply})
			}
			sel.Observe(m)
		}
		got := sel.GameRelayWithin(now, "n", 150*time.Millisecond, .03, "")
		if (got.RouteID == "r") != v.ok {
			t.Fatal(v, got)
		}
		if sel.GameRelayWithin(now, "other", time.Second, 1, "").RouteID != "" || sel.GameRelayWithin(now, "n", time.Second, 1, "other").RouteID != "" {
			t.Fatal("неверная область оценки")
		}
	}
}
func TestGameAutopilotDisabled(t *testing.T) {
	c := NewForManifest(context.Background(), Manifest{})
	defer c.Close()
	if c.gameAuto != nil || c.Snapshot().GameAutopilot != nil {
		t.Fatal("исходный режим изменён")
	}
}

func TestGameAutopilotReconnectAndPin(t *testing.T) {
	c := NewForManifest(context.Background(), Manifest{UniversalGameAutopilotV1: true})
	defer c.Close()
	c.enabled = true
	c.settings.Automatic = true
	now := time.Now()
	epoch := strings.Repeat("a", 64)
	c.publishNetwork(wp.NetworkContext{ObservedAt: now, Fingerprint: epoch})
	id := wp.ProcessIdentity{PID: 7, CreationTime: 15, Path: `C:\Games\TslGame.exe`}
	sel := c.selectorForProtocol("udp")
	for i := range 5 {
		at := now.Add(time.Duration(i-5) * time.Second)
		m := optimizer.RouteMeasurement{RouteID: "steady", RouteAddress: "example:443", Network: epoch, RTT: 80 * time.Millisecond, Samples: 8, Available: true, ObservedAt: at}
		for range 8 {
			m.Probes = append(m.Probes, optimizer.ProbeSample{At: at, RTT: m.RTT, Outcome: optimizer.Reply})
		}
		sel.Observe(m)
	}
	for _, proto := range []string{"tcp", "udp"} {
		tuple := wp.Tuple{Protocol: proto, Source: netip.MustParseAddrPort("192.0.2.3:50100"), Destination: netip.MustParseAddrPort("8.8.8.8:20500")}
		d := c.Classify(id, tuple)
		f, ok := d.GameObservation.(*gameAttempt)
		if !ok || !d.Route.Direct() || d.Local != nil || d.GameUDP != nil {
			t.Fatal("первая попытка", d.Policy)
		}
		for range 3 {
			f.Sent()
		}
		c.gameAuto.mu.Lock()
		f.first = f.first.Add(-4 * time.Second)
		c.gameAuto.mu.Unlock()
		if v := c.Classify(id, tuple); !v.Route.Direct() {
			t.Fatal("активный поток сменил маршрут")
		}
		tuple.Source = netip.MustParseAddrPort("192.0.2.3:50101")
		d = c.Classify(id, tuple)
		if d.Route.RelayID != "steady" || !d.Flow.PinnedPolicy.ExactRelay {
			t.Fatal(d.Policy)
		}
		if proto == "tcp" {
			local, peer := net.Pipe()
			c.Engine.SetExactRelay("steady", "example:443", qosPipeRelay{stream: local})
			conn, err := c.Engine.OpenTCP(c.ctx, d.Flow)
			if err != nil {
				t.Fatal(err)
			}
			go func() { defer peer.Close(); peer.Write([]byte("ok")) }()
			data, err := io.ReadAll(conn)
			conn.Close()
			if err != nil || string(data) != "ok" {
				t.Fatal("закреплённый транспорт", string(data), err)
			}
		}
		d.GameObservation.Sent()
		d.GameObservation.Reply(false)
		d.GameObservation.Reply(false)
		tuple.Source = netip.MustParseAddrPort("192.0.2.3:50102")
		cached := c.Classify(id, tuple)
		if cached.Route.RelayID != "steady" {
			t.Fatal("потеря подтверждённого маршрута")
		}
		cached.GameObservation.Sent()
		tuple.Source = netip.MustParseAddrPort("192.0.2.3:50103")
		if next := c.Classify(id, tuple); !next.Route.Direct() {
			t.Fatal("повтор после неответившего релея")
		}
	}
	// Контроль отрицательного решения в том же входе службы.
	tuple := wp.Tuple{Protocol: "tcp", Source: netip.MustParseAddrPort("192.0.2.3:50110"), Destination: netip.MustParseAddrPort("9.9.9.9:20501")}
	first := c.Classify(id, tuple)
	first.GameObservation.Sent()
	first.GameObservation.Reply(true)
	// Эта подсеть начинает с DIRECT. После RST устаревшие измерения исключаются.
	c.publishNetwork(wp.NetworkContext{ObservedAt: now, Fingerprint: strings.Repeat("c", 64)})
	first = c.Classify(id, tuple)
	first.GameObservation.Sent()
	first.GameObservation.Reply(true)
	tuple.Source = netip.MustParseAddrPort("192.0.2.3:50111")
	rejected := c.Classify(id, tuple)
	rejected.GameObservation.Sent()
	if !rejected.Route.Direct() || c.Snapshot().GameAutopilot.Last.Reason != "RELAY_QUALITY_REJECTED" {
		t.Fatal(rejected.Policy)
	}
	if c.Snapshot().GameAutopilot.RelaySuccess != 2 {
		t.Fatal(c.Snapshot().GameAutopilot)
	}
	c.publishNetwork(wp.NetworkContext{ObservedAt: now, Fingerprint: strings.Repeat("b", 64)})
	if c.Snapshot().GameAutopilot.Entries != 0 {
		t.Fatal("старая сеть")
	}
}
func TestGameAutopilotAntiCheat(t *testing.T) {
	c := NewForManifest(context.Background(), Manifest{UniversalGameAutopilotV1: true, AntiCheatSafeModeV1: true})
	defer c.Close()
	c.enabled = true
	c.settings.Automatic = true
	for _, mode := range []string{"strict_bypass", "driver_unloaded"} {
		c.antiCheat.publish(AntiCheatStatus{Active: true, Mode: mode})
		d := c.Classify(wp.ProcessIdentity{PID: 2, CreationTime: 3, Path: `C:\Games\TslGame.exe`}, policyTuple("udp", 2222))
		if !d.Route.Direct() || d.GameObservation != nil || d.GameUDP != nil || d.Local != nil || d.Policy.Reason != "ANTICHEAT_BYPASS" {
			t.Fatal(d.Policy)
		}
	}
}
