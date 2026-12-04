package gameudp

import (
	"net/netip"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/optimizer"
)

func TestGamePingOptimizerRegionExpiryAndHold(t *testing.T) {
	p := NewPingOptimizer(1)
	p.Network("A")
	echo := netip.MustParseAddrPort("192.0.2.1:5000")
	game := netip.MustParseAddrPort("203.0.113.1:27015")
	p.SetRegions(map[string]string{"203.0.113.0/24": echo.String(), "203.0.113.128/25": "192.0.2.2:5000"})
	now := time.Now()
	for i := range 4 {
		for _, route := range []string{optimizer.Direct, "FI"} {
			m := optimizer.RouteMeasurement{RouteID: route, Network: "A", Target: echo, Available: true, AuthenticatedTarget: true, ObservedAt: now.Add(time.Duration(i-4) * time.Second)}
			rtt := 60 * time.Millisecond
			if route == "FI" {
				rtt = 40 * time.Millisecond
				m.RouteAddress = "r:1"
			}
			for range 5 {
				m.Probes = append(m.Probes, optimizer.ProbeSample{RTT: rtt, Outcome: optimizer.Reply})
			}
			p.Observe(m)
		}
	}
	routes := map[string]string{"FI": "r:1"}
	if p.Choose("A", game, routes, now) != "FI" || p.Choose("A", netip.MustParseAddrPort("203.0.113.129:27015"), routes, now) != "" {
		t.Fatal("регион")
	}
	if p.Choose("A", game, routes, now.Add(time.Minute)) != "" {
		t.Fatal("возраст доказательств")
	}
	p.Hold(true)
	p.Hold(false)
	if p.Choose("A", game, routes, now) != "" {
		t.Fatal("сброс при обрыве WAN")
	}
}
