package clientservice

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/gameudp"
	"github.com/buzzmean/veliq/core/optimizer"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestGamePingOptimizerSessions(t *testing.T) {
	for _, tc := range []struct {
		name                string
		direct, relay, loss int
		want                string
	}{
		{"faster", 60, 40, 0, "FI"}, {"small", 45, 41, 0, ""}, {"direct", 36, 41, 0, ""}, {"loss", 45, 45, 5, "FI"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, id := gameController(t)
			tuple := policyTuple("udp", 7766)
			netID := c.network.Load().Fingerprint
			c.games.ping = gameudp.NewPingOptimizer(7)
			c.games.ping.Network(netID)
			c.acceptanceRelays["FI"] = acceptanceRelaySource{address: "fi:443", session: &readinessSession{done: make(chan struct{})}}
			now := time.Now()
			decision := c.Classify(id, tuple)
			k := gameudp.Key{PID: id.PID, Birth: id.CreationTime, Application: id.Path, Network: netID, Source: tuple.Source, Destination: tuple.Destination}
			_, first, err := wp.BindGameUDP(decision, id, tuple, now)
			if err != nil {
				t.Fatal(err)
			}
			record := func(d, r, loss int, load float64, end time.Time) {
				for round := 0; round < 4; round++ {
					for _, route := range []string{optimizer.Direct, "FI"} {
						m := optimizer.RouteMeasurement{RouteID: route, Network: netID, Target: k.Destination, AuthenticatedTarget: true, Available: true, ObservedAt: end.Add(time.Duration(round-3) * time.Millisecond)}
						latency := d
						if route == "FI" {
							m.RouteAddress = "fi:443"
							m.Load = load
							latency = r
						}
						for i := 0; i < 100; i++ {
							s := optimizer.ProbeSample{RTT: time.Duration(latency) * time.Millisecond, Outcome: optimizer.Reply}
							if route == optimizer.Direct && i < loss {
								s.Outcome = optimizer.Timeout
							}
							m.Probes = append(m.Probes, s)
						}
						c.games.ping.Observe(m)
					}
				}
			}
			record(tc.direct, tc.relay, tc.loss, .1, now.Add(-time.Second))
			decision = c.Classify(id, tuple)
			if decision.GameQualityRelayID != tc.want {
				t.Fatal(decision.GameQualityRelayID, tc.want)
			}
			k.Source = netip.AddrPortFrom(k.Source.Addr(), 55001)
			tuple.Source = k.Source
			bound, second, err := wp.BindGameUDP(decision, id, tuple, now)
			if bound.Route.RelayID != tc.want {
				t.Fatal(bound.Route)
			}
			if err != nil {
				t.Fatal(err)
			}
			if decision.GameUDP.Evidence(first).Stage != gameudp.Direct || (decision.GameUDP.Evidence(second).Stage == gameudp.Relay) != (tc.want != "") {
				t.Fatal("маршруты сессий")
			}
			if tc.name == "faster" {
				for i, r := range []int{50, 53, 47} {
					record(60, r, 0, .1, now.Add(time.Duration(i-5)*20*time.Millisecond))
					if c.Classify(id, tuple).GameQualityRelayID != "FI" {
						t.Fatal("гистерезис")
					}
				}
				record(60, 57, 0, .1, now.Add(-30*time.Millisecond))
				if c.Classify(id, tuple).GameQualityRelayID != "" {
					t.Fatal("возврат при выигрыше 3 мс")
				}
				record(60, 40, 0, .1, now.Add(-15*time.Millisecond))
				if c.Classify(id, tuple).GameQualityRelayID != "FI" {
					t.Fatal("повторное доказательство")
				}
				record(60, 40, 0, .86, now)
				if c.Classify(id, tuple).GameQualityRelayID != "" || decision.GameUDP.Evidence(second).Stage != gameudp.Relay {
					t.Fatal("перегрузка")
				}
			}
			c.games.ping.Network("other")
			if c.Classify(id, tuple).GameQualityRelayID != "" {
				t.Fatal("устаревшая сеть")
			}
		})
	}
}
func TestGamePingOptimizerManifest(t *testing.T) {
	for _, on := range []bool{false, true} {
		c := NewForManifest(context.Background(), Manifest{GamePingOptimizerV1: on})
		if (c.games.ping != nil) != on || (c.Measurements.SuppressRounds != nil) != on {
			t.Fatal(on)
		}
		c.SetConfirmedWANOffline(true)
		if on && !c.Measurements.SuppressRounds() {
			t.Fatal("offline")
		}
		c.Close()
	}
}
