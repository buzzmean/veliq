package clientservice

import (
	"context"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/optimizer"
	wp "github.com/buzzmean/veliq/platform/windows"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestInstantFailoverNetworkEpoch(t *testing.T) {
	ctx := context.Background()
	c := NewForManifest(ctx, Manifest{InstantFailoverV1: true, BrowserAutopilotV1: true, RelayQualityScoringV1: true, GamePingOptimizerV1: true})
	defer c.Close()
	raw := strings.Repeat("a", 64)
	c.networkInspector = func(context.Context, []netip.Addr) wp.NetworkContext {
		return wp.NetworkContext{ObservedAt: time.Now(), Fingerprint: raw}
	}
	c.refreshNetworkContext(ctx)
	k := flowpolicy.DirectTimeoutKey{Network: raw, Application: "browser", Host: "game.example", Port: 443, Address: "192.0.2.1"}
	now := time.Now()
	c.browser.directTimeouts.RecordTimeout(k, now)
	if !c.browser.directTimeouts.AddressFailed(k, now) {
		t.Fatal("исходный кэш пуст")
	}
	route, _, err := c.autopilot.acquire(ctx, domainKey{host: "game.example", network: raw}, nil)
	if err != nil || !c.autopilot.owns(route) {
		t.Fatal(err)
	}
	tracker := c.Selector.Passive
	stream := tracker.Stream("FI", "fi:443")
	stream(1<<20, time.Second, now)
	if tracker.Metrics(raw, "FI", "fi:443", now).ObservedThroughputBPS == 0 {
		t.Fatal("нет исходной оценки скорости")
	}
	target := netip.MustParseAddrPort("192.0.2.1:7766")
	addresses := map[string]string{"FI": "fi:443"}
	for i := range 4 {
		for _, id := range []string{optimizer.Direct, "FI"} {
			m := optimizer.RouteMeasurement{RouteID: id, Network: raw, Target: target, AuthenticatedTarget: true, Available: true, RouteAddress: addresses[id], ObservedAt: now.Add(time.Duration(i-4) * time.Millisecond)}
			rtt := 60 * time.Millisecond
			if id == "FI" {
				rtt = 40 * time.Millisecond
			}
			for range 5 {
				m.Probes = append(m.Probes, optimizer.ProbeSample{RTT: rtt, Outcome: optimizer.Reply})
			}
			c.games.ping.Observe(m)
		}
	}
	if got := c.games.ping.Choose(raw, target, addresses, now); got != "FI" {
		t.Fatal("нет исходной игровой оценки", got)
	}
	c.failover.config.Changed(now)
	scoped := c.network.Load().Fingerprint
	stream(1<<20, time.Second, time.Now())
	if tracker.Metrics(scoped, "FI", "fi:443", time.Now()).ObservedThroughputBPS != 0 || c.autopilot.owns(route) || c.games.ping.Choose(raw, target, addresses, now) != "" || c.games.ping.Choose(scoped, target, addresses, now) != "" {
		t.Fatal("сохранилась оценка старой сети")
	}
	if len(scoped) != 64 || scoped == raw || c.browser.directTimeouts.AddressFailed(k, now) {
		t.Fatal("старая сеть")
	}
	c.refreshNetworkContext(ctx)
	if c.network.Load().Fingerprint != scoped {
		t.Fatal("Windows вернула старую эпоху")
	}
	c.failover.config.Restored(1875 * time.Millisecond)
	if s := c.Snapshot(); s.FailoverCount != 1 || s.LastFailoverMS != 1875 {
		t.Fatal(s.FailoverCount, s.LastFailoverMS)
	}
	c.SetConfirmedWANOffline(true)
	if !c.failover.config.Offline() {
		t.Fatal("нет OfflineHold")
	}
}
func TestInstantFailoverDefaultOff(t *testing.T) {
	c := NewForManifest(context.Background(), Manifest{})
	defer c.Close()
	if c.failover != nil || c.Snapshot().FailoverStatus != nil {
		t.Fatal("изменился baseline")
	}
}
