package clientservice

import (
	"context"
	"github.com/buzzmean/veliq/core/optimizer"
	"net/netip"
	"testing"
	"time"
)

func TestRelayQualityService(t *testing.T) {
	for _, on := range []bool{false, true} {
		c := NewForManifest(context.Background(), Manifest{RelayQualityScoringV1: on, GamePingOptimizerV1: true})
		tracker := c.Selector.Passive
		if (tracker != nil) != on || c.games.ping.Passive != tracker || c.games.quality.Passive != tracker || c.fleet.passive != tracker {
			t.Fatal(on)
		}
		if on {
			f, now, nodes, _, _ := fleetFixture(t)
			f.passive = tracker
			tracker.Network("fixture-network")
			spread := optimizer.SpreadConfig{Enabled: true, ScoreBandMS: 12}
			dst := netip.MustParseAddrPort("198.51.100.9:443")
			initial := f.browserRelay("fixture-network", dst, spread)
			for _, n := range nodes {
				if n.id == initial {
					tracker.Stream(n.id, n.address)(375000, time.Second, now)
				}
			}
			if next := f.browserRelay("fixture-network", dst, spread); next == "" || next == initial {
				t.Fatal(initial, next)
			}
			c.SetConfirmedWANOffline(true)
			if tracker.Stream("relay", "addr") != nil {
				t.Fatal("OfflineHold")
			}
		}
		c.Close()
	}
}
