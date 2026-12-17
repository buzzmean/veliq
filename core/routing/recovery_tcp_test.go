package routing

import (
	"context"
	"net/netip"
	"testing"
)

func TestRecoveryTCPRespectsPinnedRoutesAndFleet(t *testing.T) {
	address := "198.51.100.89:4433"
	for _, mode := range []string{"implicit", "already-open", "manual", "explicit-backup", "exact", "measured", "dns", "private", "fleet", "retired", "address-changed", "fleet-changed", "udp"} {
		t.Run(mode, func(t *testing.T) {
			e := New(9)
			ctx := context.Background()
			normal, emergency := new(fleetRouteLegacy), new(fleetRouteLegacy)
			e.SetRelay("normal", normal)
			e.SetExactRelay("normal", "198.51.100.7:4433", normal)
			e.SetExactRelay("other", address, emergency)
			fleet := &fleetRouteFixture{enabled: mode == "fleet"}
			e.SetFleetRelay(fleet)
			p := &Policy{Route: Route{RelayID: "normal"}, ImplicitRelay: true, BlockOnFailure: true, RelayAddress: "198.51.100.7:4433"}
			f := Flow{PID: 7, ProcessPath: "fixture.exe", ApplicationID: "app", Source: netip.MustParseAddrPort("127.0.0.1:55004"), Destination: netip.MustParseAddrPort("203.0.113.1:443"), PinnedPolicy: p}
			wantQueries, wantAlt, wantNormal, wantFleet := 0, 0, 1, 0
			switch mode {
			case "implicit":
				wantQueries, wantAlt, wantNormal = 1, 1, 0
			case "already-open":
				ctx = WithExistingFlow(ctx)
			case "manual":
				p.ImplicitRelay = false
			case "explicit-backup":
				p.Backups = []Route{{RelayID: "other"}}
			case "exact":
				p.ExactRelay = true
			case "measured":
				p.PreferMeasuredRelay = true
			case "dns":
				f.Destination = netip.MustParseAddrPort("203.0.113.1:53")
			case "private":
				f.Destination = netip.MustParseAddrPort("10.0.0.1:443")
			case "fleet":
				wantNormal, wantFleet = 0, 1
			case "retired", "address-changed", "fleet-changed":
				wantQueries = 1
			}
			queries := 0
			e.RecoveryTCP = func(f Flow, selected Route, current Relay) (string, string) {
				queries++
				if f.Protocol != "tcp" || selected.RelayID != "normal" || current != normal {
					t.Fatal("wrong recovery scope")
				}
				switch mode {
				case "retired":
					e.SetExactRelay("other", "", nil)
				case "address-changed":
					e.SetExactRelay("other", "198.51.100.90:4433", emergency)
				case "fleet-changed":
					fleet.enabled = true
				}
				return "other", address
			}
			if mode == "udp" {
				conn, err := e.OpenUDP(ctx, f)
				if err != nil {
					t.Fatal(err)
				}
				conn.Close()
			} else {
				conn, err := e.OpenTCP(ctx, f)
				if err != nil {
					t.Fatal(err)
				}
				if mode == "implicit" && conn.(interface{ BoundRelayID() string }).BoundRelayID() != "other" {
					t.Fatal("did not account actual relay")
				}
				conn.Close()
			}
			if queries != wantQueries || emergency.calls != wantAlt || normal.calls != wantNormal || fleet.calls != wantFleet || p.Route.RelayID != "normal" {
				t.Fatalf("queries=%d alternate=%d original=%d fleet=%d caller route=%v", queries, emergency.calls, normal.calls, fleet.calls, p.Route)
			}
		})
	}
}
