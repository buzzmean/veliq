package relay

import (
	"github.com/buzzmean/veliq/core/protocol"
	"github.com/buzzmean/veliq/core/security"
	"net/netip"
	"testing"
	"time"
)

// A DRAIN exception changes eligibility, never the existing per-device resource
// ceiling. Model live ordinary permits; failed pilot admission must retain them.
func TestPilotPreservesPerDeviceSessionAndFlowCeilings(t *testing.T) {
	for _, flow := range []bool{false, true} {
		name := "sessions"
		if flow {
			name = "flows"
		}
		t.Run(name, func(t *testing.T) {
			now := time.Now()
			g := &FleetAdmission{devices: map[string]fleetDevice{}, policy: security.FleetNodePolicy{Phase: security.FleetActive, AdmitUntil: now.Add(time.Minute), Limits: security.FleetResources{Sessions: 4, Flows: 64, Packets: 1024, Bits: 8000000, Opens: 128}}}
			if flow {
				g.flows = 48
				g.devices["synthetic-client"] = fleetDevice{flows: 48}
				if release, code := g.reserveFlow("synthetic-client", netip.MustParseAddrPort("127.0.0.1:1"), protocol.TCP, now); code == 0 {
					release()
					t.Fatal("ordinary fixture ceiling not reached")
				}
			} else {
				g.sessions = 2
				g.devices["synthetic-client"] = fleetDevice{sessions: 2}
				if release, err := g.reserveSession("synthetic-client", now); err == nil {
					release()
					t.Fatal("ordinary fixture ceiling not reached")
				}
			}
			before := g.devices["synthetic-client"]
			g.policy.Phase = security.FleetDrain
			if release, ok := g.pilotResource("synthetic-client", flow, now, 8000); ok {
				release()
				t.Fatal("pilot bypassed existing per-device ceiling")
			}
			if g.devices["synthetic-client"] != before {
				t.Fatal("ordinary permits changed")
			}
			// The ceiling belongs to this identity; a distinct eligible pilot is not
			// rejected merely because another device owns live permits.
			release, ok := g.pilotResource("other-synthetic-client", flow, now, 8000)
			if !ok {
				t.Fatal("unrelated identity consumed per-device ceiling")
			}
			release()
		})
	}
}
