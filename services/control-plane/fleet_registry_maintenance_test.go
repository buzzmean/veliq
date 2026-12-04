package controlplane

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/security"
)

func maintenanceFixture(now time.Time) (FleetRegistryNode, fleetRegistryRow) {
	limits := security.FleetResources{Sessions: 1, Flows: 1, Packets: 100, Bits: 1000000, Opens: 2}
	artifact := FleetArtifact{SourceCommit: strings.Repeat("a", 40), SHA256: strings.Repeat("b", 64), Bytes: 1234}
	node := FleetRegistryNode{Maintenance: true, ID: "managed", Address: "1.1.1.1:4433",
		Phase: security.FleetDrain, Limits: limits, FleetArtifact: artifact}
	row := fleetRegistryRow{ID: node.ID, Address: node.Address, Fleet: &fleetRegistryMeta{
		Managed: true, Phase: security.FleetDrain, Limits: limits, Sampled: true,
		Observed: now.Add(-time.Second), AppliedVersion: 42, DrainDevices: []string{"old"},
		FleetArtifact: artifact}}
	return node, row
}

func TestFleetIdleDrainMaintenanceGuards(t *testing.T) {
	now := time.Now()
	type scenario struct {
		name string
		edit func(*FleetRegistryNode, *fleetRegistryRow, *FleetCohort)
	}
	cases := []scenario{
		{"not-explicit", func(n *FleetRegistryNode, _ *fleetRegistryRow, _ *FleetCohort) { n.Maintenance = false }},
		{"legacy-request", func(n *FleetRegistryNode, _ *fleetRegistryRow, _ *FleetCohort) { n.Legacy = true }},
		{"identity", func(_ *FleetRegistryNode, r *fleetRegistryRow, _ *FleetCohort) { r.ID = "other" }},
		{"address", func(n *FleetRegistryNode, _ *fleetRegistryRow, _ *FleetCohort) { n.Address = "8.8.8.8:4433" }},
		{"credential", func(n *FleetRegistryNode, _ *fleetRegistryRow, _ *FleetCohort) { n.HeartbeatSHA256 = strings.Repeat("c", 64) }},
		{"artifact", func(n *FleetRegistryNode, _ *fleetRegistryRow, _ *FleetCohort) { n.FleetArtifact.SHA256 = strings.Repeat("c", 64) }},
		{"unmanaged", func(_ *FleetRegistryNode, r *fleetRegistryRow, _ *FleetCohort) { r.Fleet.Managed = false }},
		{"not-drained", func(_ *FleetRegistryNode, r *fleetRegistryRow, _ *FleetCohort) { r.Fleet.Phase = security.FleetActive }},
		{"no-sample", func(_ *FleetRegistryNode, r *fleetRegistryRow, _ *FleetCohort) { r.Fleet.Sampled = false }},
		{"stale", func(_ *FleetRegistryNode, r *fleetRegistryRow, _ *FleetCohort) { r.Fleet.Observed = now.Add(-security.FleetFreshness) }},
		{"future", func(_ *FleetRegistryNode, r *fleetRegistryRow, _ *FleetCohort) { r.Fleet.Observed = now.Add(4 * time.Second) }},
		{"unacked", func(_ *FleetRegistryNode, r *fleetRegistryRow, _ *FleetCohort) { r.Fleet.AppliedVersion-- }},
		{"sessions", func(_ *FleetRegistryNode, r *fleetRegistryRow, _ *FleetCohort) { r.Fleet.Load.Sessions = 1 }},
		{"flows", func(_ *FleetRegistryNode, r *fleetRegistryRow, _ *FleetCohort) { r.Fleet.Load.Flows = 1 }},
		{"invalid-load", func(_ *FleetRegistryNode, r *fleetRegistryRow, _ *FleetCohort) { r.Fleet.Load.Bits = 1000000000001 }},
		{"zero-limit", func(n *FleetRegistryNode, _ *fleetRegistryRow, _ *FleetCohort) { n.Limits.Sessions = 0 }},
		{"session-bound", func(n *FleetRegistryNode, _ *fleetRegistryRow, _ *FleetCohort) { n.Limits.Sessions = 129 }},
		{"flow-bound", func(n *FleetRegistryNode, _ *fleetRegistryRow, _ *FleetCohort) { n.Limits.Flows = 8193 }},
		{"canary", func(n *FleetRegistryNode, _ *fleetRegistryRow, _ *FleetCohort) { n.Phase = security.FleetCanary }},
		{"old-probe", func(_ *FleetRegistryNode, r *fleetRegistryRow, _ *FleetCohort) { r.Fleet.ProbeDevice = "old-probe" }},
		{"new-probe", func(n *FleetRegistryNode, _ *fleetRegistryRow, _ *FleetCohort) { n.ProbeDevice = "new-probe" }},
		{"proof", func(n *FleetRegistryNode, _ *fleetRegistryRow, _ *FleetCohort) { n.ProofSHA256 = strings.Repeat("c", 64) }},
		{"reconfigure-enabled", func(_ *FleetRegistryNode, _ *fleetRegistryRow, c *FleetCohort) { c.Enabled = true; c.Devices = []string{"member"} }},
		{"activate-disabled", func(n *FleetRegistryNode, _ *fleetRegistryRow, _ *FleetCohort) { n.Phase = security.FleetActive }},
		{"activate-resize", func(n *FleetRegistryNode, _ *fleetRegistryRow, c *FleetCohort) {
			n.Phase = security.FleetActive; n.Limits.Sessions = 2; c.Enabled = true; c.Devices = []string{"member"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n, row := maintenanceFixture(now)
			var cohort FleetCohort
			tc.edit(&n, &row, &cohort)
			if _, err := reviewFleetDrainMaintenance(n, row, cohort, 42, now); err != ErrFleetRegistryConflict {
				t.Fatalf("unsafe maintenance accepted: %v", err)
			}
		})
	}
	n, row := maintenanceFixture(now)
	n.Limits.Sessions, n.Limits.Flows = 8, 128
	next, err := reviewFleetDrainMaintenance(n, row, FleetCohort{}, 42, now)
	if err != nil || next.Limits != n.Limits || row.Fleet.Limits.Sessions != 1 ||
		next.Phase != security.FleetDrain || len(next.DrainDevices) != 1 {
		t.Fatalf("idle OFF resize changed the old scope or input: %+v %v", next, err)
	}
	n, row = maintenanceFixture(now)
	n.Phase = security.FleetActive
	next, err = reviewFleetDrainMaintenance(n, row, FleetCohort{Enabled: true, Devices: []string{"member"}}, 42, now)
	if err != nil || next.Phase != security.FleetActive || len(next.DrainDevices) != 0 {
		t.Fatalf("acknowledged activation failed: %+v %v", next, err)
	}
}

func TestFleetIdleDrainMaintenanceCASAndAcknowledgement(t *testing.T) {
	s := codeStore(t)
	ctx := context.Background()
	_, signing, err := ed25519.GenerateKey(nil)
	if err != nil { t.Fatal(err) }
	if _, err = s.Publish(ctx, "maintenance-fixture", signing, nil); err != nil { t.Fatal(err) }
	version, err := readFleetVersion(ctx, s.DB)
	if err != nil { t.Fatal(err) }
	change := func(operation string, cohort *FleetCohort, node *FleetRegistryNode) {
		t.Helper()
		next, e := s.changeFleetRegistry(ctx, FleetRegistryChange{Operation: operation, ExpectedVersion: version, Cohort: cohort, Node: node})
		if e != nil || next <= version { t.Fatalf("change %s: %d %v", operation, next, e) }
		version = next
	}
	change("maintenance-off", &FleetCohort{}, nil)
	now := time.Now()
	node, _ := maintenanceFixture(now)
	hash := sha256.Sum256([]byte("fixture-only-heartbeat"))
	node.Maintenance, node.Phase, node.ProbeDevice, node.ProbeTarget = false, security.FleetStaged, "probe", "1.1.1.1:443"
	node.HeartbeatSHA256 = hex.EncodeToString(hash[:])
	change("maintenance-stage", nil, &node)
	node.Phase, node.ProbeDevice, node.ProbeTarget, node.HeartbeatSHA256 = security.FleetDrain, "", "", ""
	change("maintenance-drain", nil, &node)
	ack := func() {
		t.Helper()
		at := time.Now().UTC()
		_, e := s.recordFleetHeartbeat(ctx, security.FleetHeartbeat{ID: node.ID, Sequence: uint64(at.UnixNano()), AppliedVersion: version, Sampled: true}, hash[:], at)
		if e != nil { t.Fatal(e) }
	}
	ack()
	node.Maintenance = true
	node.Limits.Sessions, node.Limits.Flows = 8, 128
	change("maintenance-resize", nil, &node)
	// A second operation in the unacknowledged new epoch must fail.
	if _, e := s.changeFleetRegistry(ctx, FleetRegistryChange{Operation: "maintenance-no-ack", ExpectedVersion: version, Node: &node}); e != ErrFleetRegistryConflict {
		t.Fatalf("missing ACK accepted: %v", e)
	}
	ack()
	change("maintenance-enable", &FleetCohort{Enabled: true, Devices: []string{"member"}}, nil)
	node.Phase = security.FleetActive
	if _, e := s.changeFleetRegistry(ctx, FleetRegistryChange{Operation: "maintenance-old-ack", ExpectedVersion: version, Node: &node}); e != ErrFleetRegistryConflict {
		t.Fatalf("ACK from previous epoch accepted: %v", e)
	}
	ack()
	node.Maintenance = false
	if _, e := s.changeFleetRegistry(ctx, FleetRegistryChange{Operation: "maintenance-no-opt-in", ExpectedVersion: version, Node: &node}); e != ErrFleetRegistryConflict {
		t.Fatalf("ordinary DRAIN to ACTIVE changed: %v", e)
	}
	node.Maintenance = true
	change("maintenance-activate", nil, &node)
	policy, e := s.fleetPolicy(ctx, "member", time.Now())
	if e != nil || !policy.Enabled || len(policy.Candidates) != 1 || policy.Candidates[0].Limits != node.Limits {
		t.Fatalf("activated signed scope: %+v %v", policy, e)
	}
	change("maintenance-return", &FleetCohort{}, nil)
	allowed, e := s.fleetTicket(ctx, node.ID, "member")
	if e != nil || !allowed { t.Fatalf("draining lease audience lost: %v %v", allowed, e) }
	policy, e = s.fleetPolicy(ctx, "member", time.Now())
	if e != nil || policy.Enabled || len(policy.Candidates) != 0 {
		t.Fatalf("OFF return policy: %+v %v", policy, e)
	}
}
