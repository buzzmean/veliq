package transport

import "testing"

func TestIsolatedPilotBudgetPreservesOffAndExistingPermits(t *testing.T) {
	b := &FleetBudget{}
	var old []func()
	for i := 0; i < FleetSessionLimit-1; i++ {
		r, ok := b.reserve(fleetSession)
		if !ok {
			t.Fatal("legacy fixture")
		}
		old = append(old, r)
	}
	defer func() {
		for _, r := range old {
			r()
		}
	}()
	release, ok := b.reserveIsolated()
	if !ok {
		t.Fatal("free pilot slot rejected")
	}
	if b.Enabled() {
		t.Fatal("pilot enabled global fleet")
	}
	if _, ok := b.reserve(fleetSession); ok {
		t.Fatal("new legacy connection exceeded shared ceiling during explicit pilot")
	}
	release()
	if b.Snapshot().Sessions != FleetSessionLimit-1 || b.Snapshot().Probes != 0 || b.Enabled() || b.isolated != 0 {
		t.Fatal("pilot modified prior permit/OFF or left ceiling enabled")
	}
	next, ok := b.reserve(fleetSession)
	if !ok {
		t.Fatal("normal OFF not restored")
	}
	next()
}
func TestIsolatedPilotFullBudgetNeverClosesOldSessions(t *testing.T) {
	b := &FleetBudget{}
	var old []func()
	for i := 0; i < FleetSessionLimit; i++ {
		r, _ := b.reserve(fleetSession)
		old = append(old, r)
	}
	defer func() {
		for _, r := range old {
			r()
		}
	}()
	if _, ok := b.reserveIsolated(); ok {
		t.Fatal("pilot bypassed pinned session budget")
	}
	if b.Snapshot().Sessions != FleetSessionLimit || b.Enabled() {
		t.Fatal("old permits changed")
	}
}
