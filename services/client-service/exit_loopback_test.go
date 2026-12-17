package clientservice

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"

	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestExitUWPRefusesUnconfirmedRecords(t *testing.T) {
	for _, mode := range []string{"unknown", "duplicate-entry", "duplicate-lease", "attributes", "foreign-app", "invalid-json", "empty", "duplicate-fields", "missing-version"} {
		t.Run(mode, func(t *testing.T) {
			u, f := loopbackFixture(t)
			if err := u.ensure(); err != nil {
				t.Fatal(err)
			}
			v, err := u.readLease()
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "unknown":
				f.installed = nil
			case "duplicate-entry":
				f.entries = append(f.entries, f.entries[0])
			case "duplicate-lease":
				v.Owned = append(v.Owned, v.Owned[0])
			case "attributes":
				v.Owned[0].Attributes = 22
			case "foreign-app":
				f.installed = map[string]string{"fixture": v.Owned[0].SID}
			}
			if err := u.save(v); err != nil {
				t.Fatal(err)
			}
			if malformed, ok := map[string]string{
				"invalid-json":     "not a lease",
				"empty":            "{}",
				"duplicate-fields": `{"version":1,"owned":[],"owned":null}`,
				"missing-version":  `{"owned":[]}`,
			}[mode]; ok {
				if err := os.WriteFile(u.path, []byte(malformed), 0600); err != nil {
					t.Fatal(err)
				}
			}
			original, count := slices.Clone(f.entries), f.sets
			if err := u.release(); err == nil || !sameLoopback(f.entries, original) || f.sets != count {
				t.Fatal("unproved removal", err)
			}
			if _, err := os.Stat(u.path); err != nil {
				t.Fatal("lost proof")
			}
		})
	}
}

func TestExitUWPAndProxyFailuresIndependent(t *testing.T) {
	u, f := loopbackFixture(t)
	if err := u.ensure(); err != nil {
		t.Fatal(err)
	}
	path, _, state, exchange := authorityLeaseFixture(t)
	if err := acquireOwnerProxyState(context.Background(), path, "owner", authorityFixedState("127.0.0.1:23456"), exchange); err != nil {
		t.Fatal(err)
	}
	before := *state
	f.failSet = true
	unavailable := func(context.Context, wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
		return wp.OwnerProxyState{}, errOwnerSessionUnavailable
	}
	err := releaseOwnerProxy(context.Background(), path, "owner", unavailable, u)
	issues := RecoveryIssues(err)
	if !slices.Contains(issues, "OWNER_SESSION") || !slices.Contains(issues, "UWP") {
		t.Fatal("incomplete diagnosis", issues)
	}
	f.failSet = false
	if err := releaseOwnerProxy(context.Background(), path, "owner", unavailable, u); !errors.Is(err, errOwnerSessionUnavailable) || len(f.entries) != 0 || *state != before {
		t.Fatal("one failed cleanup blocked the other")
	}
	if err := releaseOwnerProxy(context.Background(), path, "owner", exchange, u); err != nil {
		t.Fatal(err)
	}
}

func TestExitUWPReadbackFailureAndRetry(t *testing.T) {
	u, f := loopbackFixture(t)
	if err := u.ensure(); err != nil {
		t.Fatal(err)
	}
	late := loopbackSID{SID: testOtherSID, Attributes: 4}
	f.beforeSet = func() { f.entries = append(f.entries, late) }
	if err := u.release(); err == nil {
		t.Fatal("missing readback conflict")
	}
	if _, err := os.Stat(u.path); err != nil {
		t.Fatal("missing journal")
	}
	count := f.sets
	f.beforeSet = nil
	if err := u.release(); err != nil || !sameLoopback(f.entries, []loopbackSID{late}) || f.sets != count {
		t.Fatal("unnecessary second write")
	}
}
