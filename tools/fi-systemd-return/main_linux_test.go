//go:build linux && amd64

package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/relayartifact"
	"github.com/buzzmean/veliq/core/security"
)

func TestStrictReturnScopeAndIdle(t *testing.T) {
	now := time.Now()
	j := job{ControlURL: "https://cp.example.org", Address: "198.51.100.2:4433", Transition: strings.Repeat("a", 32), WitnessKeyID: "fixture", DueAt: now}
	old := relayartifact.Identity{SHA256: strings.Repeat("1", 64), SourceCommit: strings.Repeat("a", 40), Bytes: 911}
	new := relayartifact.Identity{SHA256: strings.Repeat("2", 64), SourceCommit: strings.Repeat("b", 40), Bytes: 912}
	tr := transition{j.Transition, "committed", strings.Repeat("b", 32), old, new}
	s := snapshot{Version: 8, ID: node, Address: j.Address, Phase: security.FleetDrain, Applied: 8, Observed: now, Sampled: true, Transition: &tr, Identity: new}
	if err := validateJob(j); err != nil || !s.scoped(j, old, new) || !s.idle(now, now) {
		t.Fatal("valid fixture rejected", err)
	}
	for _, x := range []struct {
		name  string
		alter func(*snapshot)
	}{
		{"wrong-node", func(v *snapshot) { v.ID = "F3-DE-01" }},
		{"wrong-address", func(v *snapshot) { v.Address = "198.51.100.3:4433" }},
		{"different-job", func(v *snapshot) { v.Transition.ID = strings.Repeat("f", 32) }},
		{"bad-challenge", func(v *snapshot) { v.Transition.Challenge = strings.Repeat("b", 31) + "z" }},
		{"wrong-state", func(v *snapshot) { v.Transition.State = "prepared" }},
		{"wrong-pin", func(v *snapshot) { v.Identity = old }},
		{"missing-hold", func(v *snapshot) { v.Transition = nil }},
		{"not-draining", func(v *snapshot) { v.Phase = security.FleetActive }},
	} {
		t.Run(x.name, func(t *testing.T) {
			copy := s
			next := tr
			copy.Transition = &next
			x.alter(&copy)
			if copy.scoped(j, old, new) {
				t.Fatal("unsafe scope accepted")
			}
		})
	}
	for _, x := range []struct {
		name  string
		alter func(*snapshot)
	}{
		{"no-load-sample", func(v *snapshot) { v.Sampled = false }},
		{"old-epoch", func(v *snapshot) { v.Applied-- }},
		{"new-flow", func(v *snapshot) { v.Load.Flows = 1 }},
		{"stale", func(v *snapshot) { v.Observed = now.Add(-time.Minute) }},
		{"before-witness", func(v *snapshot) { v.Observed = now.Add(-time.Millisecond) }},
	} {
		t.Run(x.name, func(t *testing.T) {
			copy := s
			x.alter(&copy)
			if copy.idle(now, now) {
				t.Fatal("unsafe ACK accepted")
			}
		})
	}
}

func TestOnlyPositivelyStoppedUnitBypassesLocalIdleWitness(t *testing.T) {
	for state, want := range map[string]bool{
		"MainPID=0\nActiveState=failed\n":            true,
		"ActiveState=inactive\nMainPID=0\n":          true,
		"ActiveState=activating\nMainPID=0\n":        false,
		"ActiveState=failed\nMainPID=17\n":           false,
		"MainPID=0\n":                                false,
		"MainPID=0\nActiveState=\n":                  false,
		"MainPID=0\nMainPID=1\nActiveState=failed\n": false,
	} {
		if got := knownStopped(state); got != want {
			t.Errorf("%q: got %v want %v", state, got, want)
		}
	}
}

func TestRestartRechecksSignedOldBytesAfterEarlierMatch(t *testing.T) {
	oldBytes := []byte("signed-old")
	newBytes := []byte("signed-new")
	m := func(b []byte) relayartifact.Manifest {
		return relayartifact.Manifest{Identity: relayartifact.Identity{
			Bytes: uint64(len(b)), SHA256: fmt.Sprintf("%x", sha256.Sum256(b)),
		}}
	}
	old, new := m(oldBytes), m(newBytes)
	for _, tc := range []struct {
		name       string
		drift      []byte
		symlink    bool
		restartErr error
		wantCall   bool
		wantErr    string
	}{
		{name: "already-restored", wantCall: true},
		{name: "restart-failed", restartErr: errors.New("fixture failure"), wantCall: true, wantErr: "hold retained"},
		{name: "approved-new-reappeared", drift: newBytes, wantErr: "BINARY_DRIFT_BEFORE_RESTART"},
		{name: "unknown-same-size-binary", drift: []byte("signed-bad"), wantErr: "BINARY_DRIFT_BEFORE_RESTART"},
		{name: "old-bytes-behind-symlink", symlink: true, wantErr: "BINARY_DRIFT_BEFORE_RESTART"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "relay")
			if err := os.WriteFile(p, oldBytes, 0755); err != nil {
				t.Fatal(err)
			}
			if shaIdentity(p, old, new) != "old" {
				t.Fatal("precheck old identity not accepted")
			}
			if tc.drift != nil {
				if err := os.WriteFile(p, tc.drift, 0755); err != nil {
					t.Fatal(err)
				}
			}
			if tc.symlink {
				if err := os.Rename(p, p+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(p+".old", p); err != nil {
					t.Fatal(err)
				}
			}
			called := false
			err := restartVerifiedOld(p, old, func() error { called = true; return tc.restartErr })
			if called != tc.wantCall {
				t.Errorf("restart called=%v, want %v", called, tc.wantCall)
			}
			if (tc.wantErr == "" && err != nil) || (tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr))) {
				t.Errorf("error=%v, want %q", err, tc.wantErr)
			}
		})
	}
}
