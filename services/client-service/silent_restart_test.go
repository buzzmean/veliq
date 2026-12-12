package clientservice

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/buzzmean/veliq/core/release"
)

// Exercise actual updater persistence with simulated installer outcomes.
// Windows file replacement and SCM behavior remain separate integration tests.
func TestSilentRestartEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, marker, want string
	}{
		{"committed", "", ""},
		{"interrupted", "", "UPDATE_AUTO_ATTEMPT_RECORDED"},
		{"rollback", "UPDATE_READINESS_TIMEOUT", "UPDATE_READINESS_TIMEOUT"},
		{"malformed", "invalid details", "UPDATE_TRANSACTION_ROLLED_BACK"},
		{"oversize", strings.Repeat("X", 100), "UPDATE_TRANSACTION_ROLLED_BACK"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, _ := silentReleaseFixture(t, release.SilentDomain, false)
			u.silent.safe = func() bool { return true }
			launches := 0
			u.launchManaged = func(string) error { launches++; return nil }
			u.check(context.Background())
			if launches != 1 {
				t.Fatal("expected exactly one initial launch", launches)
			}
			if tc.marker != "" {
				if err := os.WriteFile(filepath.Join(u.dir, "updates", "rollback-120.reason"), []byte(tc.marker), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < 2; i++ {
				r := newUpdater(u.keys, u.dir, nil)
				r.current = u.current
				r.api = u.api
				r.managedPolicy = u.managedPolicy
				r.silent = &silentUpdateManager{dir: u.dir, safe: func() bool { return true }}
				r.launchManaged = func(string) error { t.Fatal("repeated installer launch"); return nil }
				if tc.name == "committed" {
					r.current = 120
					r.status.Current = "120"
				}
				r.check(context.Background())
				s := r.silentStatus()
				if s.LastError != tc.want {
					t.Fatalf("restart %d: unexpected error %q", i, s.LastError)
				}
				if tc.marker != "" {
					if s.State != "rolled_back" || s.RollbackCount != 1 || s.PendingVersion != "0.3.120" {
						t.Fatal(s)
					}
				} else if s.RollbackCount != 0 || s.State != "idle" || (tc.name == "committed" && s.PendingVersion != "") {
					t.Fatal(s)
				}
				if _, err := os.Stat(r.attemptPath(120)); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
