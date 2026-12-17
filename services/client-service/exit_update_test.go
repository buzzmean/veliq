package clientservice

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
)

func TestUpdateStopDuringAuthorizationDoesNotLaunchOrSpendAttempt(t *testing.T) {
	for _, managed := range []bool{false, true} {
		t.Run(fmt.Sprint(managed), func(t *testing.T) {
			u, launched := managedUpdaterFixture(t)
			c := New(t.Context())
			defer c.Close()
			c.updater.Store(u)
			u.allowed = c.updateAllowed
			u.isClub = func() bool { return false }
			u.managedPolicy = func() (bool, error) { return false, nil }
			u.check(c.updateCtx)
			if u.snapshot().State != "READY" || len(*launched) != 0 {
				t.Fatal("setup", u.snapshot())
			}
			u.managedPolicy = func() (bool, error) {
				if !managed || claimedOrUnreadable(u.attemptPath(u.ready.Build)) {
					c.PrepareShutdown()
				}
				return managed, nil
			}
			var err error
			if managed {
				u.op.Lock()
				err = u.installManagedLocked()
				u.op.Unlock()
			} else {
				err = u.install(120)
			}
			if !errors.Is(err, context.Canceled) || len(*launched) > 0 || claimedOrUnreadable(u.attemptPath(120)) {
				t.Fatalf("stop ignored: %v launched=%d state=%v", err, len(*launched), u.snapshot())
			}
		})
	}
}

func TestUpdateStopPreservesReplacedMarker(t *testing.T) {
	u, launched := managedUpdaterFixture(t)
	c := New(t.Context())
	defer c.Close()
	u.allowed = c.updateAllowed
	u.managedPolicy = func() (bool, error) {
		path := u.attemptPath(120)
		if claimedOrUnreadable(path) {
			if err := os.Rename(path, path+".saved"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			c.PrepareShutdown()
		}
		return true, nil
	}
	u.check(c.updateCtx)
	b, err := os.ReadFile(u.attemptPath(120))
	if err != nil || string(b) != "fixture" || len(*launched) > 0 {
		t.Fatal("foreign claim touched", err)
	}
}
