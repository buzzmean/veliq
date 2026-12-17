package clientservice

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// A backend may clear Ready before finishing, or keep it set on error.
// Neither result proves the final Stop call completed successfully.
type exitRetryBackend struct {
	activationCaptureFixture
	attempts atomic.Int32
	clear    bool
	stuck    chan struct{}
}

func (b *exitRetryBackend) Stop() error {
	if b.attempts.Add(1) == 1 {
		if b.clear {
			b.active.Store(false)
		}
		if b.stuck != nil {
			<-b.stuck
		}
		return errors.New("fixture stop failed")
	}
	return b.activationCaptureFixture.Stop()
}

func TestExitRetryVerifiesBackendWithoutRestart(t *testing.T) {
	for _, clear := range []bool{false, true} {
		for _, delayed := range []bool{false, true} {
			c, _, _ := safeFixture(t, true)
			b := &exitRetryBackend{clear: clear}
			b.active.Store(true)
			c.Backend = b
			if delayed {
				b.stuck = make(chan struct{})
				c.antiCheat.stopTimeout = 20 * time.Millisecond
			}
			ctx, stop := context.WithCancel(context.Background())
			stop()
			err := c.CloseForHost(ctx)
			if !errors.Is(err, recoveryCapture) || c.activationNetworkAllowed() {
				t.Fatal("unconfirmed stop accepted")
			}
			if delayed {
				err = c.RetryHostStop(err)
				if !errors.Is(err, recoveryCapture) || b.attempts.Load() != 1 {
					t.Fatal("concurrent stop")
				}
				close(b.stuck)
				waitAntiCheatStop(t, c.antiCheat)
				c.antiCheat.stopTimeout = time.Second
			}
			if err = c.RetryHostStop(err); err != nil || b.attempts.Load() != 2 || b.active.Load() || b.starts.Load() != 0 || c.activationNetworkAllowed() {
				t.Fatal("failed safe retry", err)
			}
			if err = c.RetryHostStop(err); err != nil || b.attempts.Load() != 2 {
				t.Fatal("repeated stop")
			}
		}
	}
}
func TestExitRetryRetainsGuardFailure(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	b := &activationCaptureFixture{}
	c.Backend = b
	c.customPath = filepath.Join(t.TempDir(), "profiles.json")
	file := c.browserGuardFile()
	if err := os.Mkdir(file, 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.RetryHostStop(recoveryCapture); err == nil {
		t.Fatal("retry before closed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	prior := c.CloseForHost(ctx)
	if !errors.Is(prior, recoveryGuard) {
		t.Fatal("guard problem not reported")
	}
	failed := c.RetryHostStop(prior)
	if !errors.Is(failed, recoveryGuard) {
		t.Fatal("forgotten guard")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := c.RetryHostStop(failed); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(file); err != nil || !st.Mode().IsRegular() || st.Size() == 0 || b.starts.Load() != 0 {
		t.Fatal("guard not recovered")
	}
}
