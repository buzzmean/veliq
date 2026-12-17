package clientservice

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Pause the background caller after it observed permission, before dispatch.
// Err returns the original value. The command handler still runs unmodified.
type queuedStartContext struct {
	context.Context
	observed, proceed chan struct{}
	first             atomic.Bool
}

func (g *queuedStartContext) Err() error {
	if g.first.CompareAndSwap(true, false) {
		close(g.observed)
		<-g.proceed
	}
	return g.Context.Err()
}

func TestQueuedActivationCannotUndoOwnerStop(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(map[bool]string{true: "active", false: "initial"}[active], func(t *testing.T) {
			ctx := context.Background()
			c := New(ctx)
			defer c.Close()
			b := &activationCaptureFixture{}
			c.Backend = b
			if active {
				if _, err := c.Handle(ctx, "optimize", []byte(`{"enabled":true}`)); err != nil || !b.active.Load() {
					t.Fatal("setup", err)
				}
			}
			count := b.starts.Load()
			q := &queuedStartContext{Context: c.ctx, observed: make(chan struct{}), proceed: make(chan struct{})}
			q.first.Store(true)
			c.ctx = q
			done := make(chan struct{})
			var started bool
			go func() { defer close(done); _ = c.startActivatedCapture(true, &started) }()
			select {
			case <-q.observed:
			case <-time.After(3 * time.Second):
				close(q.proceed)
				t.Fatal("start not scheduled")
			}
			v, err := c.HandleOwnerIPC(ctx, "optimize", []byte(`{"enabled":false}`))
			inactive := !b.active.Load()
			close(q.proceed)
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("background start stuck")
			}
			if err != nil || v.(Snapshot).Optimizing || !inactive {
				t.Fatal("stop not confirmed", err)
			}
			if started || b.active.Load() || b.starts.Load() != count || !c.activation.stopAutomatic.Load() {
				t.Fatal("previous activation resumed capture after owner stop")
			}
		})
	}
}

func TestUnverifiedIdentityBlocksOwnerCapture(t *testing.T) {
	for _, mode := range []string{"missing", "damaged", "unreadable", "partial", "malformed-record"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			m := Manifest{StateDirectory: dir, DeviceIdentityFile: filepath.Join(dir, "fixture.json"), DeviceCertificate: filepath.Join(dir, "client.pem"), CAFile: filepath.Join(dir, "root.pem"), ControlPlaneURL: "https://127.0.0.1:1"}
			bad := func(path string) {
				t.Helper()
				if err := os.WriteFile(path, []byte("invalid fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if mode != "missing" {
				bad(m.DeviceIdentityFile)
			}
			if mode != "missing" && mode != "partial" {
				bad(m.DeviceCertificate)
			}
			if mode == "unreadable" {
				if err := os.Mkdir(pendingActivationFile(m), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "malformed-record" {
				bad(activationFile(m))
			}
			c := New(context.Background())
			defer c.Close()
			b := &activationCaptureFixture{}
			c.Backend = b
			managed := c.ConfigureActivation(m)
			if _, err := c.HandleOwnerIPC(context.Background(), "optimize", []byte(`{"enabled":true}`)); err == nil || err.Error() != "ACTIVATION_REQUIRED" || !managed || c.Snapshot().CapturePermitted || b.starts.Load() != 0 {
				t.Error("unverified installation admitted")
			}
			if _, err := c.HandleOwnerIPC(context.Background(), "optimize", []byte(`{"enabled":false}`)); err != nil {
				t.Error("stop must remain available", err)
			}
			if mode == "missing" {
				if _, err := os.Stat(m.DeviceIdentityFile); !os.IsNotExist(err) {
					t.Error("checking created an identity")
				}
			}
		})
	}
}
