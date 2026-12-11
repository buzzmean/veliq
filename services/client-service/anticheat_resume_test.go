package clientservice

import (
	"context"
	"errors"
	"testing"
	"time"

	wp "github.com/buzzmean/veliq/platform/windows"
)

type retryCaptureBackend struct {
	*safeModeBackend
	failures int
}

func (b *retryCaptureBackend) Start(ctx context.Context, classify wp.Classifier) error {
	if b.failures > 0 {
		b.failures--
		return errors.New("temporary capture startup failure")
	}
	return b.safeModeBackend.Start(ctx, classify)
}

func TestAntiCheatRecoveryAfterFailedResume(t *testing.T) {
	for _, mode := range []string{"explicit", "automatic", "failed-explicit", "off"} {
		t.Run(mode, func(t *testing.T) {
			c, b, _ := safeFixture(t, true)
			backend := &retryCaptureBackend{b, 1}
			c.Backend = backend
			a := c.antiCheat
			now := time.Now()
			tick := func(sec int, names ...string) {
				a.observe(c, now.Add(time.Duration(sec)*time.Second), names, nil)
				waitAntiCheatStop(t, a)
			}
			tick(0, "cod.exe")
			tick(1)
			tick(7)
			if a.view.Load().Error != "CAPTURE_RESTORE_FAILED" || b.ready.Load() {
				t.Fatal("missing initial failure")
			}
			switch mode {
			case "explicit":
				if err := c.startCapture(c.Classify, true); err != nil {
					t.Fatal(err)
				}
			case "failed-explicit":
				backend.failures = 1
				if c.startCapture(c.Classify, true) == nil {
					t.Fatal("expected second failure")
				}
			case "off":
				if err := c.stopCapture(); err != nil {
					t.Fatal(err)
				}
			}
			stops := b.stops.Load()
			for _, sec := range []int{9, 11, 13} {
				tick(sec)
				if b.ready.Load() != (mode != "off") || b.stops.Load() != stops {
					t.Fatalf("tick %d ready=%v stops=%d expected %d", sec, b.ready.Load(), b.stops.Load(), stops)
				}
			}
		})
	}
}
