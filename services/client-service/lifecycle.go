package clientservice

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

// PrepareShutdown is permanent for this instance. Only an explicit start
// creates another one. This closes the race with a late activation or recovery.
func (c *Controller) PrepareShutdown() {
	c.shuttingDown.Store(true)
	// Interrupt transfers now. Keep the main context for listener and OS cleanup.
	c.stopUpdates()
	c.activation.stopAutomatic.Store(true)
	c.Measurements.Active.Store(false)
}

func InactiveSnapshot(state string) Snapshot {
	return Snapshot{
		Lifecycle: state, Version: currentReleaseVersion(), Build: buildStamp(), ServicePID: uint32(os.Getpid()),
		ConnectionReason: "USER_DISABLED", CaptureBlockedReason: "USER_DISABLED",
		AutoUpdater: silentUpdateStatus{State: "not_started", CurrentVersion: currentReleaseVersion()},
	}
}

// An idle service never initializes the backend, enrollment, control plane,
// updater or listeners. Restore only artifacts recorded by this installation.
func CleanupInactive(m Manifest) error {
	c := New(context.Background())
	defer c.Close()
	c.BrowserOwnerSID = m.OwnerSID
	c.customPath = filepath.Join(m.StateDirectory, "profiles.json")
	return errors.Join(
		recoveryError(recoveryPolicy, c.CleanupOwnedBrowserPolicies()),
		recoveryError(recoveryProxy, c.RestoreOwnerBrowserProxy()),
		recoveryError(recoveryHosts, ResetWarzoneHosts()),
		recoveryError(recoveryHosts, ResetContinuityHosts()),
	)
}

// A retry must check the actual backend even if a previous stop timed out.
// Do not report a successful exit while a capture worker is still draining.
func (c *Controller) VerifyStopped() error {
	if c.Backend != nil {
		if a := c.antiCheat; a != nil {
			a.mu.Lock()
			pending := a.stopping != nil
			a.mu.Unlock()
			if pending {
				return recoveryError(recoveryCapture, errors.New("CAPTURE_STOP_PENDING"))
			}
		}
		if c.Backend.Status().Ready {
			return recoveryError(recoveryCapture, errors.New("CAPTURE_STILL_ACTIVE"))
		}
	}
	return nil
}
