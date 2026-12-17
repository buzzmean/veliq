package clientservice

import (
	"context"
	"errors"
	"time"

	"github.com/buzzmean/veliq/core/enrollment"
	wp "github.com/buzzmean/veliq/platform/windows"
)

// New/unconfigured controllers and valid legacy installations retain their
// established behavior. Code-managed boot must validate binding/authentication
// before any WinDivert handle or browser policy is activated.
// An ended subscription blocks the same way until the next successful payment.
func (c *Controller) activationNetworkAllowed() bool {
	return !c.shuttingDown.Load() && !c.emergencyStopped.Load() && !c.activation.networkBlocked.Load() && !c.subscription.suspended.Load()
}
func (c *Controller) activationHardware(ctx context.Context, salt []byte) (string, error) {
	c.activation.mu.Lock()
	hardware := c.activation.hardware
	c.activation.mu.Unlock()
	if hardware == nil {
		hardware = wp.EnrollmentHardware
	}
	h, err := hardware(ctx)
	hash, report, hashErr := enrollment.HardwareHashDiagnostics(h, salt)
	if err != nil {
		hash = ""
		report = enrollment.HardwareDiagnostics{UUID: "NOT_QUERIED", BoardSerial: "NOT_QUERIED", MAC: "NOT_QUERIED", Reason: "HARDWARE_METADATA_QUERY_FAILED"}
		hashErr = errors.New("HARDWARE_ID_UNAVAILABLE")
	}
	c.activation.mu.Lock()
	c.activation.diagnostics = report
	c.activation.mu.Unlock()
	return hash, hashErr
}
func activationNetworkMutation(method string) bool {
	switch method {
	case "browser.native.enable", "browser.prepare", "browser.start", "browser.confirm", "browser.silent.apply", "browser.silent.guard", "edge.prepare", "edge.confirm", "edge.policy", "edge.silent.apply":
		return true
	}
	return false
}

// A queued worker can reach Handle after an owner has pressed Stop. Carry
// the observed generation all the way to the serialized mutation boundary.
// This context key is private to the service, never accepted over IPC.
type automaticCaptureRequest struct{}

var errAutomaticCaptureCancelled = errors.New("AUTOMATIC_CAPTURE_CANCELLED")

func (c *Controller) requestAutomaticCapture(epoch uint64) error {
	ctx := context.WithValue(c.ctx, automaticCaptureRequest{}, epoch)
	_, err := c.Handle(ctx, "optimize", []byte(`{"enabled":true}`))
	return err
}

func (c *Controller) StartAutomaticCapture() error {
	var started bool
	return c.startActivatedCapture(true, &started)
}

// Starting workers is not readiness. A transient capture failure must remain
// pending, with a bounded retry, without asking the user to reactivate/restart.
func (c *Controller) startActivatedCapture(connected bool, started *bool) error {
	epoch := c.activation.stopEpoch.Load()
	c.mu.Lock()
	automatic := c.settings.Automatic
	c.mu.Unlock()
	if *started || !automatic || !connected || c.activation.stopAutomatic.Load() || c.ctx.Err() != nil {
		return nil
	}
	err := c.requestAutomaticCapture(epoch)
	if errors.Is(err, errAutomaticCaptureCancelled) {
		return nil
	}
	if err == nil {
		*started = true
	}
	return err
}

// An existing control-plane poller is not authorization. In particular a
// signed revocation may arrive from its initial configuration or during an
// enrollment attempt. Serialize admission with that revocation and reject
// a late result if another code is already being processed.
func (c *Controller) acceptActivation(revision uint64) error {
	validate := func() error {
		if c.activation.revoked {
			return errors.New("ACTIVATION_REVOKED")
		}
		if c.activation.revision != revision || c.activation.paused || c.ctx.Err() != nil ||
			c.shuttingDown.Load() || c.emergencyStopped.Load() {
			return errors.New("ACTIVATION_CHANGED")
		}
		return nil
	}
	c.activation.mu.Lock()
	err := validate()
	blocked := c.activation.networkBlocked.Load()
	c.activation.mu.Unlock()
	if err != nil || !blocked {
		return err
	}
	// Inspect active games before making network IPC available. This may
	// take time and must never hold the enrollment lock.
	c.workersOnce.Do(c.startWorkers)
	c.activation.mu.Lock()
	err = validate()
	restore := err == nil && c.activation.networkBlocked.Swap(false)
	c.activation.mu.Unlock()
	if restore {
		_ = c.RestoreBrowserTransport()
	}
	return err
}

// Called with activationMu held, after the admission gate was closed.
func (c *Controller) detachApplicationTransports() error {
	err := errors.Join(c.publishBrowserGuard(false), c.releaseBrowserAuthority(), c.cleanupBrowserPoliciesForMutation(),
		c.continuity.set(c.ctx, false), c.warzone.set(c.ctx, false))
	c.stopBrowserProxyListeners()
	return err
}

// The certificate can be replaced while it is being read. Only an already
// admitted device gets one local recheck. Initial login and explicit signed
// revocation never wait for this retry.
func (c *Controller) checkActiveIdentity(verify func() bool) bool {
	if verify() {
		return true
	}
	if !c.activationNetworkAllowed() {
		return false
	}
	select {
	case <-c.ctx.Done():
		return false
	case <-time.After(150 * time.Millisecond):
		return verify()
	}
}

// A missing or no longer valid local identity revokes network admission even
// after a successful boot. A control-plane timeout is not such evidence.
// Only the activation loop performs this transition, never a remote worker.
func (c *Controller) withdrawInvalidIdentity(rev uint64) bool {
	c.activation.mu.Lock()
	if rev != c.activation.revision || c.ctx.Err() != nil || c.shuttingDown.Load() || c.activation.paused || c.activation.networkBlocked.Swap(true) {
		c.activation.mu.Unlock()
		return false
	}
	c.activation.mu.Unlock()
	c.remoteMu.Lock()
	ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
	remoteErr := c.stopRemoteLocked(ctx)
	cancel()
	c.remoteMu.Unlock()
	err := errors.Join(remoteErr, c.stopUnlicensedRouting())
	if err != nil {
		c.ObserveDiagnosticError("ACTIVATION_CLEANUP", err)
	}
	return true
}

// Also used by signed revocation. Keep the saved code and user settings
// intact while removing routes, listeners and only our owned system state.
func (c *Controller) stopUnlicensedRouting() error {
	c.activationMu.Lock()
	defer c.activationMu.Unlock()
	if !c.activation.networkBlocked.Load() {
		return nil
	}
	c.mu.Lock()
	c.enabled = false
	c.mu.Unlock()
	c.Measurements.Active.Store(false)
	err := c.detachApplicationTransports()
	if c.Backend != nil {
		err = errors.Join(err, c.stopCapture())
	}
	return err
}
