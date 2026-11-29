package clientservice

import (
	"context"
	"errors"
)

// SetOwnerServiceStop installs the host's fixed SCM control, not an executable
// or service name supplied by IPC. Configure before publishing the owner pipe.
func (c *Controller) SetOwnerServiceStop(stop func() error) { c.ownerServiceStop = stop }

func (c *Controller) requestOwnerServiceStop(ctx context.Context) (any, error) {
	// Club images retain their independent password-authenticated emergency path.
	if c.clubMode.Load() {
		return nil, errors.New("CLUB_ADMIN_MANAGED")
	}
	if c.ownerServiceStop == nil {
		return nil, errors.New("SERVICE_STOP_UNAVAILABLE")
	}
	// Only the authenticated, owner-authorized stop gets time for the bounded
	// owner-proxy restoration. Unauthenticated frames retain their 5s deadline.
	if err := extendOwnerStopReply(ctx); err != nil {
		return nil, err
	}
	c.activationMu.Lock()
	defer c.activationMu.Unlock()
	// Confirm removal while IPC/listeners can still report a cleanup failure.
	// Never acknowledge a mere enabled=false flag as a complete shutdown.
	if err := c.publishBrowserGuard(false); err != nil {
		return nil, errors.New("SERVICE_STOP_GUARD_CLEANUP_FAILED")
	}
	if err := c.releaseBrowserAuthority(); err != nil {
		return nil, errors.New("SERVICE_STOP_PROXY_CLEANUP_FAILED")
	}
	if err := c.cleanupBrowserPoliciesForMutation(); err != nil {
		return nil, errors.New("SERVICE_STOP_POLICY_CLEANUP_FAILED")
	}
	previous := c.activation.stopAutomatic.Swap(true)
	if err := c.ownerServiceStop(); err != nil {
		c.activation.stopAutomatic.Store(previous)
		return nil, errors.New("SERVICE_STOP_REQUEST_FAILED")
	}
	return map[string]bool{"accepted": true}, nil
}
