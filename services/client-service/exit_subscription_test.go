package clientservice

import (
	"context"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/controlclient"
)

func TestSubscriptionExpiryDrainsAlreadyAdmittedMutation(t *testing.T) {
	c, b := subscriptionController(t)
	// Simulate an IPC mutation past its permission check but not yet
	// published. Expiry closes new admission before waiting for this lock.
	c.activationMu.Lock()
	if !c.activationNetworkAllowed() {
		c.activationMu.Unlock()
		t.Fatal("setup")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.applySubscription(controlclient.SubscriptionStatus{Managed: true, Enforced: true}, time.Now())
	}()
	deadline := time.Now().Add(2 * time.Second)
	for c.activationNetworkAllowed() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	blocked := !c.activationNetworkAllowed()
	c.mu.Lock()
	c.enabled = true
	c.mu.Unlock()
	b.active.Store(true)
	c.Measurements.Active.Store(true)
	c.activationMu.Unlock()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("expiry stuck")
	}
	c.mu.Lock()
	enabled := c.enabled
	c.mu.Unlock()
	if !blocked || enabled || b.active.Load() || c.Measurements.Active.Load() || c.activationNetworkAllowed() {
		t.Fatal("expiry missed in-flight capture")
	}
}

type staleSubscriptionReply struct{ stop context.CancelFunc }

func (s staleSubscriptionReply) SubscriptionStatus(context.Context) (controlclient.SubscriptionStatus, error) {
	s.stop()
	return controlclient.SubscriptionStatus{Managed: true, Enforced: true, Active: true}, nil
}

func TestSubscriptionCancelledWorkerCannotResume(t *testing.T) {
	c, b := subscriptionController(t)
	if _, err := c.Handle(c.ctx, "optimize", []byte(`{"enabled":true}`)); err != nil {
		t.Fatal(err)
	}
	c.applySubscription(controlclient.SubscriptionStatus{Managed: true, Enforced: true}, time.Now())
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	c.runSubscription(ctx, staleSubscriptionReply{cancel})
	if c.subscriptionStatus().State != "EXPIRED" || b.active.Load() || c.activationNetworkAllowed() {
		t.Fatal("obsolete response resumed capture")
	}
}
