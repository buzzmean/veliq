package clientservice

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOwnerServiceStopUsesOnlyHostControlAndPreservesClubBoundary(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	if _, err := c.HandleOwnerIPC(context.Background(), "service.stop", []byte(`{}`)); err == nil || err.Error() != "SERVICE_STOP_UNAVAILABLE" {
		t.Fatal(err)
	}
	calls := 0
	c.SetOwnerServiceStop(func() error { calls++; return nil })
	if _, err := c.HandleOwnerIPC(context.Background(), "service.stop", []byte(`{"service":"other"}`)); err == nil || calls != 0 {
		t.Fatal("payload selected a service", err, calls)
	}
	result, err := c.HandleOwnerIPC(context.Background(), "service.stop", []byte(`{}`))
	if err != nil || !result.(map[string]bool)["accepted"] || calls != 1 {
		t.Fatal(result, err, calls)
	}
	c.clubMode.Store(true)
	if _, err := c.HandleOwnerIPC(context.Background(), "service.stop", nil); err == nil || err.Error() != "CLUB_ADMIN_MANAGED" || calls != 1 {
		t.Fatal("club owner bypassed emergency auth", err, calls)
	}
	if _, err := c.Handle(context.Background(), "service.stop", nil); err == nil || calls != 1 {
		t.Fatal("internal dispatch lost club boundary", err, calls)
	}
}
func TestOwnerServiceStopFailureCannotClaimAcceptance(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	c.SetOwnerServiceStop(func() error { return errors.New("native failure") })
	result, err := c.HandleOwnerIPC(context.Background(), "service.stop", nil)
	if result != nil || err == nil || err.Error() != "SERVICE_STOP_REQUEST_FAILED" {
		t.Fatal(result, err)
	}
	if c.activation.stopAutomatic.Load() {
		t.Fatal("failed SCM stop disabled later activation")
	}
}

func TestOwnerServiceStopCannotAcknowledgeUnrestoredPolicy(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	c.customPath = filepath.Join(t.TempDir(), "profiles.json")
	c.BrowserOwnerSID = "S-1-5-21-1-2-3-1001"
	if err := os.WriteFile(filepath.Join(filepath.Dir(c.customPath), "browser-transport.json"), []byte(`broken journal`), 0600); err != nil {
		t.Fatal(err)
	}
	called := false
	c.SetOwnerServiceStop(func() error { called = true; return nil })
	result, err := c.HandleOwnerIPC(context.Background(), "service.stop", nil)
	if result != nil || err == nil || err.Error() != "SERVICE_STOP_POLICY_CLEANUP_FAILED" || called {
		t.Fatal("acknowledged unproven cleanup", result, err, called)
	}
}
