package clientservice

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestDamagedEnrollmentFilesNeverAuthorizeNetworking(t *testing.T) {
	for _, record := range []bool{false, true} {
		d := t.TempDir()
		m := Manifest{StateDirectory: d, DeviceIdentityFile: filepath.Join(d, "identity.json"), DeviceCertificate: filepath.Join(d, "device.pem"), ControlPlaneURL: "https://127.0.0.1:1", CAFile: filepath.Join(d, "ca.pem")}
		files := []string{m.DeviceIdentityFile, m.DeviceCertificate}
		if record {
			files = append(files, activationFile(m))
		}
		for _, f := range files {
			if err := os.WriteFile(f, []byte("not a credential"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		c := New(context.Background())
		b := &activationCaptureFixture{}
		c.Backend = b
		c.BrowserOwnerSID = "owner"
		if err := c.SetCustomPath(filepath.Join(d, "profiles.json")); err != nil {
			t.Fatal(err)
		}
		if !c.ConfigureActivation(m) || c.activationStatus().CapturePermitted || c.activationStatus().HasIdentity {
			t.Fatal("corrupt files admitted as legacy credentials")
		}
		if _, err := c.Handle(context.Background(), "optimize", []byte(`{"enabled":true}`)); err == nil || err.Error() != "ACTIVATION_REQUIRED" {
			t.Fatal("unguarded start", err)
		}
		c.RetrySilentBrowserPolicies()
		if b.starts.Load() != 0 || c.browser.authority.server != nil || c.Snapshot().Optimizing {
			t.Fatal("activation procedure touched routing")
		}
		c.Close()
	}
}
func TestShutdownBlocksLateAutomaticStarts(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	b := &activationCaptureFixture{}
	c.Backend = b
	c.PrepareShutdown()
	c.activation.networkBlocked.Store(false)
	started := false
	_ = c.startActivatedCapture(true, &started)
	if started || b.starts.Load() != 0 || c.activationNetworkAllowed() {
		t.Fatal("activation after stop")
	}
	if _, err := c.Handle(context.Background(), "optimize", []byte(`{"enabled":true}`)); err == nil {
		t.Fatal("late start admitted")
	}
	if s := InactiveSnapshot("OFF"); s.Connected || s.CaptureActive || s.Optimizing || s.RelayConnected || s.CapturePermitted || s.Version == "" || s.Lifecycle != "OFF" {
		t.Fatalf("bad idle state %+v", s)
	}
}

func TestWorkersWaitForActivationAndRespectRevocation(t *testing.T) {
	for _, mode := range []string{"enroll", "late", "revoked", "revoked-during-check", "shutdown", "paused"} {
		t.Run(mode, func(t *testing.T) {
			c, b, _ := safeFixture(t, true)
			b.ready.Store(false)
			c.enabled = false
			c.activation.networkBlocked.Store(true)
			c.activation.revision = 7
			var checks atomic.Int32
			c.antiCheat.list = func() ([]string, error) {
				checks.Add(1)
				if mode == "revoked-during-check" {
					c.activation.mu.Lock()
					c.activation.revoked = true
					c.activation.networkBlocked.Store(true)
					c.activation.mu.Unlock()
				}
				return nil, nil
			}
			c.Start()
			if checks.Load() != 0 || c.network.Load() != nil {
				t.Fatal("workers active before enrollment")
			}
			if err := c.startCapture(c.Classify, true); err == nil || b.starts.Load() != 0 {
				t.Fatal("preactivation capture")
			}
			switch mode {
			case "late":
				c.activation.revision++
			case "revoked":
				c.activation.revoked = true
			case "shutdown":
				c.PrepareShutdown()
			case "paused":
				c.activation.paused = true
			}
			err := c.acceptActivation(7)
			c.Start()
			if mode == "enroll" {
				if err != nil || !c.activationNetworkAllowed() || checks.Load() != 1 || b.starts.Load() != 0 {
					t.Fatal("worker startup", err, checks.Load(), b.starts.Load())
				}
				return
			}
			if err == nil || c.activationNetworkAllowed() || b.starts.Load() != 0 || mode != "revoked-during-check" && checks.Load() != 0 {
				t.Fatal("stale, revoked or stopped activation enabled", err, checks.Load())
			}
		})
	}
}

func TestUnreadablePendingEnrollmentIsNotLegacy(t *testing.T) {
	dir := t.TempDir()
	m := Manifest{StateDirectory: dir, ControlPlaneURL: "https://127.0.0.1:1", DeviceIdentityFile: filepath.Join(dir, "identity.json"), DeviceCertificate: filepath.Join(dir, "device.pem"), CAFile: filepath.Join(dir, "ca.pem")}
	if err := os.Mkdir(pendingActivationFile(m), 0700); err != nil {
		t.Fatal(err)
	}
	c := New(context.Background())
	defer c.Close()
	if !c.ConfigureActivation(m) {
		t.Fatal("unreadable pending record promoted to legacy")
	}
	if s := c.activationStatus(); s.State != "ACTIVATION_ERROR" || s.Error != "ACTIVATION_STORAGE_FAILED" || s.CapturePermitted {
		t.Fatalf("incorrect activation diagnostics: %+v", s)
	}
}
