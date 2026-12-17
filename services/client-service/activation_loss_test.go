package clientservice

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/enrollment"
	"github.com/buzzmean/veliq/core/freshpc"
	"github.com/buzzmean/veliq/core/security"
)

// Generate a separate, temporary client identity. No connection to the control
// plane or Windows certificate store is necessary to validate the admission.
func activationLossIdentity(t *testing.T) Manifest {
	t.Helper()
	dir := t.TempDir()
	m := Manifest{StateDirectory: dir, DeviceIdentityFile: filepath.Join(dir, "fixture.json"), DeviceCertificate: filepath.Join(dir, "client.pem"), CAFile: filepath.Join(dir, "root.pem"), ControlPlaneURL: "https://127.0.0.1:1"}
	_, key, err := security.LoadOrCreateIdentity(m.DeviceIdentityFile)
	if err != nil {
		t.Fatal(err)
	}
	_, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	client := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	for _, f := range []struct {
		path string
		cert *x509.Certificate
		pub  any
	}{{m.CAFile, ca, issuer.Public()}, {m.DeviceCertificate, client, key.Public()}} {
		der, err := x509.CreateCertificate(rand.Reader, f.cert, ca, f.pub, issuer)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(f.path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if !validActivationIdentity(m) {
		t.Fatal("invalid fixture")
	}
	return m
}

func TestLossOfActivationStopsAdmittedTraffic(t *testing.T) {
	for _, club := range []bool{false, true} {
		t.Run(map[bool]string{true: "club", false: "personal"}[club], func(t *testing.T) {
			m := activationLossIdentity(t)
			c := New(context.Background())
			defer c.Close()
			c.clubMode.Store(club)
			b := &activationCaptureFixture{}
			c.Backend = b
			if err := c.SetCustomPath(filepath.Join(m.StateDirectory, "profiles.json")); err != nil {
				t.Fatal(err)
			}
			remote, cancel := context.WithCancel(c.ctx)
			defer cancel()
			done := make(chan struct{})
			context.AfterFunc(remote, func() { close(done) })
			c.remoteCancel, c.remoteDone = cancel, done
			c.enabled = true
			b.active.Store(true)
			c.Measurements.Active.Store(true)
			if c.ConfigureActivation(m) || !c.activationNetworkAllowed() {
				t.Fatal("working legacy device rejected")
			}
			if err := os.Remove(m.DeviceCertificate); err != nil {
				t.Fatal(err)
			}
			c.activation.wake <- struct{}{}
			end := time.Now().Add(2 * time.Second)
			for {
				a := c.activationStatus()
				if a.State == "CODE_REQUIRED" {
					c.mu.Lock()
					enabled := c.enabled
					c.mu.Unlock()
					if !a.CapturePermitted && !enabled && !b.active.Load() && !c.Measurements.Active.Load() && remote.Err() != nil {
						break
					}
					if a.CapturePermitted || time.Now().After(end) {
						t.Fatalf("CODE_REQUIRED permitted=%v enabled=%v capture=%v measurements=%v control=%v", a.CapturePermitted, enabled, b.active.Load(), c.Measurements.Active.Load(), remote.Err() == nil)
					}
				}
				if time.Now().After(end) {
					t.Fatalf("activation state %s", a.State)
				}
				time.Sleep(2 * time.Millisecond)
			}
			if _, err := c.Handle(c.ctx, "optimize", []byte(`{"enabled":true}`)); err == nil || err.Error() != "ACTIVATION_REQUIRED" {
				t.Fatal("user routing implicitly resumed", err)
			}
		})
	}
}

// Exercise activation.set all the way through the real protected write.
// Windows must run this case with the same storage rights as the service.
func TestValidLegacyIdentitySurvivesUnavailableControl(t *testing.T) {
	checkUnavailableControl(t, func(c *Controller, code string) {
		if _, err := c.handleActivation("activation.set", []byte(`{"code":"`+code+`"}`)); err != nil {
			var failure activationWriteError
			if errors.As(err, &failure) {
				t.Fatalf("ACTIVATION_STORAGE_FAILED step=%s denied=%t", failure.step, failure.denied)
			}
			t.Fatal(err)
		}
	})
}

// Independently exercise the running worker in an ordinary user session.
// The input is a generated, non-working pending record in the temporary
// fixture. No persistence result or control response is mocked as successful.
func TestLegacyPendingWorkerSurvivesUnavailableControl(t *testing.T) {
	checkUnavailableControl(t, func(c *Controller, code string) {
		id, err := security.NewID()
		if err != nil {
			t.Fatal("fixture id")
		}
		raw, err := json.Marshal(activationRecord{Code: code, RequestID: id, Pending: true})
		if err != nil {
			t.Fatal("fixture data")
		}
		c.activation.mu.Lock()
		defer c.activation.mu.Unlock()
		path := pendingActivationFile(c.activation.manifest)
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal("temporary input")
		}
		if saved, err := readActivation(c.activation.manifest); err != nil || saved.RequestID != id || !saved.Pending {
			t.Fatal("pending input unreadable")
		}
		c.activation.revision++
		c.activation.wake <- struct{}{}
	})
}

func checkUnavailableControl(t *testing.T, queue func(*Controller, string)) {
	t.Helper()
	m := activationLossIdentity(t)
	failures := make(chan struct{}, 4)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/enroll/policy" || r.Method != http.MethodGet {
			t.Error("unexpected control request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case failures <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	m.ControlPlaneURL = server.URL
	m.ControlPlaneCAFile = filepath.Join(m.StateDirectory, "control.pem")
	root := server.Certificate()
	if err := os.WriteFile(m.ControlPlaneCAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	m.ActivationCAFingerprint = freshpc.Fingerprint(root)
	c := New(context.Background())
	defer c.Close()
	b := &activationCaptureFixture{}
	b.active.Store(true)
	c.enabled, c.Backend = true, b
	if c.ConfigureActivation(m) {
		t.Fatal("valid legacy device was not admitted")
	}
	// Both a metadata failure and a failed replacement must keep the previous
	// valid device. No user or production credentials are involved.
	select {
	case <-failures:
	case <-time.After(4 * time.Second):
		t.Fatal("control outage not exercised")
	}
	code, err := enrollment.NewCode()
	if err != nil {
		t.Fatal("fixture code")
	}
	queue(c, code)
	end := time.Now().Add(5 * time.Second)
	for {
		a := c.activationStatus()
		if a.State == "ACTIVATION_ERROR" {
			if a.Error != "ACTIVATION_UNAVAILABLE" || !a.CapturePermitted || !a.HasIdentity || !b.active.Load() || !validActivationIdentity(m) {
				t.Fatal("remote error discarded a valid device")
			}
			break
		}
		if time.Now().After(end) {
			t.Fatal("replacement never reached remote failure", a.State)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(failures) < 1 {
		t.Fatal("no additional failed request")
	}
}

func TestIdentityCheckReadOnlyAndRevisionBound(t *testing.T) {
	m := activationLossIdentity(t)
	if err := os.Remove(m.DeviceIdentityFile); err != nil {
		t.Fatal(err)
	}
	if validActivationIdentity(m) {
		t.Fatal("missing key passed")
	}
	m.TrustFile = filepath.Join(m.StateDirectory, "keys.json")
	if err := os.WriteFile(m.TrustFile, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	c := New(context.Background())
	defer c.Close()
	if c.ConnectRemote(c.ctx, m) == nil {
		t.Fatal("connected without a device identity")
	}
	if _, err := os.Stat(m.DeviceIdentityFile); !os.IsNotExist(err) {
		t.Fatal("verification or control reconnect provisioned a replacement")
	}
	d := &persistentDiagnostics{allowNetwork: c.activationNetworkAllowed}
	reads := 0
	validAfterRotation := func() bool { reads++; return reads == 2 }
	if !c.checkActiveIdentity(validAfterRotation) || reads != 2 {
		t.Fatal("one failed read during certificate rotation discarded valid authorization")
	}
	c.activation.revision = 7
	if c.withdrawInvalidIdentity(6) || !d.networkPermitted() {
		t.Fatal("obsolete result interrupted a new activation")
	}
	if !c.withdrawInvalidIdentity(7) || d.networkPermitted() {
		t.Fatal("diagnostics still allowed while unlicensed")
	}
	if c.withdrawInvalidIdentity(7) {
		t.Fatal("cleanup repeated")
	}
	reads = 0
	if c.checkActiveIdentity(validAfterRotation) || reads != 1 {
		t.Fatal("unauthorized device entered the retry path")
	}
}

// Isolate an unavailable store from a control outage. The service instance,
// device, endpoint and failing path are temporary fixtures.
func TestValidLegacyIdentitySurvivesDeniedReplacementStore(t *testing.T) {
	m := activationLossIdentity(t)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer s.Close()
	m.ControlPlaneURL = s.URL
	root := filepath.Join(m.StateDirectory, "unavailable")
	m.ActivationCodeFile = filepath.Join(root, "pending-fixture.json")
	c := New(context.Background())
	defer c.Close()
	b := &activationCaptureFixture{}
	b.active.Store(true)
	c.enabled, c.Backend = true, b
	if c.ConfigureActivation(m) {
		t.Fatal("valid legacy identity refused")
	}
	if err := os.WriteFile(root, []byte("file in place of directory"), 0600); err != nil {
		t.Fatal("fixture")
	}
	code, err := enrollment.NewCode()
	if err != nil {
		t.Fatal("fixture generation")
	}
	c.activation.mu.Lock()
	before := c.activation.revision
	c.activation.mu.Unlock()
	_, err = c.handleActivation("activation.set", []byte("{\"code\":\""+code+"\"}"))
	if err == nil || err.Error() != "ACTIVATION_STORAGE_FAILED" {
		t.Fatal("unsupported replacement result")
	}
	var failure activationWriteError
	if !errors.As(err, &failure) || failure.step != "directory" {
		t.Fatal("wrong write stage")
	}
	c.activation.mu.Lock()
	defer c.activation.mu.Unlock()
	if c.activation.revision != before || !c.activationNetworkAllowed() ||
		!b.active.Load() || !validActivationIdentity(m) {
		t.Fatal("denied write damaged previous identity or capture")
	}
}

func TestActivationWriteFailuresRedactPath(t *testing.T) {
	err := activationWriteFailure("replace", &os.PathError{Op: "rename", Path: "private-fixture", Err: os.ErrPermission})
	var failure activationWriteError
	if !errors.As(err, &failure) || failure.step != "replace" || !failure.denied || err.Error() != "ACTIVATION_STORAGE_FAILED" || activationSafeError(err) != err.Error() || errors.Unwrap(err) != nil {
		t.Fatal("unredacted file error")
	}
	if err = protectedActivationWrite("relative", nil); !errors.As(err, &failure) || failure.step != "path" || failure.denied {
		t.Fatal("invalid path classification")
	}
}
