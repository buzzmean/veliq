package clientservice

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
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

func TestValidLegacyIdentitySurvivesUnavailableControl(t *testing.T) {
	m := activationLossIdentity(t)
	failures := make(chan struct{}, 4)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		t.Fatal(err)
	}
	if _, err := c.handleActivation("activation.set", []byte(`{"code":"`+code+`"}`)); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(5 * time.Second)
	for {
		a := c.activationStatus()
		if a.State == "ACTIVATION_ERROR" {
			if !a.CapturePermitted || !a.HasIdentity || !b.active.Load() || !validActivationIdentity(m) {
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
