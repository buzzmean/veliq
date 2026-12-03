package controlclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/security"
	"github.com/buzzmean/veliq/core/transport"
)

func TestOpenPilotTCPRejectsScopeAndWrongSignedGrantBeforeDial(t *testing.T) {
	issuerPub, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	devicePub, device, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scope := security.PilotScope{Device: "test-device", DeviceKey: security.Fingerprint(devicePub),
		Node: "fixture-fi", Address: "127.0.0.1:12345", RelayKey: strings.Repeat("b", 64),
		ServerName: "fixture-fi.invalid", Target: netip.MustParseAddrPort("127.0.0.1:443"),
		Boot: strings.Repeat("c", 32), MaxBytes: 65536, BitsPerSecond: 1000000, FlowMilliseconds: 3000}
	keys := map[string]ed25519.PublicKey{"fixture": issuerPub}
	wanted := strings.Repeat("d", 32)
	now := time.Now()
	signed, err := security.Sign(security.PilotDomain, "fixture", issuer, security.PilotGrant{
		Schema: 1, ID: strings.Repeat("a", 32), Scope: scope, IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.URL.Path != "/api/v1/fleet/pilot/ticket" {
			t.Error("unexpected request")
		}
		_, _ = w.Write(signed)
	}))
	defer s.Close()
	c := &Client{BaseURL: s.URL, HTTP: s.Client(), DeviceID: scope.Device, DeviceKey: device}
	budget := &transport.FleetBudget{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wrongDevice := scope
	wrongDevice.Device = "another-device"
	for _, tc := range []struct {
		name, id, reason string
		ctx              context.Context
		enabled          bool
		scope            security.PilotScope
	}{
		{"disabled", wanted, "pilot:client:disabled", context.Background(), false, scope},
		{"wrong device", wanted, "pilot:grant:invalid_scope", context.Background(), true, wrongDevice},
		{"malformed ID", strings.Repeat("g", 32), "pilot:grant:invalid_scope", context.Background(), true, scope},
		{"cancelled", wanted, context.Canceled.Error(), ctx, true, scope},
		{"wrong signed ID", wanted, "pilot:grant:invalid_scope", context.Background(), true, scope},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := c.OpenPilotTCP(tc.ctx, tc.enabled, tc.id, tc.scope, keys, nil, budget)
			if conn != nil || err == nil || err.Error() != tc.reason {
				t.Fatalf("unexpected result: conn=%v err=%v", conn, err)
			}
			if got := budget.Snapshot(); got != (transport.FleetOccupancy{}) {
				t.Fatal("invalid grant reserved transport", got)
			}
		})
	}
	if calls.Load() != 1 {
		t.Fatal("disabled or invalid requests reached the issuer", calls.Load())
	}
}

func TestPilotStreamCapsDeadlineAndReleasesOnce(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	var releases atomic.Int64
	closed := errors.New("owner closed")
	s := &pilotStream{Conn: a, deadline: time.Now().Add(40 * time.Millisecond),
		terminate: func() error { releases.Add(1); return closed }}
	defer s.Close()
	if err := s.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	var data [1]byte
	if _, err := s.Read(data[:]); err == nil {
		t.Fatal("caller cleared the flow deadline")
	} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Close(); !errors.Is(err, closed) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if releases.Load() != 1 {
		t.Fatal("session release not exactly-once", releases.Load())
	}
}
