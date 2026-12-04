package clientservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"github.com/buzzmean/veliq/core/controlclient"
	"github.com/buzzmean/veliq/core/security"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPilotIPCDefaultOffManagedStatusAndNoMutation(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	c.clubMode.Store(true)
	out, e := c.HandleOwnerIPC(context.Background(), "pilot.status", nil)
	if e != nil {
		t.Fatal(e)
	}
	if out.(controlclient.PilotReport).Code != "disabled" {
		t.Fatal("not default off")
	}
	if _, e = c.HandleOwnerIPC(context.Background(), "pilot.start", json.RawMessage(`{}`)); e == nil {
		t.Fatal("club pilot start bypassed disabled gate")
	}
}

func TestPilotManagedJobUsesDispatcherAndReportsStage(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	c.clubMode.Store(true)
	var requests atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/api/v1/fleet/pilot/ticket" {
			t.Error("unexpected probe RPC")
		}
		http.Error(w, "PILOT_DENIED", 403)
	}))
	defer s.Close()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	cp := &controlclient.Client{BaseURL: s.URL, DeviceID: "synthetic-pc7", DeviceKey: key}
	c.isolatedPilot.Store(&pilotRuntime{ctx: c.ctx, cp: cp, status: controlclient.PilotReport{Stage: "client", Code: "ready"}})
	scope := security.PilotScope{Device: cp.DeviceID, DeviceKey: strings.Repeat("a", 64), Node: "fixture-fi", Address: "127.0.0.1:12345", RelayKey: strings.Repeat("b", 64), ServerName: "fixture-fi.invalid", Target: netip.MustParseAddrPort("127.0.0.1:23456"), Boot: strings.Repeat("c", 32), MaxBytes: 65536, BitsPerSecond: 1000000, FlowMilliseconds: 3000}
	before, _ := json.Marshal(c.Profiles.List())
	request, _ := json.Marshal(map[string]any{"grant_id": strings.Repeat("d", 32), "scope": scope, "origin_name": "fixture-origin.invalid"})
	if _, e := c.HandleOwnerIPC(context.Background(), "pilot.start", request); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(time.Second)
	var status controlclient.PilotReport
	for time.Now().Before(deadline) {
		out, e := c.HandleOwnerIPC(context.Background(), "pilot.status", nil)
		if e != nil {
			t.Fatal(e)
		}
		status = out.(controlclient.PilotReport)
		if status.Stage == "issuer" && status.Code == "denied_or_unavailable" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if status.Stage != "issuer" || status.Code != "denied_or_unavailable" || requests.Load() != 1 {
		t.Fatal("stage/one-shot dispatcher missing")
	}
	after, _ := json.Marshal(c.Profiles.List())
	if !bytes.Equal(before, after) || c.fleet.budget.Enabled() {
		t.Fatal("probe mutated profiles or enabled ordinary fleet")
	}
}
