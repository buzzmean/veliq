package clientservice

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/controlclient"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/profiles"
	"github.com/buzzmean/veliq/core/security"
)

func TestPilotAutoOrdinaryConnectSelectsFIOnlyAfterDirectFailure(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	c.clubMode.Store(true)
	var requests, direct atomic.Int64
	var healthy, anotherOwner, explicitPolicy, stillCurrent atomic.Bool
	stillCurrent.Store(true)
	_, device, _ := ed25519.GenerateKey(rand.Reader)
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/api/v1/fleet/pilot/ticket" {
			t.Error("not an isolated grant request")
		}
		http.Error(w, "fixture denial", http.StatusForbidden)
	}))
	defer cp.Close()
	r := &pilotRuntime{ctx: c.ctx, cp: &controlclient.Client{BaseURL: cp.URL, HTTP: cp.Client(), DeviceID: "test-device", DeviceKey: device}}
	owner := browserproxy.Owner{PID: 1, Birth: 2, Exe: "chrome.exe", Profile: "test-profile"}
	scope := security.PilotScope{Device: "test-device", DeviceKey: strings.Repeat("a", 64),
		Node: "fixture-fi", Address: "127.0.0.1:12345", RelayKey: strings.Repeat("b", 64),
		ServerName: "fixture-fi.invalid", Target: netip.MustParseAddrPort("93.184.216.34:443"),
		Boot: strings.Repeat("c", 32), MaxBytes: 65536, BitsPerSecond: 1000000, FlowMilliseconds: 3000}
	raw, _ := json.Marshal(pilotAutoRequest{GrantID: strings.Repeat("d", 32), Scope: scope, Origin: "fi-test.example.org", Owner: owner})
	if _, err := c.HandleOwnerIPC(c.ctx, "pilot.arm_auto", raw); err == nil {
		t.Fatal("disabled arm accepted")
	}
	c.isolatedPilot.Store(r)
	if _, err := c.HandleOwnerIPC(c.ctx, "pilot.arm_auto", raw); err != nil {
		t.Fatal(err)
	}
	dst := scope.Target
	cur := profilesResult{profile: profiles.Profile{ID: owner.Profile, Mode: profiles.Auto, Executables: []string{"chrome.exe"}}, network: "fixture", enabled: true}
	diagnostics := make(chan browserproxy.Record, 8)
	s, err := browserproxy.Listen(c.ctx, browserproxy.Config{
		Authorize: func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) {
			id := owner
			if anotherOwner.Load() {
				id.Birth++
			}
			return id, nil
		},
		Plan: func(_ context.Context, q browserproxy.Request) (browserproxy.Plan, error) {
			policy := flowpolicy.Result{Action: flowpolicy.Direct, Source: "browser_domain"}
			if explicitPolicy.Load() {
				policy.Source, policy.RuleID = "rule", "operator"
			}
			return browserproxy.Plan{Enabled: true, Network: cur.network, Destination: dst,
				DirectCandidates: []netip.AddrPort{dst}, RelayCandidates: []netip.AddrPort{dst}, Probe: "ORDINARY_DIRECT_FIRST",
				Policy: policy}, nil
		},
		OpenPlan: func(ctx context.Context, q browserproxy.Request, plan browserproxy.Plan) (net.Conn, browserproxy.Plan, error) {
			ctx = context.WithValue(ctx, pilotAutoRecheckKey{}, stillCurrent.Load)
			return c.openBrowserPlan(ctx, cur, q, plan, func(_ context.Context, _ browserproxy.Request, actual browserproxy.Plan) (net.Conn, error) {
				if actual.Policy.Action == flowpolicy.Direct {
					direct.Add(1)
				}
				if healthy.Load() {
					a, b := net.Pipe()
					_ = b.Close()
					return a, nil
				}
				return nil, syscall.ECONNREFUSED
			})
		},
		OnDiagnostic: func(r browserproxy.Record) { diagnostics <- r },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	probe := func(host, expected string) browserproxy.Record {
		t.Helper()
		conn, err := net.DialTimeout("tcp", s.Address(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		fmt.Fprintf(conn, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
		status, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil || !strings.Contains(status, expected) {
			t.Fatal(status, err)
		}
		_ = conn.Close()
		select {
		case report := <-diagnostics:
			return report
		case <-time.After(4 * time.Second):
			t.Fatal("missing CONNECT evidence")
		}
		return browserproxy.Record{}
	}
	if v := probe("unrelated.example.org", "502"); v.Plan.Policy.Source == "isolated_pilot_auto" || requests.Load() != 0 {
		t.Fatal("unrelated domain entered pilot")
	}
	anotherOwner.Store(true)
	if v := probe("fi-test.example.org", "502"); v.Plan.Policy.Source == "isolated_pilot_auto" || requests.Load() != 0 {
		t.Fatal("different owner entered pilot")
	}
	anotherOwner.Store(false)
	explicitPolicy.Store(true)
	if v := probe("fi-test.example.org", "502"); v.Plan.Policy.Source != "rule" || requests.Load() != 0 {
		t.Fatal("explicit rule did not retain priority")
	}
	explicitPolicy.Store(false)
	healthy.Store(true)
	if v := probe("fi-test.example.org", "200"); v.Plan.Policy.Source == "isolated_pilot_auto" || requests.Load() != 0 {
		t.Fatal("healthy DIRECT was displaced")
	}
	healthy.Store(false)
	stillCurrent.Store(false)
	if v := probe("fi-test.example.org", "502"); v.Plan.Policy.Source == "isolated_pilot_auto" || requests.Load() != 0 {
		t.Fatal("changed owner policy reached issuer")
	}
	stillCurrent.Store(true)
	before := direct.Load()
	if v := probe("fi-test.example.org", "502"); v.Plan.Policy.Source != "isolated_pilot_auto" || v.Plan.Policy.RelayID != "fixture-fi" || direct.Load() != before+1 || requests.Load() != 1 {
		t.Fatal("expected DIRECT then one isolated FI attempt", v.Plan, direct.Load(), requests.Load())
	}
	if v := probe("fi-test.example.org", "502"); v.Plan.Policy.Source == "isolated_pilot_auto" || requests.Load() != 1 || direct.Load() != before+1 {
		t.Fatal("duplicate tunnel was attempted")
	}
	if _, err := c.HandleOwnerIPC(c.ctx, "pilot.disarm_auto", nil); err != nil {
		t.Fatal(err)
	}
	if v := probe("fi-test.example.org", "502"); v.Plan.Policy.Source == "isolated_pilot_auto" || requests.Load() != 1 || c.fleet.budget.Enabled() {
		t.Fatal("disarm did not restore ordinary policy")
	}
}
