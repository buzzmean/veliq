package clientservice

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	wp "github.com/buzzmean/veliq/platform/windows"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/clubhealth"
	"github.com/buzzmean/veliq/core/flowpolicy"
)

func TestProxyFilterAcrossApplications(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 7, 35, 48, 0, time.UTC)
	f := newSmartClientFilter(t0, -1)
	e := clubhealth.Diagnostic{Component: "OWNER_PROXY", Observer: "PROXY_EXCHANGE", State: "observed", Code: "ORIGIN_PLAN_FAILED", App: "first.exe", At: t0}
	if !f.allow(e, t0) {
		t.Fatal("first event")
	}
	f.recent[e.Component+":"+e.Code] = t0
	e.App = "second.exe"
	e.At = t0.Add(41 * time.Minute)
	if f.allow(e, e.At) {
		t.Fatal("hourly filter did not group across applications")
	}
	if !f.allow(e, t0.Add(time.Hour)) {
		t.Fatal("expired window")
	}
	e.Code = "DNS_NOT_FOUND"
	if !f.allow(e, e.At) {
		t.Fatal("unrelated code suppressed")
	}
}

func TestProxyLocalEvidence(t *testing.T) {
	c, _, _ := safeFixture(t, true)
	d := new(persistentDiagnostics)
	d.status.Store(&diagnosticStatus{Storage: "OK"})
	c.diagnostics.Store(d)
	defer c.diagnostics.Store(nil)
	read := func() string {
		v, err := c.HandleOwnerIPC(context.Background(), "diagnostics.status", nil)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if strings.Contains(read(), "proxy_failures") {
		t.Fatal("nonempty on start")
	}
	r := browserproxy.Record{Result: "ORIGIN_PLAN_FAILED", Domain: "private.invalid", Owner: browserproxy.Owner{PID: 7, Birth: 9, Exe: "codex.exe"}}
	r.Plan.Policy.Action = flowpolicy.Block
	r.Plan.Policy.Source = "anticheat_safe_mode"
	r.Plan.Policy.Reason = "private.invalid"
	for range 11 {
		c.observeProxyDiagnostic(r)
	}
	if got := read(); !strings.Contains(got, `"chat.other":11`) || strings.Contains(got, "private.invalid") {
		t.Fatal("unbounded compatibility reason or missing aggregate")
	}
	events := d.takeRepeats()
	if len(events) != 1 || events[0].Occurrences != 11 {
		t.Fatal("repeat accounting")
	}
	r.Owner.Exe = "steam.exe"
	r.Plan.Probe = "ORIGIN_DNS_FAILED"
	r.ErrorOperation = "PLAN"
	c.observeProxyDiagnostic(r)
	r.Owner.Exe = "private.exe"
	r.Result = "UPSTREAM_OPEN_FAILED"
	r.ErrorOperation = "OPEN"
	r.ErrorCode = "DNS_NOT_FOUND"
	c.observeProxyDiagnostic(r)
	r.Owner.Birth = 0
	r.Owner.Exe = "cod.exe"
	c.observeProxyDiagnostic(r)
	d.resetRepeats()
	got := read()
	for _, s := range []string{`"chat.compat_block":11`, `"launcher.plan_dns":1`, `"other.open_dns":1`, `"unknown.open_dns":1`} {
		if !strings.Contains(got, s) {
			t.Fatalf("missing %s in %s", s, got)
		}
	}
	if strings.Contains(got, "private") || strings.Contains(got, ".exe") {
		t.Fatal("identifier exposed")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				c.observeProxyDiagnostic(r)
			}
		}()
	}
	for range 10 {
		read()
	}
	wg.Wait()
	if !strings.Contains(read(), `"unknown.open_dns":101`) {
		t.Fatal("concurrent loss")
	}
}

func TestProxyEvidenceBeforeJournal(t *testing.T) {
	c, _, _ := safeFixture(t, true)
	d := new(persistentDiagnostics)
	c.diagnostics.Store(d)
	defer c.diagnostics.Store(nil)
	c.antiCheat.observe(c, time.Now(), []string{"bootstrapper.exe"}, nil)
	waitAntiCheatStop(t, c.antiCheat)
	// Deliberately supply an incompatible protected decision, not a real profile.
	decision := c.safeCaptureDecision(wp.ProcessIdentity{Path: "fixture.exe"}, wp.Decision{BlockOnFailure: true, Deferred: true})
	if !decision.Block {
		t.Fatal("expected fail-closed")
	}
	server, err := browserproxy.Listen(c.ctx, browserproxy.Config{
		Authorize: func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) {
			return browserproxy.Owner{PID: 7, Birth: 9, Exe: "fixture.exe", Profile: "fixture"}, nil
		},
		Plan: func(context.Context, browserproxy.Request) (browserproxy.Plan, error) {
			return browserproxy.Plan{Policy: decision.Policy}, nil
		},
		Open: func(context.Context, browserproxy.Request, browserproxy.Plan) (net.Conn, error) {
			t.Error("unexpected outbound open")
			return nil, fmt.Errorf("unexpected open")
		},
		OnDiagnostic: c.observeProxyDiagnostic,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	for range 11 {
		conn, err := net.DialTimeout("tcp", server.Address(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		fmt.Fprint(conn, "CONNECT fixture.invalid:443 HTTP/1.1\r\nHost: fixture.invalid:443\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 502 {
			t.Fatal(resp.StatusCode)
		}
	}
	if d.proxyFailures.snapshot()["other.compat_block"] != 11 || server.Snapshot().Failures["ORIGIN_POLICY_BLOCK"] != 11 {
		t.Fatal("missing failure evidence")
	}
}
