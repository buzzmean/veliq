package clientservice

import (
	"context"
	"errors"
	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/profiles"
	wp "github.com/buzzmean/veliq/platform/windows"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestContinuityManualRelay(t *testing.T) {
	c, b, _ := safeFixture(t, true)
	c.BrowserResolver = proxyAddressResolver(t, [4]byte{192, 0, 2, 43})
	id := wp.ProcessIdentity{PID: 7, CreationTime: 11, Path: "C:/fixture/meeting.exe"}
	p := profiles.Profile{ID: "custom-meeting", Name: "Meeting", Mode: profiles.Manual, Executables: []string{id.Path}, RelayID: "VPS-01", Fallback: flowpolicy.FailOpen, Custom: true}
	if e := c.Profiles.Upsert(p); e != nil {
		t.Fatal(e)
	}
	q := browserproxy.Request{Ingress: "PAC_CONNECT", Owner: browserproxy.Owner{PID: 7, Birth: 11, Exe: id.Path, Profile: p.ID}, Source: netip.MustParseAddrPort("127.0.0.1:50123"), Port: 443, Secure: true, Host: "meeting.example.org"}
	plan := func() flowpolicy.Result {
		r, e := c.authorityPlanForOwner(context.Background(), id, q)
		if e != nil {
			t.Fatal(e)
		}
		return r.Policy
	}
	before := plan()
	if before.RelayID != p.RelayID {
		t.Fatal("baseline", before)
	}
	c.antiCheat.observe(c, time.Now(), []string{"bootstrapper.exe"}, nil)
	waitAntiCheatStop(t, c.antiCheat)
	if b.ready.Load() {
		t.Fatal("capture not paused")
	}
	if after := plan(); after != before {
		t.Fatal("changed", before, after)
	}
	q.Owner.Birth++
	if plan().RelayID != "" {
		t.Fatal("borrowed relay after identity change")
	}
	q.Owner.Birth--
	q.OriginAmbiguous = true
	if plan().RelayID != "" {
		t.Fatal("ambiguous request must not inherit relay")
	}
	q.OriginAmbiguous = false
	p.Rules = []flowpolicy.Rule{{ID: "required", Protocol: "tcp", Domains: []string{q.Host}, Action: flowpolicy.RelayRequired, RelayID: p.RelayID, Fallback: flowpolicy.Required}}
	if e := c.Profiles.Upsert(p); e != nil {
		t.Fatal(e)
	}
	if policy := plan(); policy.Action != flowpolicy.RelayRequired || policy.RelayID != p.RelayID {
		t.Fatal("domain relay lost", policy)
	}
	p.Rules = []flowpolicy.Rule{{ID: "deny", Protocol: "tcp", Domains: []string{q.Host}, Action: flowpolicy.Block}}
	if e := c.Profiles.Upsert(p); e != nil {
		t.Fatal(e)
	}
	if policy := plan(); policy.Action != flowpolicy.Block {
		t.Fatal("domain deny lost", policy)
	}
}

func TestContinuityLocalTrialPaused(t *testing.T) {
	c, cur, q, p := youtubeFixture(t)
	c.antiCheat = newAntiCheat(Manifest{AntiCheatSafeModeV1: true})
	c.antiCheat.publish(AntiCheatStatus{Active: true, Suspended: true})
	if c.youtubeLocalAllowed(cur.network) || c.browserLocalAllowed(cur.network) {
		t.Fatal("local capture still selectable")
	}
	p.Policy.Action = flowpolicy.DirectPlus
	p.Policy.Source = "configured_baseline"
	calls := 0
	_, _, err := c.openYoutubeLadder(context.Background(), cur, q, p, func(_ context.Context, _ browserproxy.Request, actual browserproxy.Plan) (net.Conn, error) {
		calls++
		if actual.Policy.Action != flowpolicy.RelayRequired || actual.Policy.Fallback != flowpolicy.Required || actual.Probe != "CAPTURE_PAUSED_RELAY" {
			t.Fatal(actual.Policy, actual.Probe)
		}
		return nil, errors.New("fixture unavailable")
	})
	if err == nil || calls == 0 {
		t.Fatal("no relay attempt")
	}
	if len(c.browser.youtube.cache) != 0 {
		t.Fatal("pause changed LOCAL history")
	}
	c.antiCheat.publish(AntiCheatStatus{})
	if !c.youtubeLocalAllowed(cur.network) {
		t.Fatal("local selection failed to resume")
	}
}
func TestContinuityProxyReadiness(t *testing.T) {
	c, _, _ := safeFixture(t, true)
	path, _, _, exchange := authorityLeaseFixture(t)
	c.customPath, c.BrowserOwnerSID = path, "owner"
	c.browser.authority.exchange = exchange
	c.settings.Automatic = true
	if c.ownerProxyReadyDuringPause(time.Now()) {
		t.Fatal("no listener yet")
	}
	c.retryBrowserAuthority(true)
	if !c.ownerProxyReadyDuringPause(time.Now()) || c.ownerProxyReadyDuringPause(time.Now().Add(time.Minute)) {
		t.Fatal("freshness")
	}
	c.browser.authority.server.Close()
	if c.ownerProxyReadyDuringPause(time.Now()) {
		t.Fatal("closed listener")
	}
}
