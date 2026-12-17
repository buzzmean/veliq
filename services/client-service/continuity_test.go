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
	if c.localListenerReady(time.Now()) {
		t.Fatal("no listener yet")
	}
	c.retryBrowserAuthority(true)
	if !c.localListenerReady(time.Now()) || c.localListenerReady(time.Now().Add(time.Minute)) {
		t.Fatal("freshness")
	}
	c.browser.authority.server.Close()
	if c.localListenerReady(time.Now()) {
		t.Fatal("closed listener")
	}
}

// An unrelated host rule forces deferred classification even for a
// relay-first profile. The authenticated CONNECT already contains the host.
func TestContinuityDeferredRelayGroup(t *testing.T) {
	c, b, _ := safeFixture(t, true)
	c.settings.Automatic = true
	c.BrowserResolver = proxyAddressResolver(t, [4]byte{192, 0, 2, 43})
	p := profiles.Profile{ID: "custom-group", Name: "Group", Custom: true, Mode: profiles.Auto, Executables: []string{"C:/Apps/ChatGPT.exe"}, Rules: []flowpolicy.Rule{{ID: "deny", Domains: []string{"deny.example.org"}, Protocol: "tcp", Action: flowpolicy.Block}}}
	prepareAuto(&p)
	if err := c.Profiles.Upsert(p); err != nil {
		t.Fatal(err)
	}
	root := wp.ProcessIdentity{PID: 7, CreationTime: 11, Path: p.Executables[0]}
	child := wp.ProcessIdentity{PID: 8, CreationTime: 12, ParentPID: 7, ParentCreationTime: 11, Path: "C:/Apps/bin/codex.exe"}
	c.discovery = &groupDiscovery{[]wp.ProcessIdentity{root, child}}
	q := browserproxy.Request{Ingress: "PAC_CONNECT", Source: netip.MustParseAddrPort("127.0.0.1:50123"), Port: 443, Secure: true, Host: "meeting.example.org"}
	plan := func(id wp.ProcessIdentity) flowpolicy.Result {
		q.Owner = browserproxy.Owner{PID: id.PID, Birth: id.CreationTime, Exe: id.Path, Profile: p.ID}
		r, err := c.authorityPlanForOwner(context.Background(), id, q)
		if err != nil {
			t.Fatal(err)
		}
		return r.Policy
	}
	before := plan(root)
	if before.Action != flowpolicy.RelayRequired || plan(child) != before {
		t.Fatal("baseline", before, plan(child))
	}
	c.antiCheat.observe(c, time.Now(), []string{"bootstrapper.exe"}, nil)
	waitAntiCheatStop(t, c.antiCheat)
	if b.ready.Load() {
		t.Fatal("no pause")
	}
	for _, id := range []wp.ProcessIdentity{root, child} {
		if after := plan(id); after != before {
			t.Errorf("relay changed: %v -> %v", before, after)
		}
		q.Host = "deny.example.org"
		if plan(id).Action != flowpolicy.Block {
			t.Fatal("domain block lost")
		}
		q.Host = "meeting.example.org"
	}
	q.OriginAmbiguous = true
	if plan(child).Action != flowpolicy.Block {
		t.Fatal("ambiguous request")
	}
}

func TestTrayStatusIsReadOnly(t *testing.T) {
	c, b, stops := safeFixture(t, true)
	check := func(want string) {
		t.Helper()
		got, err := c.HandleOwnerIPC(context.Background(), "tray.status", nil)
		if err != nil || got != want {
			t.Fatal(got, err, want)
		}
	}
	check("on")
	c.antiCheat.publish(AntiCheatStatus{Active: true, Suspended: true})
	check("paused")
	c.mu.Lock()
	c.enabled = false
	c.mu.Unlock()
	check("off")
	if !b.ready.Load() || stops.Load() != 0 {
		t.Fatal("poll changed capture")
	}
}

func TestContinuityRetainedCounts(t *testing.T) {
	var rows []browserproxy.Record
	for i := 0; i < 8; i++ {
		rows = append(rows, browserproxy.Record{Owner: browserproxy.Owner{Exe: "C:/foo/codex.exe"}, Active: true, RelayBound: i%2 == 0, Sent: 1, Received: uint64(i)})
	}
	rows = append(rows, browserproxy.Record{Owner: browserproxy.Owner{Exe: "ChatGPT.exe"}, Sent: 12, Received: 13})
	got := retainedContinuity(rows)
	if got["codex"] != (continuityCounts{Records: 8, Active: 8, Bound: 4, Exchanged: 3}) || got["chat"].Bound != 0 {
		t.Fatal(got)
	}
}

func TestTrayStatusPauseNeedsBothChannelAndRelay(t *testing.T) {
	c, b, _ := safeFixture(t, true)
	b.ready.Store(false)
	c.antiCheat.publish(AntiCheatStatus{Active: true, Suspended: true})
	relay := true
	c.browser.readiness.relay = func() bool { return relay }
	check := func(want string) {
		t.Helper()
		if got := c.trayStatus(); got != want || c.Snapshot().ContinuityReady != (want == "partial") {
			t.Fatal("tray and snapshot disagree", got, want)
		}
	}
	check("paused")
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	c.continuity = &continuityPilot{session: &continuitySession{ctx: ctx, cancel: cancel}}
	defer func() { c.continuity = nil }()
	check("paused")
	c.continuity.dirty = true
	check("partial")
	relay = false
	check("paused")
	relay = true
	c.continuity.waitingRelay = true
	check("paused")
	c.continuity.waitingRelay = false
	cancel()
	check("paused")
}
