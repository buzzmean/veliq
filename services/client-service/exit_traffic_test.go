package clientservice

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/controlclient"
	"github.com/buzzmean/veliq/core/flowpolicy"
	wp "github.com/buzzmean/veliq/platform/windows"
)

// Only the TCP exchanges are real. Applications, their identities, the
// driver, subscription replies, DNS, destinations and relay are fixtures.
// Each endpoint rejects mismatched applications even if its port is up.
type exitApp struct {
	exe, host, goal string
	protected       bool
}

var exitApps = []exitApp{
	{"chrome", "web.example", "page-rendered", false},
	{"unlisted", "unknown.example", "job-42", false},
	{"WinStore.App", "store.example", "listing-1", false},
	{"ExitLag", "exit.example", "client-ready", false},
	{"LanGameService", "club.example", "heartbeat-ack", false},
	{"ChatGPT", "chatgpt.com", "answer-one", true},
	{"codex", "api.openai.com", "session-ready", true},
	{"Discord", "gateway.discord.gg", "channel-open", true},
}

type exitTestEndpoint struct {
	*httptest.Server
	links, goals, wrong atomic.Int64
}
type exitLinkKey struct{}

func newExitEndpoint(t *testing.T, protected bool) *exitTestEndpoint {
	t.Helper()
	s := new(exitTestEndpoint)
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		b, read := io.ReadAll(io.LimitReader(r.Body, 60))
		if err != nil || read != nil || i < 0 || i >= len(exitApps) || r.Method != "POST" || string(b) != "ask-"+exitApps[i].exe || exitApps[i].protected != protected {
			s.wrong.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("X-Link", strconv.FormatInt(r.Context().Value(exitLinkKey{}).(int64), 10))
		if r.Header.Get("X-Negative") != "" {
			fmt.Fprint(w, "unexpected")
			return
		}
		s.goals.Add(1)
		fmt.Fprint(w, exitApps[i].goal)
	}))
	s.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
		return context.WithValue(ctx, exitLinkKey{}, s.links.Add(1))
	}
	s.Start()
	t.Cleanup(s.Close)
	return s
}

type exitProof struct {
	bytes, goal bool
	link        string
}

func (s *exitTestEndpoint) request(tr *http.Transport, i int, negative bool) exitProof {
	app := exitApps[i]
	req, _ := http.NewRequest("POST", s.URL+"/"+strconv.Itoa(i), strings.NewReader("ask-"+app.exe))
	if negative {
		req.Header.Set("X-Negative", "1")
	}
	resp, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return exitProof{}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 60))
	link := resp.Header.Get("X-Link")
	exchanged := err == nil && resp.StatusCode == http.StatusOK && len(b) > 0 && link != ""
	return exitProof{exchanged, exchanged && string(b) == app.goal, link}
}

type exitPhase struct {
	name          string
	active, relay bool
}
type exitTestPath struct {
	q    browserproxy.Request
	plan browserproxy.Plan
}

func (c *Controller) checkExitPlan(t *testing.T, state exitPhase, i int) exitTestPath {
	t.Helper()
	app := exitApps[i]
	id := wp.ProcessIdentity{PID: uint32(101 + i), CreationTime: 42, Path: "C:/Lab/" + app.exe + ".exe"}
	q := browserproxy.Request{Owner: browserproxy.Owner{PID: id.PID, Birth: id.CreationTime, Exe: id.Path, Profile: "owner-system-passthrough"}, Source: netip.MustParseAddrPort("127.0.0.1:50001"), Host: app.host, Port: 443, Secure: true, Ingress: "PAC_CONNECT"}
	if m, ok := c.matchApplication(id); ok {
		q.Owner.Profile = m.ID
	}
	// While the mock driver is unloaded no event reaches the native
	// classifier. Do not equate its conservative BLOCK on an unresolved
	// request in safe mode with the route taken by the OS in this phase.
	var d wp.Decision
	if state.name != "game-pause" {
		d = c.Classify(id, destTuple("tcp", "192.0.2.88", 443))
	} else if c.Backend.Status().Ready || !c.antiCheat.view.Load().Unloaded {
		t.Fatal("fixture did not stop capture")
	}
	if !state.active && !reflect.DeepEqual(d, wp.Decision{}) {
		t.Fatal("capture when inactive", app.exe)
	}
	if !app.protected {
		if d.Deferred {
			d = wp.ResolveDeferredDecision(d, q.Host, "REASSEMBLY_COMPLETE")
		}
		if d.Block || !d.Route.Direct() || d.Route.Local() || d.Deferred || d.Policy.Action == flowpolicy.RelayRequired {
			t.Fatal("ordinary not direct", app.exe)
		}
		if app.exe == "LanGameService" && (!reflect.DeepEqual(d, wp.Decision{}) || c.lanGameProxyPolicy(q.Host).Action != flowpolicy.Direct) {
			t.Fatal("club connection intercepted")
		}
	}
	path := exitTestPath{q: q}
	if !state.active {
		return path
	}
	// This check starts after owner verification. Real PID and SID lookups
	// are deliberately not part of this fixture.
	p, err := c.authorityPlanForOwner(c.ctx, id, q)
	if err != nil {
		t.Fatal(app.exe, err)
	}
	if app.protected {
		if !mandatoryExitRelay(p) {
			t.Fatal("weakened relay policy", app.exe)
		}
	} else if p.Policy.Action != flowpolicy.Direct {
		t.Fatal("ordinary owner not direct", app.exe)
	}
	path.plan = p
	return path
}

func mandatoryExitRelay(p browserproxy.Plan) bool {
	return p.Policy.Action == flowpolicy.RelayRequired && p.Policy.Fallback == flowpolicy.Required && p.Policy.Source == "force_relay" && len(p.DirectCandidates) == 0
}

// The control lane always goes to the ordinary fixture. When VELIQ is
// active, a fresh connection also has to pass the real plan/open logic.
func (s *exitTestEndpoint) transport(c *Controller, state exitPhase, path exitTestPath, protected, fresh bool, attempts *atomic.Int64) *http.Transport {
	dial := func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		if addr != s.Listener.Addr().String() {
			return nil, errors.New("unexpected fixture address")
		}
		raw := func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp4", addr) }
		if !state.active {
			if protected {
				return nil, errors.New("fixture is inactive")
			}
			return raw(ctx)
		}
		open := func(ctx context.Context, _ browserproxy.Request, p browserproxy.Plan) (net.Conn, error) {
			if protected && !mandatoryExitRelay(p) || !protected && p.Policy.Action != flowpolicy.Direct {
				s.wrong.Add(1)
				return nil, errors.New("wrong route")
			}
			attempts.Add(1)
			if protected && !state.relay {
				return nil, errors.New("relay unavailable")
			}
			return raw(ctx)
		}
		conn, _, err := c.openBrowserPlan(ctx, profilesResult{}, path.q, path.plan, open)
		return conn, err
	}
	return &http.Transport{DisableKeepAlives: fresh, DialContext: dial}
}

func exitController(t *testing.T, club bool) *Controller {
	t.Helper()
	m := Manifest{ClubImage: club, AntiCheatSafeModeV1: true, AntiCheatUnloadProcesses: []string{"test-game.exe"}}
	c := NewForManifest(context.Background(), m)
	t.Cleanup(c.Close)
	c.Backend = &activationCaptureFixture{}
	c.antiCheat.unload = func(context.Context) error { return nil }
	c.antiCheat.list = func() ([]string, error) { return nil, nil }
	c.BrowserResolver = proxyAddressResolver(t, [4]byte{192, 0, 2, 88})
	c.isLanGameProcess = func(i wp.ProcessIdentity) bool {
		return i.PID == 105 && i.CreationTime == 42 && i.Path == "C:/Lab/LanGameService.exe"
	}
	if err := c.SetCustomPath(filepath.Join(t.TempDir(), "profiles.json")); err != nil {
		t.Fatal(err)
	}
	if err := c.ConfigureClub(m); err != nil || c.clubMode.Load() != club {
		t.Fatal("club", err)
	}
	return c
}

// Boot, IPC replay and persistent choices are exercised by the host tests.
// Here we keep the clients alive across those boundaries. A GUI crash does
// not close the service. Login alone gets no new controller after exit.
func enterExitPhase(t *testing.T, c *Controller, phase string) {
	t.Helper()
	enable := func() {
		if _, err := c.Handle(c.ctx, "optimize", []byte(`{"enabled":true}`)); err != nil {
			t.Fatal(err)
		}
	}
	switch phase {
	case "no-entitlement":
		c.activation.networkBlocked.Store(true)
		if _, err := c.Handle(c.ctx, "optimize", []byte(`{"enabled":true}`)); err == nil {
			t.Fatal("unlicensed start")
		}
	case "authorized", "manual-start":
		c.activation.networkBlocked.Store(false)
		enable()
	case "game-pause":
		c.antiCheat.observe(c, time.Now(), []string{"test-game.exe"}, nil)
		waitAntiCheatStop(t, c.antiCheat)
		if !c.antiCheat.view.Load().Suspended {
			t.Fatal("missing pause")
		}
	case "game-end":
		now := time.Now()
		c.antiCheat.observe(c, now, nil, nil)
		c.antiCheat.observe(c, now.Add(6*time.Second), nil, nil)
	case "control-down-valid":
		ctx, cancel := context.WithTimeout(c.ctx, 5*time.Millisecond)
		defer cancel()
		c.runSubscription(ctx, &subscriptionFixture{err: errors.New("fixture timeout")})
		if !c.activationNetworkAllowed() {
			t.Fatal("a timeout revoked access")
		}
	case "expired":
		c.applySubscription(controlclient.SubscriptionStatus{Managed: true, Enforced: true}, time.Now())
	case "reauthorized":
		c.applySubscription(controlclient.SubscriptionStatus{Managed: true, Enforced: true, Active: true}, time.Now())
	case "explicit-off":
		ctx, stop := context.WithCancel(c.ctx)
		stop()
		if err := errors.Join(c.CloseForHost(ctx), c.VerifyStopped()); err != nil {
			t.Fatal(err)
		}
	case "relogin", "old-user-back":
		_ = c.StartAutomaticCapture()
	}
}

func TestExitTrafficMatrix(t *testing.T) {
	phases := []exitPhase{
		{"before", false, false}, {"no-entitlement", false, false},
		{"authorized", true, true}, {"gui-crash", true, true},
		{"game-pause", true, true}, {"game-end", true, true},
		{"control-down-valid", true, true}, {"all-relays-down", true, false},
		{"relays-back", true, true}, {"expired", false, false},
		{"reauthorized", true, true}, {"explicit-off", false, false},
		{"relogin", false, false}, {"old-user-back", false, false}, {"manual-start", true, true},
	}
	for _, club := range []bool{false, true} {
		t.Run(fmt.Sprintf("club=%v", club), func(t *testing.T) {
			c := exitController(t, club)
			web, relay := newExitEndpoint(t, false), newExitEndpoint(t, true)
			type lane struct {
				tr   *http.Transport
				link string
			}
			lanes := make([]lane, len(exitApps))
			defer func() {
				for _, l := range lanes {
					if l.tr != nil {
						l.tr.CloseIdleConnections()
					}
				}
			}()
			denied, held, inactive := 0, 0, 0
			for _, state := range phases {
				if !t.Run(state.name, func(t *testing.T) {
					enterExitPhase(t, c, state.name)
					c.mu.Lock()
					enabled := c.enabled
					c.mu.Unlock()
					if enabled != state.active || c.Backend.Status().Ready != (state.active && state.name != "game-pause") || c.authorityStatus().Applied {
						t.Fatal("unexpected capture or global proxy")
					}
					for i, app := range exitApps {
						l := &lanes[i]
						path := c.checkExitPlan(t, state, i)
						s := web
						if app.protected {
							s = relay
							if !state.relay && l.tr != nil {
								l.tr.CloseIdleConnections()
								*l = lane{}
							}
							if !state.active {
								inactive++
								continue
							}
						}
						var attempts atomic.Int64
						tr := s.transport(c, state, path, app.protected, true, &attempts)
						fresh := s.request(tr, i, false)
						tr.CloseIdleConnections()
						if state.active && attempts.Load() != 1 {
							t.Fatal("unexpected dial count", app.exe)
						}
						if app.protected && !state.relay {
							if fresh.bytes || fresh.goal || l.tr != nil {
								t.Fatal("unsafe fallback")
							}
							denied++
							continue
						}
						if !fresh.bytes || !fresh.goal {
							t.Fatal("fresh exchange", app.exe)
						}
						if l.tr == nil {
							l.tr = s.transport(c, state, path, app.protected, false, &attempts)
						} else if app.protected {
							held++
						}
						old := s.request(l.tr, i, false)
						if !old.bytes || !old.goal || old.link == fresh.link || l.link != "" && old.link != l.link {
							t.Fatal("session changed", app.exe)
						}
						l.link = old.link
					}
				}) {
					return
				}
				if state.name == "old-user-back" {
					c = exitController(t, club)
				}
			}
			if web.goals.Load() != 150 || web.links.Load() != 80 || relay.goals.Load() != 48 || relay.links.Load() != 36 ||
				web.wrong.Load() != 0 || relay.wrong.Load() != 0 || denied != 3 || held != 12 || inactive != 18 {
				t.Fatal("unexpected path counts", web.goals.Load(), web.links.Load(), relay.goals.Load(), relay.links.Load(), denied, held, inactive)
			}
			control := web.request(lanes[0].tr, 0, true)
			if !control.bytes || control.goal {
				t.Fatal("false success for wrong body")
			}
		})
	}
}

// A live socket is not evidence that the old proxy passes HTTP tunnels.
// No real Windows settings or external name resolution in this test.
func TestExitTrafficLivePortFailedConnect(t *testing.T) {
	var hits atomic.Int32
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			hits.Add(1)
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer bad.Close()
	path, _, state, exchange := authorityLeaseFixture(t)
	m := Manifest{StateDirectory: filepath.Dir(path), OwnerSID: "owner"}
	path = filepath.Join(m.StateDirectory, "browser-owner-proxy.json")
	original := *state
	proxy := authorityFixedState(bad.Listener.Addr().String())
	ctx := context.Background()
	if err := acquireOwnerProxyState(ctx, path, m.OwnerSID, proxy, exchange); err != nil || *state != proxy {
		t.Fatal("setup", err)
	}
	addr, err := url.Parse(bad.URL)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(addr)}
	r, err := (&http.Client{Transport: tr, Timeout: 2 * time.Second}).Get("https://127.0.0.1:1/")
	if r != nil {
		r.Body.Close()
	}
	tr.CloseIdleConnections()
	if err == nil || hits.Load() != 1 {
		t.Fatal("fixture did not reject CONNECT")
	}
	if err = cleanupDeadOwnerProxy(ctx, m, exchange); err != nil || *state != original || hits.Load() != 1 {
		t.Fatal("live but unusable legacy proxy not retired", err)
	}
	bad.Close()
	web := newExitEndpoint(t, false)
	for i, app := range exitApps {
		if app.protected {
			continue
		}
		tr = &http.Transport{DisableKeepAlives: true, Proxy: func(*http.Request) (*url.URL, error) {
			if *state != original {
				return addr, nil
			}
			return nil, nil
		}}
		got := web.request(tr, i, false)
		tr.CloseIdleConnections()
		if !got.bytes || !got.goal {
			t.Fatal("dead listener dependency", app.exe)
		}
	}
}
