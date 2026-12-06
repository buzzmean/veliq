//go:build windows

package clientservice

import (
	"context"
	"crypto/tls"
	"errors"
	"github.com/buzzmean/veliq/core/routing"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/optimizer"
	"github.com/buzzmean/veliq/core/originpolicy"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestProxyPriorityBrowser(t *testing.T) {
	c, cur, q, _ := browserAutoLocalFixture(t)
	c.autopilot = newDomainRoutes()
	c.BrowserResolver = continuityResolver(t, [4]byte{192, 0, 2, 88})
	relayHosts := append(originpolicy.ForceRelaySuffixes(), "api.openai.com", "AUTH0.OPENAI.COM.", "www.instagram.com")
	directHosts := []string{"ozon.ru", "samokat.ru", "xn--e1afmkfd.xn--p1ai", "192.168.1.1"}
	for i, host := range append(relayHosts, directHosts...) {
		q.Host = host
		p, err := c.browserPlan(context.Background(), q)
		if err != nil {
			t.Fatal(host, err)
		}
		want := flowpolicy.Direct
		if i < len(relayHosts) {
			want = flowpolicy.RelayRequired
		}
		if p.Policy.Action != want || !p.FirstFlightManaged || p.Autopilot {
			t.Fatal(host, p)
		}
		fail := errors.New("upstream unavailable")
		calls := 0
		_, _, err = c.openBrowserPlan(context.Background(), cur, q, p, func(_ context.Context, _ browserproxy.Request, p browserproxy.Plan) (net.Conn, error) {
			calls++
			if p.Policy.Action != want || want == flowpolicy.RelayRequired && (p.Policy.RelayID != primaryRelayID || p.Policy.Fallback != flowpolicy.Required) {
				t.Fatal(host, p)
			}
			return nil, fail
		})
		if calls != 1 || !errors.Is(err, fail) {
			t.Fatal(host, calls, err)
		}
	}
	c.catalog = &clientCatalog{origins: originpolicy.Registry{Rules: []originpolicy.Rule{{Group: "force-relay", Kind: "RELAY", Suffixes: []string{"geo.example.net", "samokat.ru"}}}}}
	for host, want := range map[string]string{"sub.geo.example.net": "force_relay", "samokat.ru": "domestic_direct"} {
		q.Host = host
		p, err := c.browserPlan(context.Background(), q)
		if err != nil || p.Policy.Source != want {
			t.Fatal(host, p, err)
		}
	}
	q.Host = "openai.com.example.net"
	if p, matched, _ := c.proxyPriorityPlan(context.Background(), q, true, ""); matched {
		t.Fatal(p)
	}
	c.BrowserResolver = continuityResolver(t, [4]byte{192, 168, 0, 2})
	q.Host = "api.openai.com"
	c.BrowserAlternativeDNS = func(context.Context, string, browserproxy.DNSOpen) (browserproxy.DNSAnswer, error) {
		return browserproxy.DNSAnswer{Addresses: []netip.Addr{netip.MustParseAddr("1.1.1.1")}}, nil
	}
	p, err := c.browserPlan(context.Background(), q)
	if err != nil || p.Policy.Source != "force_relay" || p.Destination.Addr().String() != "1.1.1.1" {
		t.Fatal(p, err)
	}
}

// Only the registered exact primary can reach the fixture endpoints.
type priorityFixtureRelay struct {
	routing.Relay
	mu          sync.Mutex
	targets     []netip.AddrPort
	doh, origin netip.AddrPort
	tlsOrigin   string
}

func (r *priorityFixtureRelay) OpenTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	r.mu.Lock()
	r.targets = append(r.targets, dst)
	r.mu.Unlock()
	switch dst {
	case r.doh:
		client, server := net.Pipe()
		server.Close()
		return client, nil
	case r.origin:
		return (&net.Dialer{}).DialContext(ctx, "tcp", r.tlsOrigin)
	default:
		return nil, errors.New("unexpected relay destination")
	}
}

func TestInstagramCONNECTWithFailedSystemDNS(t *testing.T) {
	testOwnerConnectWithFailedSystemDNS(t, "www.instagram.com", false)
}

func TestYouTubeLoginCONNECTWithFailedSystemDNS(t *testing.T) {
	for _, host := range []string{"accounts.youtube.com", "accounts.google.com", "oauth2.googleapis.com"} {
		t.Run(host, func(t *testing.T) { testOwnerConnectWithFailedSystemDNS(t, host, false) })
	}
}

func TestAntiCheatChatGPTUsesRelayWithCaptureStopped(t *testing.T) {
	testOwnerConnectWithFailedSystemDNS(t, "chatgpt.com", true)
}

func testOwnerConnectWithFailedSystemDNS(t *testing.T, host string, suspended bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, _, _ := safeFixture(t, suspended)
	if suspended {
		c.antiCheat.observe(c, time.Now(), []string{"cod.exe"}, nil)
		waitAntiCheatStop(t, c.antiCheat)
		if c.Backend.Status().Ready || !c.antiCheat.view.Load().Unloaded {
			t.Fatal("захват остался включён")
		}
	}
	self, err := wp.NewDiscovery().Lookup(uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	c.BrowserOwnerSID, err = wp.ProcessUserSID(self)
	if err != nil {
		t.Fatal(err)
	}
	c.enabled = true
	c.BrowserResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("system DNS unavailable")
	}}
	origin, roots := youtubeTLSHTTPFixture(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "through primary") }))
	relay := &priorityFixtureRelay{doh: netip.MustParseAddrPort("8.8.8.8:443"), origin: netip.MustParseAddrPort("157.240.1.1:443"), tlsOrigin: origin.Listener.Addr().String()}
	c.relayPrimary.primary = "fixture-primary"
	c.Engine.SetExactRelay(primaryRelayID, c.relayPrimary.primary, relay)
	c.BrowserAlternativeDNS = func(ctx context.Context, name string, open browserproxy.DNSOpen) (browserproxy.DNSAnswer, error) {
		if name != host {
			return browserproxy.DNSAnswer{}, errors.New("wrong query")
		}
		conn, err := open(ctx, relay.doh)
		if err != nil {
			return browserproxy.DNSAnswer{}, err
		}
		conn.Close()
		return browserproxy.DNSAnswer{Addresses: []netip.Addr{relay.origin.Addr()}}, nil
	}
	proxy, err := browserproxy.Listen(ctx, browserproxy.Config{Authorize: c.authorityOwner, Plan: c.authorityPlan, Open: c.authorityOpen, OpenPlan: c.authorityOpenPlan})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	u, err := url.Parse("http://" + proxy.Address())
	if err != nil {
		t.Fatal(err)
	}
	connectStatus := 0
	tr := &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{RootCAs: roots}, OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
		connectStatus = resp.StatusCode
		return nil
	}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || connectStatus != 200 || resp.StatusCode != 200 || string(body) != "through primary" {
		t.Fatal(connectStatus, resp.StatusCode, string(body), err)
	}
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if len(relay.targets) != 2 || relay.targets[0] != relay.doh || relay.targets[1] != relay.origin {
		t.Fatal(relay.targets)
	}
}

func TestForceRelayDNSFailureStaysClosed(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	c.BrowserResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("system DNS unavailable")
	}}
	for _, tc := range []struct {
		host      string
		answers   []netip.Addr
		wantCalls int
	}{
		{"www.instagram.com", nil, 1},
		{"www.instagram.com", []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 1},
		{"ozon.ru", nil, 0},
	} {
		calls := 0
		c.BrowserAlternativeDNS = func(context.Context, string, browserproxy.DNSOpen) (browserproxy.DNSAnswer, error) {
			calls++
			return browserproxy.DNSAnswer{Addresses: tc.answers}, nil
		}
		p, matched, err := c.proxyPriorityPlan(context.Background(), browserproxy.Request{Host: tc.host, Port: 443}, true, "")
		if !matched || !errors.Is(err, browserproxy.ErrOriginDNS) || p.Destination.IsValid() || calls != tc.wantCalls {
			t.Fatal(tc, p, err, calls)
		}
	}
}

func TestProxyPrioritySystemOwner(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	id, err := wp.NewDiscovery().Lookup(uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	c.BrowserOwnerSID, err = wp.ProcessUserSID(id)
	if err != nil {
		t.Fatal(err)
	}
	c.enabled = true
	c.BrowserResolver = continuityResolver(t, [4]byte{192, 0, 2, 88})
	c.relayPrimary.primary = "fixture-primary"
	primary := &unwantedGameRelay{}
	c.Engine.SetExactRelay(primaryRelayID, "fixture-primary", primary)
	q := browserproxy.Request{Owner: browserproxy.Owner{PID: id.PID, Birth: id.CreationTime, Exe: id.Path, Profile: "owner-system-passthrough"}, Source: netip.MustParseAddrPort("127.0.0.1:53123"), Port: 443, Secure: true}
	for i, host := range []string{"chatgpt.com", "api.openai.com", "www.instagram.com"} {
		q.Host = host
		plan, err := c.authorityPlan(context.Background(), q)
		if err != nil || plan.Policy.Source != "force_relay" {
			t.Fatal(host, plan, err)
		}
		conn, _, err := c.authorityOpenPlan(context.Background(), q, plan)
		if conn != nil || err == nil || primary.calls.Load() != int32(i+1) {
			t.Fatal(host, conn, err, primary.calls.Load())
		}
	}
	for _, host := range []string{"ozon.ru", "samokat.ru", "127.0.0.1"} {
		q.Host = host
		p, err := c.authorityPlan(context.Background(), q)
		if err != nil || p.Policy.Action != flowpolicy.Direct {
			t.Fatal(host, p, err)
		}
	}
}

func TestForceRelayHTTP429NextConnection(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	primary, origin := net.Pipe()
	defer origin.Close()
	c.relayPrimary.primary = "primary:443"
	c.Engine.SetExactRelay(primaryRelayID, "primary:443", qosPipeRelay{stream: primary})
	backup, server := net.Pipe()
	defer server.Close()
	c.Engine.SetExactRelay("NL", "nl:443", qosPipeRelay{stream: backup})
	now := time.Now()
	for i := 4; i > 0; i-- {
		c.Selector.Observe(optimizer.RouteMeasurement{RouteID: "NL", RouteAddress: "nl:443", Network: "test", Available: true, ObservedAt: now.Add(-time.Duration(i) * time.Second), RTT: 25 * time.Millisecond, Samples: 5, Stability: 1})
	}
	q := browserproxy.Request{Owner: browserproxy.Owner{PID: 7, Exe: "browser.exe", Profile: "browser"}, Source: netip.MustParseAddrPort("127.0.0.1:45000"), Host: "www.instagram.com", Port: 80}
	dst := netip.MustParseAddrPort("9.9.9.9:80")
	open := func() net.Conn {
		conn, err := c.openForceRelay(context.Background(), q, dst, "test", "force_relay")
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(time.Second))
		return conn
	}
	first := open()
	go func() { origin.Write([]byte("HTTP/1.")); origin.Write([]byte("1 429 Too Many Requests\r\n")) }()
	buf := make([]byte, len("HTTP/1.1 429 Too Many Requests\r\n"))
	if _, err := io.ReadFull(first, buf); err != nil || string(buf) != "HTTP/1.1 429 Too Many Requests\r\n" {
		t.Fatal(string(buf), err)
	}
	first.Close()
	key := relayCooldownKey{"test", q.Host, primaryRelayID, "primary:443"}
	if !c.forceRelayCooldown.active(key, time.Now()) || c.forceRelayCooldown.active(key, time.Now().Add(2*time.Minute)) {
		t.Fatal("неверный срок паузы")
	}
	key.host = "other.example"
	if c.forceRelayCooldown.active(key, time.Now()) {
		t.Fatal("пауза чужого домена")
	}
	second := open()
	defer second.Close()
	if got := second.(interface{ BoundRelayID() string }).BoundRelayID(); got != "NL" {
		t.Fatal(got)
	}
	go func() { server.Write([]byte("NL")) }()
	if _, err := io.ReadFull(second, buf[:2]); err != nil || string(buf[:2]) != "NL" {
		t.Fatal(err, string(buf[:2]))
	}
}

func TestForceRelayCONNECTFallbackOnOpenFailure(t *testing.T) {
	for _, host := range []string{"www.instagram.com", "accounts.youtube.com", "accounts.google.com", "oauth2.googleapis.com"} {
		t.Run(host, func(t *testing.T) { testForceRelayCONNECTFallback(t, host) })
	}
}

func testForceRelayCONNECTFallback(t *testing.T, host string) {
	t.Helper()
	c := New(context.Background())
	defer c.Close()
	c.relayPrimary.primary = "primary:443"
	bad := new(unwantedGameRelay)
	c.Engine.SetExactRelay(primaryRelayID, "primary:443", bad)
	client, server := net.Pipe()
	defer server.Close()
	c.Engine.SetExactRelay("FI", "fi:443", qosPipeRelay{stream: client})
	now := time.Now()
	for i := 1; i <= 4; i++ {
		c.Selector.Observe(optimizer.RouteMeasurement{RouteID: "FI", RouteAddress: "fi:443", Network: "test", Available: true, ObservedAt: now.Add(time.Duration(i-5) * time.Second), RTT: 25 * time.Millisecond, Samples: 5, Stability: 1})
	}
	q := browserproxy.Request{Owner: browserproxy.Owner{PID: 7, Exe: "browser.exe", Profile: "browser"}, Source: netip.MustParseAddrPort("127.0.0.1:45000"), Host: host, Port: 443, Secure: true}
	conn, err := c.openForceRelay(context.Background(), q, netip.MustParseAddrPort("9.9.9.9:443"), "test", "force_relay")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, inspected := conn.(*httpRelayConn); inspected || conn.(interface{ BoundRelayID() string }).BoundRelayID() != "FI" || bad.calls.Load() != 1 {
		t.Fatal("неверный маршрут CONNECT")
	}
}
