package clientservice

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/optimizer"
	"github.com/buzzmean/veliq/core/profiles"
	"github.com/buzzmean/veliq/core/routing"
	wp "github.com/buzzmean/veliq/platform/windows"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

type loopbackWSRelay struct {
	routing.Relay
	endpoint string
	opens    atomic.Int32
}

func (r *loopbackWSRelay) OpenTCP(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
	r.opens.Add(1)
	return (&net.Dialer{}).DialContext(ctx, "tcp", r.endpoint)
}

// Real CONNECT, policy resolution, engine pinning, TLS and WebSocket frames.
// Only process discovery, capture and the external relay are simulated.
func TestContinuityWebSocketPause(t *testing.T) {
	testContinuityWebSocketPause(t, "voice.exe", "example.com", false, rawConnect)
}

// Exercise the priority CONNECT path too. The default fixture uses a custom
// profile and a different planner. Process identities here are synthetic.
func TestPriorityWebSocketPause(t *testing.T) {
	for _, tc := range []struct{ exe, host string }{
		{"codex.exe", "chatgpt.com"}, {"ChatGPT.exe", "api.openai.com"},
		{"Discord.exe", "discord.com"}, {"chrome.exe", "gemini.google.com"},
	} {
		t.Run(tc.exe, func(t *testing.T) { testContinuityWebSocketPause(t, tc.exe, tc.host, true, rawConnect) })
	}
}

// Exercise a proxy-aware HTTP client without manually writing CONNECT.
// A control client ignoring the proxy is denied by the test dialer, never by a real site.
func TestClientScopedProxyPause(t *testing.T) {
	for _, tc := range []struct{ exe, host string }{
		{"desktop.exe", "example.com"}, {"voice.exe", "discord.com"}, {"browser.exe", "gemini.google.com"}, {"helper.exe", "chatgpt.com"},
	} {
		t.Run(tc.host, func(t *testing.T) {
			testContinuityWebSocketPause(t, tc.exe, tc.host, tc.host != "example.com", explicitProxy)
		})
	}
}

type pauseClientMode int

const (
	rawConnect pauseClientMode = iota
	explicitProxy
	childProxy
	nativeTLS
	nativeTLSReuse
	nativeTLSFailover
	nativeTLSLateRelay
)

// The exact loopback port is only used on an isolated test host. The name
// publication is private to the fixture and never changes the machine resolver.
func TestContinuityWebSocketLateRelay(t *testing.T) {
	if os.Getenv("VELIQ_TEST_PRIVATE_CHILD") != "1" {
		t.Skip("requires isolated loopback port 443")
	}
	for _, tc := range []struct{ exe, host string }{{"codex.exe", "chatgpt.com"}, {"codex.exe", "api.openai.com"}, {"Discord.exe", "discord.com"}} {
		t.Run(tc.host, func(t *testing.T) { testContinuityWebSocketPause(t, tc.exe, tc.host, true, nativeTLSLateRelay) })
	}
}

func TestContinuityRelayFailover(t *testing.T) {
	testContinuityWebSocketPause(t, "generic.exe", "discord.com", true, nativeTLSFailover)
}

func TestNativeTLSPause(t *testing.T) {
	for _, host := range []string{"chatgpt.com", "discord.com", "gemini.google.com"} {
		t.Run(host, func(t *testing.T) { testContinuityWebSocketPause(t, "generic.exe", host, true, nativeTLS) })
	}
}

func TestNativeTLSReuseAfter403(t *testing.T) {
	for _, host := range []string{"chatgpt.com", "discord.com", "gemini.google.com"} {
		t.Run(host, func(t *testing.T) { testContinuityWebSocketPause(t, "generic.exe", host, true, nativeTLSReuse) })
	}
}

func testContinuityWebSocketPause(t *testing.T, exe, host string, priority bool, mode pauseClientMode) {
	standard := mode != rawConnect
	reuse := mode == nativeTLSReuse
	native := mode == nativeTLS || reuse || mode == nativeTLSFailover || mode == nativeTLSLateRelay
	c, b, _ := safeFixture(t, true)
	accept := func(key string) string {
		h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		return base64.StdEncoding.EncodeToString(h[:])
	}
	origin, roots := youtubeTLSHTTPFixture(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/child" {
			w.Write([]byte("fixture-reply"))
			return
		}
		if r.URL.Path == "/reject" {
			// A rejected upgrade is still HTTP. Make the socket lifetime explicit,
			// independent of whether the Go transport drains an unread error body.
			if !reuse {
				w.Header().Set("Connection", "close")
			}
			http.Error(w, "fixture", 403)
			return
		}
		s, rw, e := w.(http.Hijacker).Hijack()
		if e != nil {
			t.Error(e)
			return
		}
		defer s.Close()
		s.SetDeadline(time.Now().Add(6 * time.Second))
		fmt.Fprintf(s, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept(r.Header.Get("Sec-WebSocket-Key")))
		for {
			var f [7]byte
			if _, e = io.ReadFull(rw, f[:]); e != nil {
				return
			}
			if f[0] != 137 || f[1] != 129 {
				t.Error("expected masked ping")
				return
			}
			if _, e = s.Write([]byte{138, 1, f[6] ^ f[2]}); e != nil {
				return
			}
		}
	}))
	c.settings.Automatic = true
	c.BrowserResolver = proxyAddressResolver(t, [4]byte{192, 0, 2, 43})
	relay := &loopbackWSRelay{endpoint: origin.Listener.Addr().String()}
	if priority {
		c.relayPrimary.primary = "fixture-primary"
		c.Engine.SetExactRelay(primaryRelayID, c.relayPrimary.primary, relay)
	} else {
		c.Engine.SetRelay("VPS-01", relay)
	}
	var failedPrimary unwantedGameRelay
	backup := &loopbackWSRelay{endpoint: origin.Listener.Addr().String()}
	profile := profiles.Profile{ID: "custom-voice", Name: "Voice", Mode: profiles.Auto, Custom: true, AppPreset: "discord", Executables: []string{"C:/Apps/voice.exe"}, Rules: []flowpolicy.Rule{{ID: "deny", Domains: []string{"deny.example.org"}, Protocol: "tcp", Action: flowpolicy.Block}}}
	if priority {
		profile.ID = "owner-system-passthrough"
		profile.Executables = []string{"C:/Apps/" + exe}
	} else if err := c.Profiles.Upsert(profile); err != nil {
		t.Fatal(err)
	}
	id := wp.ProcessIdentity{PID: 7, CreationTime: 9, Path: profile.Executables[0]}
	p, err := browserproxy.Listen(c.ctx, browserproxy.Config{
		ContinuityRole: wp.ContinuityRole,
		Authorize: func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) {
			return browserproxy.Owner{PID: id.PID, Birth: id.CreationTime, Exe: id.Path, Profile: profile.ID}, nil
		},
		Plan: func(ctx context.Context, q browserproxy.Request) (browserproxy.Plan, error) {
			return c.authorityPlanForOwner(ctx, id, q)
		},
		Open: func(ctx context.Context, q browserproxy.Request, plan browserproxy.Plan) (net.Conn, error) {
			if priority {
				if plan.Policy.Source != "force_relay" || plan.Policy.Action != flowpolicy.RelayRequired || plan.Policy.RelayID != primaryRelayID || plan.Policy.Fallback != flowpolicy.Required {
					return nil, fmt.Errorf("priority policy changed: %v", plan.Policy)
				}
				return c.openPriorityProxy(ctx, q, plan)
			}
			if plan.Policy.Action != flowpolicy.RelayRequired || plan.Policy.Fallback != flowpolicy.Required || plan.Policy.RelayID != "VPS-01" {
				return nil, fmt.Errorf("unexpected plan %v", plan.Policy)
			}
			d := applyFlowResult(profile, wp.Decision{}, plan.Policy, plan.Network, c.Local)
			d.Flow.Protocol = "tcp"
			d.Flow.PID, d.Flow.ProcessPath = id.PID, id.Path
			d.Flow.Source = q.Source
			d.Flow.Destination = plan.Destination
			d.Flow.ApplicationID = profile.ID
			return c.Engine.OpenTCP(ctx, d.Flow)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.browser.mu.Lock()
	c.browser.server = p
	c.browser.mu.Unlock()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	// The test transport can only open the actual fixture listener.
	bypass := errors.New("fixture: client did not select the listener")
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != p.Address() {
			return nil, bypass
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
	}
	var recovered atomic.Int32
	observation := newSlotObservation()
	if native {
		// Stand in for per-origin discovery. No system hosts or DNS changes.
		a, err := c.continuityEndpoint(host)
		must(err)
		a.observation = observation
		a.authorize = func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) {
			return browserproxy.Owner{PID: id.PID, Birth: id.CreationTime, Exe: id.Path, Profile: profile.ID}, nil
		}
		// Both sides see the same local DNS answer. The planner must resolve
		// the real origin separately instead of recursively opening the listener.
		c.BrowserResolver = proxyAddressResolver(t, [4]byte{127, 0, 0, 1})
		c.BrowserAlternativeDNS = func(_ context.Context, name string, _ browserproxy.DNSOpen) (browserproxy.DNSAnswer, error) {
			if name != host {
				return browserproxy.DNSAnswer{}, browserproxy.ErrOriginDNS
			}
			recovered.Add(1)
			return browserproxy.DNSAnswer{Addresses: []netip.Addr{netip.MustParseAddr("93.184.216.34")}}, nil
		}
		a.plan = func(ctx context.Context, q browserproxy.Request) (browserproxy.Plan, error) {
			plan, err := c.authorityPlanForOwner(ctx, id, q)
			if mode == nativeTLSFailover {
				plan.Network = "test"
			}
			return plan, err
		}
		a.open = c.openPriorityProxy
		if mode == nativeTLSLateRelay {
			var published atomic.Bool
			ready := false
			pilot := &continuityPilot{names: []string{host}, publish: func(names []string) error {
				published.Store(len(names) == 1 && names[0] == host)
				return nil
			}, start: func(ctx context.Context, names []string) (*continuitySession, error) {
				if !ready {
					return nil, errContinuityNoRelay
				}
				return startContinuityListeners(ctx, names, func(string) (*continuityTLS, error) { return a, nil }, continuityTLSBindings())
			}}
			c.continuity = pilot
			if err := pilot.set(c.ctx, true); !errors.Is(err, errContinuityNoRelay) || published.Load() {
				t.Fatal("premature publication")
			}
			ready = true
			c.RetrySilentBrowserPolicies()
			if !published.Load() || pilot.evidence().State != "PUBLISH_SUCCEEDED" {
				t.Fatal("not published after relay became ready")
			}
			observation = pilot.session.observations[0]
			loop := continuityAddress(0)
			c.BrowserResolver = proxyAddressResolver(t, loop.As4())
			dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if !published.Load() || addr != host+":443" {
					return nil, bypass
				}
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", netip.AddrPortFrom(loop, 443).String())
			}
			t.Cleanup(func() {
				if pilot.set(c.ctx, false) != nil || published.Load() {
					t.Error("name cleanup failed")
				}
			})
		} else {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			must(err)
			life, closeLife := context.WithCancel(c.ctx)
			done := make(chan error, 1)
			go func() { done <- a.serve(life, ln) }()
			t.Cleanup(func() {
				closeLife()
				if err := <-done; err != nil {
					t.Error(err)
				}
			})
			dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != host+":443" {
					return nil, bypass
				}
				ips, err := c.BrowserResolver.LookupNetIP(ctx, "ip4", host)
				if err != nil || len(ips) != 1 || !ips[0].IsLoopback() {
					return nil, bypass
				}
				// Only the port differs from production so tests need no privileged bind.
				dest := netip.AddrPortFrom(ips[0].Unmap(), ln.Addr().(*net.TCPAddr).AddrPort().Port())
				return (&net.Dialer{}).DialContext(ctx, network, dest.String())
			}
		}
	}
	transport := &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	if standard {
		addr := authorityServerAddress(authorityFixedState(p.Address()).Server)
		if addr != p.Address() {
			t.Fatal("wrong listener")
		}
		if !native {
			transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: addr})
		}
		defer transport.CloseIdleConnections()
	}
	var rejected net.Conn
	open := func(path string, want int) func(byte) {
		var nonce [16]byte
		_, e := rand.Read(nonce[:])
		must(e)
		key := base64.StdEncoding.EncodeToString(nonce[:])
		var reply *http.Response
		var s io.ReadWriteCloser
		var reader io.Reader
		if standard {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			t.Cleanup(cancel)
			req, err := http.NewRequestWithContext(ctx, "GET", "https://"+host+path, nil)
			must(err)
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Sec-WebSocket-Version", "13")
			req.Header.Set("Sec-WebSocket-Key", key)
			var got httptrace.GotConnInfo
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) { got = info },
			}))
			reply, err = transport.RoundTrip(req)
			must(err)
			t.Cleanup(func() { reply.Body.Close() })
			if got.Conn == nil {
				t.Fatal("missing connection trace")
			}
			switch path {
			case "/reject":
				rejected = got.Conn
			case "/retry-during-pause":
				if rejected == nil || got.Reused != reuse || (got.Conn == rejected) != reuse {
					t.Fatalf("retry reused=%t same=%t want reuse=%t", got.Reused, got.Conn == rejected, reuse)
				}
				t.Logf("retry after 403: reused=%t same=%t", got.Reused, got.Conn == rejected)
			}
			if reply.StatusCode == 101 {
				var ok bool
				s, ok = reply.Body.(io.ReadWriteCloser)
				if !ok {
					t.Fatal("missing upgraded stream")
				}
				reader = s
			}
		} else {
			raw, err := net.DialTimeout("tcp", p.Address(), 2*time.Second)
			must(err)
			t.Cleanup(func() { raw.Close() })
			must(raw.SetDeadline(time.Now().Add(5 * time.Second)))
			_, e = fmt.Fprintf(raw, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
			must(e)
			resp, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: "CONNECT"})
			must(err)
			if resp.StatusCode != 200 {
				t.Fatal(path, resp.StatusCode, p.Snapshot().Failures)
			}
			conn := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12})
			must(conn.Handshake())
			s = conn
			_, e = fmt.Fprintf(s, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n", path, host, key)
			must(e)
			br := bufio.NewReader(s)
			reader = br
			reply, e = http.ReadResponse(br, &http.Request{Method: "GET"})
			must(e)
		}
		if reply.StatusCode != want {
			t.Fatal(reply.StatusCode)
		}
		if want == 403 {
			if reuse {
				_, err := io.Copy(io.Discard, reply.Body)
				must(err)
			}
			must(reply.Body.Close())
			if s != nil {
				s.Close()
			}
			return nil
		}
		if reply.Header.Get("Sec-WebSocket-Accept") != accept(key) {
			t.Fatal("handshake")
		}
		return func(n byte) {
			f := []byte{137, 129, 0, 0, 0, 0, 0}
			_, e := rand.Read(f[2:6])
			must(e)
			f[6] = n ^ f[2]
			_, e = s.Write(f)
			must(e)
			var pong [3]byte
			_, e = io.ReadFull(reader, pong[:])
			must(e)
			if pong != [3]byte{138, 1, n} {
				t.Fatal("pong")
			}
		}
	}
	first := open("/first", 101)
	first(1)
	var phase func(string)
	if mode == childProxy {
		phase, _ = persistentChild(t, p, host, origin.Certificate().Raw)
		phase("before")
	}
	now := time.Now()
	c.antiCheat.observe(c, now, []string{"bootstrapper.exe"}, nil)
	waitAntiCheatStop(t, c.antiCheat)
	if b.ready.Load() {
		t.Fatal("no pause")
	}
	if standard && !native {
		plain := &http.Transport{DialContext: dial}
		req, err := http.NewRequest("GET", "https://"+host+"/control", nil)
		must(err)
		if _, err = plain.RoundTrip(req); !errors.Is(err, bypass) {
			t.Fatal("unexpected socket path", err)
		}
		plain.CloseIdleConnections()
	}
	if mode == childProxy {
		phase("during")
		phase("reconnect")
		for _, entry := range []string{"http_proxy=existing", "HTTPS_PROXY=", "All_Proxy=existing", "no_proxy=example.com"} {
			if out, err := continuityEnvironment(p, []string{entry}); !errors.Is(err, errChildProxyConflict) || out != nil {
				t.Fatal("proxy conflict not rejected")
			}
		}
		for _, mode := range []string{"unset", "excluded", "proxy"} {
			runPauseChild(t, mode, p, host, origin.Certificate().Raw)
			want := int32(3)
			if mode == "proxy" {
				want++
			}
			if relay.opens.Load() != want {
				t.Fatal(mode, "relay opens", relay.opens.Load())
			}
		}
		first(2)
		c.antiCheat.observe(c, now.Add(time.Second), nil, nil)
		c.antiCheat.observe(c, now.Add(7*time.Second), nil, nil)
		if !b.ready.Load() {
			t.Fatal("no resume")
		}
		first(3)
		phase("after")
		if relay.opens.Load() != 4 {
			t.Fatal("unexpected reconnect after resume")
		}
		return
	}
	if mode == nativeTLSFailover {
		// Stop accepting new connections at the primary. Keep its original
		// stream alive and demand a verified reply on the backup during pause.
		c.Engine.SetExactRelay(primaryRelayID, c.relayPrimary.primary, &failedPrimary)
		c.Engine.SetExactRelay("FI", "fixture-fi", backup)
		for i := 1; i <= 4; i++ {
			c.Selector.Observe(optimizer.RouteMeasurement{RouteID: "FI", RouteAddress: "fixture-fi", Network: "test", Available: true, ObservedAt: now.Add(time.Duration(i-5) * time.Second), RTT: 25 * time.Millisecond, Samples: 5, Stability: 1})
		}
	}
	first(2)
	second := open("/second", 101)
	second(3)
	open("/reject", 403)
	retry := open("/retry-during-pause", 101)
	retry(7)
	first(4)
	c.antiCheat.observe(c, now.Add(time.Second), nil, nil)
	c.antiCheat.observe(c, now.Add(7*time.Second), nil, nil)
	if !b.ready.Load() {
		t.Fatal("no resume")
	}
	first(5)
	second(6)
	retry(8)
	role := wp.ContinuityRole(exe)

	wantOpens := int32(4)
	if reuse {
		wantOpens = 3
	}
	if mode == nativeTLSFailover {
		if relay.opens.Load() != 1 || failedPrimary.calls.Load() != 1 || backup.opens.Load() != 3 {
			t.Fatalf("primary=%d failures=%d backup=%d", relay.opens.Load(), failedPrimary.calls.Load(), backup.opens.Load())
		}
	}
	if relay.opens.Load()+backup.opens.Load() != wantOpens {
		t.Fatal("relay opens", relay.opens.Load())
	}
	if native {
		v := observation.view(1)
		if v.Opened != uint64(wantOpens) || v.Omitted != 0 || v.Rejected+v.Failed != 0 {
			t.Fatal(v)
		}
		for _, f := range v.Recent {
			if f.Role != role || f.Sent == 0 || f.Received == 0 {
				t.Fatal(f)
			}
		}
		if recovered.Load() != wantOpens {
			t.Fatal("origin lookups", recovered.Load())
		}
		if len(p.Snapshot().Records) != 0 {
			t.Fatal("unexpected explicit proxy request")
		}
		return
	}
	view, records := authorityListenerSnapshot(authorityListenerPublished{Server: p})
	if counts := view.Connect.Established[role]; counts.Written != 4 || counts.Bound != 4 || counts.LastMS == 0 || view.Connect.Forbidden != 0 {
		t.Fatalf("origin 403 inside TLS must not count as a local CONNECT refusal: %+v", view.Connect)
	}
	retained := retainedContinuity(records)
	if retained[role].Bound != 4 {
		t.Fatalf("missing transport evidence: %v", retained)
	}
}
