//go:build windows

package clientservice

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/optimizer"
	wp "github.com/buzzmean/veliq/platform/windows"
)

type autopilotFixture struct {
	c        *Controller
	cur      profilesResult
	q        browserproxy.Request
	p        browserproxy.Plan
	roots    *x509.CertPool
	address  string
	succeeds atomic.Uint32
	counts   [4]atomic.Int32
}

func pilotFixture(t *testing.T, host string) *autopilotFixture {
	t.Helper()
	c, _, q, _ := browserAutoLocalFixture(t)
	c.autopilot = newDomainRoutes()
	q.Host = host
	c.BrowserResolver = continuityResolver(t, [4]byte{93, 184, 215, 14})
	cur, err := c.browserProfile(q.Owner)
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.browserPlan(context.Background(), q)
	if err != nil || (p.Probe != autopilotSource && !(domesticBrowserHost(host) && p.Policy.Source == "domestic_direct")) {
		t.Fatal("planner", p.Probe, err)
	}
	server, roots := youtubeTLSHTTPFixture(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			w.WriteHeader(404)
		} else {
			w.WriteHeader(500)
		}
	}))
	c.autopilot.spread = optimizer.SpreadConfig{Enabled: true, DeviceSeed: 43, ScoreBandMS: 12}
	for _, id := range []string{"busy", "near"} {
		load := 0.1
		if id == "busy" {
			load = 0.9
		}
		for i := 0; i < 4; i++ {
			at := time.Now().Add(time.Duration(i-4) * time.Second)
			m := optimizer.RouteMeasurement{RouteID: id, RouteAddress: id + ":4433", Network: cur.network, Load: load, ObservedAt: at, Available: true, Samples: 20, RTT: 10 * time.Millisecond, Stability: 1}
			for j := 0; j < 20; j++ {
				m.Probes = append(m.Probes, optimizer.ProbeSample{At: at, Outcome: optimizer.Reply, RTT: m.RTT})
			}
			c.Selector.Observe(m)
		}
	}
	return &autopilotFixture{c: c, cur: cur, q: q, p: p, address: server.Listener.Addr().String(), roots: roots}
}
func (f *autopilotFixture) open(ctx context.Context, q browserproxy.Request, p browserproxy.Plan) (net.Conn, error) {
	stage := stageDirect
	switch p.Policy.Action {
	case flowpolicy.DirectPlus:
		stage = stageSplit
		id, _ := f.c.youtubeEngine(f.cur, q, p, adaptiveSplitReverse)
		if p.Policy.Strategy == id {
			stage = stageDisorder
		}
	case flowpolicy.RelayRequired:
		if p.Policy.RelayID != "near" || p.AutopilotRelayAddress != "near:4433" {
			return nil, fmt.Errorf("wrong relay %s", p.Policy.RelayID)
		}
		stage = stageRelay
	}
	f.counts[stage].Add(1)
	if stage < browserStage(f.succeeds.Load()) {
		return nil, syscall.ECONNRESET
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", f.address)
}
func (f *autopilotFixture) request(ctx context.Context, path string, open func(context.Context, browserproxy.Request, browserproxy.Plan) (net.Conn, error)) error {
	raw, _, err := f.c.openBrowserPlan(ctx, f.cur, f.q, f.p, open)
	if err != nil {
		return err
	}
	defer raw.Close()
	client := tls.Client(raw, &tls.Config{ServerName: f.q.Host, RootCAs: f.roots})
	client.SetDeadline(time.Now().Add(6 * time.Second))
	if err = client.HandshakeContext(ctx); err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+f.q.Host+path, nil)
	if err = req.Write(client); err != nil {
		return err
	}
	res, err := http.ReadResponse(bufio.NewReader(client), req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, err = io.Copy(io.Discard, res.Body)
	want := 500
	if path == "/missing" {
		want = 404
	}
	if res.StatusCode != want {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return err
}
func (f *autopilotFixture) totals() [4]int32 {
	return [4]int32{f.counts[0].Load(), f.counts[1].Load(), f.counts[2].Load(), f.counts[3].Load()}
}
func TestAutopilotLiveDirect(t *testing.T) {
	for _, host := range []string{"vk.ru", "ozon.ru", "arbitrary.origin.net"} {
		t.Run(host, func(t *testing.T) {
			f := pilotFixture(t, host)
			for _, path := range []string{"/missing", "/error"} {
				if err := f.request(context.Background(), path, f.open); err != nil {
					t.Fatal(err)
				}
			}
			canceled, stop := context.WithCancel(context.Background())
			stop()
			if err := f.request(canceled, "/", f.open); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if got := f.totals(); got != [4]int32{2, 0, 0, 0} {
				t.Fatal(got)
			}
		})
	}
}
func TestAutopilotSplitAndPartialHello(t *testing.T) {
	f := pilotFixture(t, "split.origin.net")
	open := func(ctx context.Context, q browserproxy.Request, p browserproxy.Plan) (net.Conn, error) {
		if p.Policy.Action != flowpolicy.Direct {
			return f.open(ctx, q, p)
		}
		f.counts[0].Add(1)
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, 8192)
			if n, _ := b.Read(buf); n > 0 {
				b.Write([]byte{22, 3, 3, 0, 42, 2})
			}
		}()
		return a, nil
	}
	for range 2 {
		if err := f.request(context.Background(), "/", open); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.totals(); got != [4]int32{2, 2, 0, 0} {
		t.Fatal(got)
	}
}
func TestAutopilotBestRelayConcurrent(t *testing.T) {
	f := pilotFixture(t, "blocked.origin.net")
	f.succeeds.Store(uint32(stageRelay))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := f.request(context.Background(), "/", f.open); err != nil {
				t.Error(err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := f.totals(); got != [4]int32{20, 1, 1, 20} {
		t.Fatal(got)
	}
	if err := f.request(context.Background(), "/", f.open); err != nil {
		t.Fatal(err)
	}
	if got := f.totals(); got != [4]int32{21, 1, 1, 21} {
		t.Fatal(got)
	}
}
func TestRestoredDirectPrecedesCachedRelay(t *testing.T) {
	f := pilotFixture(t, "restore.origin.net")
	f.succeeds.Store(uint32(stageRelay))
	if err := f.request(context.Background(), "/", f.open); err != nil {
		t.Fatal(err)
	}
	f.succeeds.Store(uint32(stageDirect))
	if err := f.request(context.Background(), "/", f.open); err != nil {
		t.Fatal(err)
	}
	if got := f.totals(); got != [4]int32{2, 1, 1, 1} {
		t.Fatal(got)
	}
}

func TestAutopilotReturnAndNetwork(t *testing.T) {
	f := pilotFixture(t, "restore.origin.net")
	f.c.autopilot.ttl = func() time.Duration { return time.Millisecond }
	f.succeeds.Store(uint32(stageSplit))
	if err := f.request(context.Background(), "/", f.open); err != nil {
		t.Fatal(err)
	}
	time.Sleep(8 * time.Millisecond)
	f.succeeds.Store(0)
	if err := f.request(context.Background(), "/", f.open); err != nil {
		t.Fatal(err)
	}
	if got := f.totals(); got != [4]int32{2, 1, 0, 0} {
		t.Fatal(got)
	}
	f.c.confirmedNetwork = f.cur.network
	f.c.networkInspector = func(context.Context, []netip.Addr) wp.NetworkContext {
		return wp.NetworkContext{Fingerprint: "other-isp", ObservedAt: time.Now()}
	}
	f.c.refreshNetworkContext(context.Background())
	if len(f.c.autopilot.items) != 0 {
		t.Fatal("old network retained")
	}
	ctx := context.Background()
	var err error
	f.cur, err = f.c.browserProfile(f.q.Owner)
	if err != nil {
		t.Fatal(err)
	}
	f.p, err = f.c.browserPlan(ctx, f.q)
	if err != nil || f.p.Network != "other-isp" {
		t.Fatal(err, f.p.Network)
	}
	if err = f.request(ctx, "/", f.open); err != nil {
		t.Fatal(err)
	}
	if got := f.totals(); got != [4]int32{3, 1, 0, 0} {
		t.Fatal(got)
	}
}
func TestAutopilotOfflineAndPolicy(t *testing.T) {
	f := pilotFixture(t, "policy.origin.net")
	f.c.SetConfirmedWANOffline(true)
	f.succeeds.Store(uint32(stageRelay))
	if err := f.request(context.Background(), "/", f.open); err == nil {
		t.Fatal("offline succeeded")
	}
	if got := f.totals(); got != [4]int32{1, 0, 0, 0} {
		t.Fatal(got)
	}
	f.q.Host = "web.telegram.org"
	p, err := f.c.browserPlan(context.Background(), f.q)
	if err != nil || p.Policy.Action != flowpolicy.RelayRequired || p.Probe == autopilotSource {
		t.Fatal(p, err)
	}
	f.q.Host = "ordinary.origin.net"
	f.c.autopilot = nil
	p, err = f.c.browserPlan(context.Background(), f.q)
	if err != nil || p.Probe != "ORDINARY_DIRECT_FIRST" || p.Policy.Action != flowpolicy.Direct {
		t.Fatal(p, err)
	}
}

func TestAutopilotClientCloseDuringSilentTLS(t *testing.T) {
	f := pilotFixture(t, "closed.origin.net")
	raw, _, err := f.c.openBrowserPlan(context.Background(), f.cur, f.q, f.p, func(_ context.Context, _ browserproxy.Request, p browserproxy.Plan) (net.Conn, error) {
		if p.Policy.Action != flowpolicy.Direct {
			t.Error("эскалация после закрытия браузером")
		}
		f.counts[0].Add(1)
		return automaticSilentSocket(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- tls.Client(raw, &tls.Config{ServerName: f.q.Host, RootCAs: f.roots}).Handshake() }()
	time.Sleep(25 * time.Millisecond)
	raw.(interface{ CloseWrite() error }).CloseWrite()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("unexpected success")
		}
	case <-time.After(time.Second):
		t.Fatal("cancel stalled")
	}
	raw.Close()
	if got := f.totals(); got != [4]int32{1, 0, 0, 0} {
		t.Fatal(got)
	}
}

func TestAutopilotConnectProxyAndPinnedTLS(t *testing.T) {
	f := pilotFixture(t, "pinned.origin.net")
	open := func(ctx context.Context, q browserproxy.Request, p browserproxy.Plan) (net.Conn, browserproxy.Plan, error) {
		return f.c.openBrowserPlan(ctx, f.cur, q, p, f.open)
	}
	srv, err := browserproxy.Listen(context.Background(), browserproxy.Config{Authorize: func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) {
		return f.q.Owner, nil
	}, Plan: f.c.browserPlan, Open: f.open, OpenPlan: open})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	raw, err := net.DialTimeout("tcp", srv.Address(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	fmt.Fprintf(raw, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", f.q.Host, f.q.Host)
	r, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: "CONNECT"})
	if err != nil || r.StatusCode != 200 {
		t.Fatal(r, err)
	}
	conn := tls.Client(raw, &tls.Config{ServerName: f.q.Host, RootCAs: f.roots})
	if err = conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	f.c.autopilot.invalidate(f.cur.network)
	f.c.SetConfirmedWANOffline(true)
	fmt.Fprintf(conn, "GET /missing HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", f.q.Host)
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || res.StatusCode != 404 {
		t.Fatal(res, err)
	}
	res.Body.Close()
	if got := f.totals(); got != [4]int32{1, 0, 0, 0} {
		t.Fatal(got)
	}
}

func TestAutopilotPlainHTTP(t *testing.T) {
	f := pilotFixture(t, "plain.origin.net")
	f.q.Secure = false
	f.q.Port = 80
	p, err := f.c.browserPlan(context.Background(), f.q)
	if err != nil || p.Probe != autopilotSource {
		t.Fatal(err, p.Probe)
	}
	var heads, posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "HEAD":
			heads.Add(1)
		case "POST":
			posts.Add(1)
		}
		w.WriteHeader(403)
	}))
	defer server.Close()
	open := func(ctx context.Context, _ browserproxy.Request, p browserproxy.Plan) (net.Conn, error) {
		if p.Policy.Action != flowpolicy.Direct {
			t.Fatal(p.Policy)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	for range 2 {
		conn, _, err := f.c.openBrowserPlan(context.Background(), f.cur, f.q, p, open)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("POST", "http://"+f.q.Host+"/submit", strings.NewReader("data"))
		req.Close = true
		if err = req.Write(conn); err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(bufio.NewReader(conn), req)
		if err != nil || res.StatusCode != 403 {
			t.Fatal(err, res)
		}
		res.Body.Close()
		conn.Close()
	}
	if heads.Load() != 1 || posts.Load() != 2 {
		t.Fatal(heads.Load(), posts.Load())
	}
}

func TestAutopilotSilentDirectAndDisorder(t *testing.T) {
	f := pilotFixture(t, "stall.origin.net")
	open := func(ctx context.Context, q browserproxy.Request, p browserproxy.Plan) (net.Conn, error) {
		if p.Policy.Action == flowpolicy.Direct {
			f.counts[0].Add(1)
			return automaticSilentSocket(), nil
		}
		return f.open(ctx, q, p)
	}
	f.succeeds.Store(uint32(stageDisorder))
	for range 2 {
		if err := f.request(context.Background(), "/", open); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.totals(); got != [4]int32{2, 1, 2, 0} {
		t.Fatal(got)
	}
}
func TestAutopilotSilentWithoutWANProof(t *testing.T) {
	f := pilotFixture(t, "unknown-wan.origin.net")
	f.c.Selector = optimizer.New(optimizer.DefaultParameters())
	err := f.request(context.Background(), "/", func(_ context.Context, _ browserproxy.Request, p browserproxy.Plan) (net.Conn, error) {
		if p.Policy.Action != flowpolicy.Direct {
			t.Fatal(p.Policy)
		}
		f.counts[0].Add(1)
		return automaticSilentSocket(), nil
	})
	if err == nil || f.totals() != [4]int32{1, 0, 0, 0} {
		t.Fatal(err, f.totals())
	}
}

func TestAutopilotPlainStallWithoutWANProof(t *testing.T) {
	f := pilotFixture(t, "plain-stall.origin.net")
	f.c.Selector = optimizer.New(optimizer.DefaultParameters())
	f.q.Secure, f.q.Port = false, 80
	p, err := f.c.browserPlan(context.Background(), f.q)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = f.c.openBrowserPlan(context.Background(), f.cur, f.q, p, func(_ context.Context, _ browserproxy.Request, p browserproxy.Plan) (net.Conn, error) {
		if p.Policy.Action != flowpolicy.Direct {
			t.Fatal(p.Policy)
		}
		f.counts[0].Add(1)
		return automaticSilentSocket(), nil
	})
	if err == nil || f.totals() != [4]int32{1, 0, 0, 0} {
		t.Fatal(err, f.totals())
	}
}

func TestAutopilotFullLocalEnginePool(t *testing.T) {
	f := pilotFixture(t, "full-local.origin.net")
	r := f.c.browser.youtube
	r.mu.Lock()
	for i := range 256 {
		r.engines[strconv.Itoa(i)] = youtubeEngine{Until: time.Now().Add(time.Hour)}
	}
	r.mu.Unlock()
	f.succeeds.Store(uint32(stageRelay))
	if err := f.request(context.Background(), "/", f.open); err != nil {
		t.Fatal(err)
	}
	if got := f.totals(); got != [4]int32{1, 0, 0, 1} {
		t.Fatal(got)
	}
}
