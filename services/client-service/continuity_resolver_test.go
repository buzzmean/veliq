package clientservice

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"golang.org/x/net/dns/dnsmessage"
)

var errNoPrivateAnswer = errors.New("no private answer")

// Test-only adapter: the child knows the resolver address but never the
// listener address. Refuse non-loopback answers before dialing anything.
func privateClientDial(dns, host string) func(context.Context, string, string) (net.Conn, error) {
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", dns)
	}}
	return func(ctx context.Context, network, name string) (net.Conn, error) {
		if name != host+":443" {
			return nil, errContinuityScope
		}
		ips, err := resolver.LookupNetIP(ctx, "ip4", host+".")
		if err != nil || len(ips) != 1 {
			return nil, errNoPrivateAnswer
		}
		if !ips[0].IsLoopback() {
			return nil, errContinuityScope
		}
		return (&net.Dialer{}).DialContext(ctx, network, netip.AddrPortFrom(ips[0].Unmap(), 443).String())
	}
}

func privateDNSFixture(t *testing.T, r *continuityNameRegistry) (string, *atomic.Int32, *atomic.Int32) {
	dns, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hits, misses atomic.Int32
	done := make(chan struct{})
	t.Cleanup(func() { dns.Close(); <-done })
	go func() {
		defer close(done)
		var buf [2048]byte
		for {
			n, peer, e := dns.ReadFrom(buf[:])
			if e != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			q := m.Questions[0]
			res := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, Authoritative: true, RecursionAvailable: true}, Questions: m.Questions}
			ip, e := r.lookup(q.Name.String())
			if e != nil {
				misses.Add(1)
				res.RCode = dnsmessage.RCodeNameError
			} else if q.Type == dnsmessage.TypeA {
				hits.Add(1)
				res.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 0}, Body: &dnsmessage.AResource{A: ip.As4()}}}
			}
			if raw, err := res.Pack(); err == nil {
				dns.WriteTo(raw, peer)
			}
		}
	}()
	return dns.LocalAddr().String(), &hits, &misses
}

func TestContinuityRunningClient(t *testing.T) {
	if os.Getenv("VELIQ_TEST_PRIVATE_CHILD") != "1" {
		t.Skip("requires isolated loopback port 443")
	}
	for _, host := range []string{"chatgpt.com", "discord.com", "gemini.google.com"} {
		t.Run(host, func(t *testing.T) {
			c, b, _ := safeFixture(t, true)
			c.settings.Automatic = true
			c.BrowserResolver = proxyAddressResolver(t, [4]byte{93, 184, 216, 34})
			var calls atomic.Int32
			origin, _ := youtubeTLSHTTPFixture(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil || r.TLS.ServerName != host || r.URL.Path != "/child" {
					http.Error(w, "wrong origin", 400)
					return
				}
				calls.Add(1)
				w.Write([]byte("fixture-reply"))
			}))
			relay := &loopbackWSRelay{endpoint: origin.Listener.Addr().String()}
			c.relayPrimary.primary = "fixture-primary"
			c.Engine.SetExactRelay(primaryRelayID, c.relayPrimary.primary, relay)
			var resolver continuityNameRegistry
			dns, hits, misses := privateDNSFixture(t, &resolver)
			ctx, cancel := context.WithTimeout(c.ctx, 15*time.Second)
			t.Cleanup(cancel)
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestPauseChildHelper$")
			cmd.Env = []string{"VELIQ_TEST_MODE=private-dns", "VELIQ_TEST_ADDR=" + dns, "VELIQ_TEST_HOST=" + host, "VELIQ_TEST_CERT=" + base64.StdEncoding.EncodeToString(origin.Certificate().Raw), "GORACE=atexit_sleep_ms=0"}
			phase, pid := startPhaseChild(t, cmd)
			phase("unpublished")
			if hits.Load() != 0 || misses.Load() == 0 || relay.opens.Load() != 0 {
				t.Fatal("premature answer")
			}
			var verified atomic.Int32
			endpoint := func(name string) (*continuityTLS, error) {
				a, e := c.continuityEndpoint(name)
				if e != nil {
					return nil, e
				}
				fixtureIdentity(t, c, a, pid)
				check := a.authorize
				a.authorize = func(ctx context.Context, src, dst netip.AddrPort) (browserproxy.Owner, error) {
					owner, e := check(ctx, src, dst)
					if e != nil || owner.PID != pid || owner.Birth == 0 {
						return browserproxy.Owner{}, browserproxy.ErrOwnerLookup
					}
					verified.Add(1)
					return owner, nil
				}
				return a, nil
			}
			s, err := resolver.start(ctx, []string{host}, endpoint)
			if err != nil {
				t.Fatal("listener unavailable", err)
			}
			defer s.close()
			if _, err := resolver.lookup("other." + host); err == nil {
				t.Fatal("unexpected subdomain")
			}
			phase("before")
			now := time.Now()
			c.antiCheat.observe(c, now, []string{"bootstrapper.exe"}, nil)
			waitAntiCheatStop(t, c.antiCheat)
			if b.ready.Load() {
				t.Fatal("pause missing")
			}
			phase("during")
			phase("reconnect")
			c.antiCheat.observe(c, now.Add(time.Second), nil, nil)
			c.antiCheat.observe(c, now.Add(7*time.Second), nil, nil)
			if !b.ready.Load() {
				t.Fatal("resume missing")
			}
			phase("after")
			before := misses.Load()
			s.close()
			phase("withdrawn")
			if misses.Load() <= before || hits.Load() != 2 || verified.Load() != 2 || relay.opens.Load() != 2 || calls.Load() != 4 {
				t.Fatalf("hits=%d misses=%d owner=%d relay=%d responses=%d", hits.Load(), misses.Load(), verified.Load(), relay.opens.Load(), calls.Load())
			}
		})
	}
}

func TestContinuityResolverLifecycle(t *testing.T) {
	var r continuityNameRegistry
	makeSession := func(addr string) *continuitySession {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		return &continuitySession{ctx: ctx, cancel: cancel, addresses: map[string]netip.AddrPort{"discord.com": netip.MustParseAddrPort(addr)}}
	}
	for _, invalid := range []string{"127.0.88.1:80", "192.0.2.1:443", "[::1]:443"} {
		if err := r.attach(makeSession(invalid)); err == nil {
			t.Fatal("invalid address published")
		}
	}
	first := makeSession("127.0.88.1:443")
	next := makeSession("127.0.88.2:443")
	if err := r.attach(first); err != nil {
		t.Fatal(err)
	}
	if err := r.attach(next); err == nil {
		t.Fatal("live session replaced")
	}
	check := func(s *continuitySession) {
		t.Helper()
		ip, err := r.lookup("DISCORD.COM.")
		if err != nil || ip != s.addresses["discord.com"].Addr() {
			t.Fatal("wrong session")
		}
	}
	check(first)
	first.close()
	if _, err := r.lookup("discord.com"); !errors.Is(err, context.Canceled) {
		t.Fatal("stale answer")
	}
	if err := r.attach(next); err != nil {
		t.Fatal(err)
	}
	first.close()
	check(next)
	next.close()
	if err := r.attach(first); !errors.Is(err, context.Canceled) {
		t.Fatal("dead session restored")
	}
}
