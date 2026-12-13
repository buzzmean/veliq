package clientservice

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestContinuitySessionScope(t *testing.T) {
	c, _, _ := safeFixture(t, true)
	for _, hosts := range [][]string{nil, {"discord.com", "discord.com"}, {"discord.com", "*.discord.com"}, {"discord.com", "localhost"}, make([]string, 9)} {
		if s, e := c.startContinuitySession(hosts); e == nil {
			s.close()
			t.Fatal("unexpected session")
		}
	}
	s, e := c.startContinuitySession([]string{"discord.com", "gemini.google.com"})
	if e != nil {
		t.Fatal(e)
	}
	defer s.close()
	a, e := s.destination("discord.com", 443)
	b, err := s.destination("gemini.google.com", 443)
	if e != nil || err != nil || a == b || !a.Addr().IsLoopback() || !b.Addr().IsLoopback() {
		t.Fatal("wrong endpoint")
	}
	if _, err = s.destination("sub.discord.com", 443); err == nil {
		t.Fatal("subdomain inherited rule")
	}
	if _, err = s.destination("discord.com", 80); err == nil {
		t.Fatal("wrong port accepted")
	}
	c.Close()
	s.wg.Wait()
	if _, err = s.destination("discord.com", 443); !errors.Is(err, context.Canceled) {
		t.Fatal("stale session")
	}
}

func TestContinuitySessionPartialStart(t *testing.T) {
	c, _, _ := safeFixture(t, true)
	var first net.Listener
	failure := errors.New("fixture bind failure")
	_, err := startContinuityListeners(c.ctx, []string{"discord.com", "gemini.google.com"}, c.continuityEndpoint, func() (net.Listener, error) {
		if first != nil {
			return nil, failure
		}
		var e error
		first, e = net.Listen("tcp4", "127.0.0.1:0")
		return first, e
	})
	if !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if err = first.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatal("first listener was not released")
	}
}

// External client is opt-in. The only reachable targets are fixture sockets.
// Neither caller environment nor system CA store is modified.
func TestContinuityExternalHTTPS(t *testing.T) {
	testExternalHTTPS(t, false)
}

func TestContinuityPrivateResolverHTTPS(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("VELIQ_TEST_PRIVATE_RESOLVER") != "1" {
		t.Skip("requires opt-in Linux mount namespace")
	}
	testExternalHTTPS(t, true)
}

func testExternalHTTPS(t *testing.T, private bool) {
	if !private && os.Getenv("VELIQ_TEST_CURL_LOOPBACK") != "1" {
		t.Skip("external curl fixture not requested")
	}
	bin, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"chatgpt.com", "discord.com", "gemini.google.com"} {
		t.Run(host, func(t *testing.T) {
			c, b, _ := safeFixture(t, true)
			c.settings.Automatic = true
			c.BrowserResolver = proxyAddressResolver(t, [4]byte{93, 184, 216, 34})
			var requests atomic.Int32
			origin, _ := youtubeTLSHTTPFixture(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Host != host || r.TLS == nil || r.TLS.ServerName != host || r.Method != "POST" {
					http.Error(w, "unexpected request", 400)
					return
				}
				if "/"+r.FormValue("phase") != r.URL.Path {
					http.Error(w, "missing phase", 400)
					return
				}
				w.Write([]byte("confirmed" + r.URL.Path))
			}))
			ca := filepath.Join(t.TempDir(), "fixture.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			other, _ := youtubeTLSHTTPFixture(t, host)
			wrongCA := filepath.Join(t.TempDir(), "other.pem")
			if err := os.WriteFile(wrongCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			relay := &loopbackWSRelay{endpoint: origin.Listener.Addr().String()}
			c.relayPrimary.primary = "fixture-primary"
			c.Engine.SetExactRelay(primaryRelayID, c.relayPrimary.primary, relay)
			id := wp.ProcessIdentity{PID: 7, CreationTime: 9, Path: "C:/Apps/fixture.exe"}
			bind := func() (net.Listener, error) { return net.Listen("tcp4", "127.0.0.1:0") }
			if private {
				bind = continuityTLSBindings()
			}
			s, err := startContinuityListeners(c.ctx, []string{host}, func(name string) (*continuityTLS, error) {
				a, e := c.continuityEndpoint(name)
				if e != nil {
					return nil, e
				}
				a.authorize = func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) {
					return browserproxy.Owner{PID: id.PID, Birth: id.CreationTime, Exe: id.Path, Profile: "owner-system-passthrough"}, nil
				}
				a.plan = func(ctx context.Context, q browserproxy.Request) (browserproxy.Plan, error) {
					return c.authorityPlanForOwner(ctx, id, q)
				}
				a.open = c.openPriorityProxy
				return a, nil
			}, bind)
			if err != nil {
				t.Fatal(err)
			}
			defer s.close()
			dst, err := s.destination(host, 443)
			if err != nil || !dst.Addr().IsLoopback() {
				t.Fatal("expected local destination")
			}
			var sandbox []string
			if private {
				// Run the service lifecycle with an isolated backing file.
				original := []byte("# unrelated fixture record\n")
				names := original
				c.continuity = &continuityPilot{names: []string{host}, start: func(context.Context, []string) (*continuitySession, error) { return s, nil }, publish: func(hosts []string) error {
					next, err := continuityHosts(names, hosts)
					if err == nil {
						names = next
					}
					return err
				}}
				e := c.continuity.set(c.ctx, true)
				if e != nil {
					t.Fatal(e)
				}
				defer func() {
					if err := c.continuity.set(c.ctx, false); err != nil || string(names) != string(original) {
						t.Error("name rollback failed")
					}
				}()
				dir := t.TempDir()
				// No external DNS fallback. Mount only the two private files in the
				// test client's namespace, leaving the host resolver untouched.
				for name, data := range map[string][]byte{"hosts": names, "nsswitch.conf": []byte("hosts: files\n")} {
					if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
						t.Fatal(err)
					}
				}
				sandbox = []string{"--die-with-parent", "--ro-bind", "/", "/", "--ro-bind", filepath.Join(dir, "hosts"), "/etc/hosts", "--ro-bind", filepath.Join(dir, "nsswitch.conf"), "/etc/nsswitch.conf", "--", bin}
			}
			send := func(phase, trust string) {
				t.Helper()
				ctx, cancel := context.WithTimeout(s.ctx, 6*time.Second)
				defer cancel()
				args := []string{"-q", "--silent", "--fail", "--max-time", "4", "--proto", "=https", "--http1.1", "--cacert", trust, "--data", "phase=" + phase, "https://" + host + "/" + phase}
				var cmd *exec.Cmd
				if private {
					cmd = exec.CommandContext(ctx, "bwrap", append(sandbox, args...)...)
				} else {
					cmd = exec.CommandContext(ctx, bin, append([]string{"-q", "--connect-to", host + ":443:" + dst.String()}, args[1:]...)...)
				}
				cmd.Env = []string{"LC_ALL=C"}
				out, e := cmd.Output()
				if trust == wrongCA {
					var exit *exec.ExitError
					if !errors.As(e, &exit) || exit.ExitCode() != 60 || len(out) != 0 || requests.Load() != 1 {
						t.Fatalf("expected untrusted TLS rejection before HTTP: %v", e)
					}
					return
				}
				if e != nil || string(out) != "confirmed/"+phase {
					t.Fatalf("%s: missing HTTPS reply (%v)", phase, e)
				}
			}
			send("before", ca)
			now := time.Now()
			c.antiCheat.observe(c, now, []string{"bootstrapper.exe"}, nil)
			waitAntiCheatStop(t, c.antiCheat)
			if b.ready.Load() {
				t.Fatal("pause missing")
			}
			send("untrusted", wrongCA)
			send("during", ca)
			c.antiCheat.observe(c, now.Add(time.Second), nil, nil)
			c.antiCheat.observe(c, now.Add(7*time.Second), nil, nil)
			if !b.ready.Load() {
				t.Fatal("resume missing")
			}
			send("after", ca)
			if relay.opens.Load() != 4 || requests.Load() != 3 {
				t.Fatal("missing relay opens")
			}
		})
	}
}

func TestContinuityPrivateNames(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := continuitySession{ctx: ctx, addresses: map[string]netip.AddrPort{
		"discord.com": netip.MustParseAddrPort("127.0.88.2:443"),
		"chatgpt.com": netip.MustParseAddrPort("127.0.88.1:443"),
	}}
	names, err := s.privateNames()
	if err != nil || string(names) != "127.0.88.1 chatgpt.com\n127.0.88.2 discord.com\n" {
		t.Fatal("unstable private names")
	}
	for _, invalid := range []string{"127.0.88.1:80", "192.0.2.1:443"} {
		s.addresses["chatgpt.com"] = netip.MustParseAddrPort(invalid)
		if value, err := s.privateNames(); value != nil || !errors.Is(err, errContinuityScope) {
			t.Fatal("invalid origin exposed")
		}
	}
	cancel()
	if value, err := s.privateNames(); value != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled session exposed")
	}
}
