//go:build windows

package clientservice

import (
	"context"
	"net/http"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	wp "github.com/buzzmean/veliq/platform/windows"
)

// Real Windows ownership and client environment. Only fixture sockets,
// simulated capture and a loopback relay. No system proxy or driver changes.
func TestContinuityWindowsChildOwner(t *testing.T) {
	for _, host := range []string{"chatgpt.com", "discord.com", "gemini.google.com"} {
		t.Run(host, func(t *testing.T) {
			c, b, _ := safeFixture(t, true)
			self, err := wp.NewDiscovery().Lookup(uint32(os.Getpid()))
			if err != nil {
				t.Fatal("fixture identity unavailable")
			}
			c.BrowserOwnerSID, err = wp.ProcessUserSID(self)
			if err != nil {
				t.Fatal("fixture owner unavailable")
			}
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
			var expected, verified atomic.Uint32
			proxy, err := browserproxy.Listen(c.ctx, browserproxy.Config{
				Authorize: func(ctx context.Context, src, dst netip.AddrPort) (browserproxy.Owner, error) {
					owner, e := c.authorityOwner(ctx, src, dst)
					if e != nil {
						return browserproxy.Owner{}, e
					}
					if owner.PID != expected.Load() || owner.Birth == 0 {
						return browserproxy.Owner{}, browserproxy.ErrOwnerLookup
					}
					verified.Add(1)
					return owner, nil
				}, Plan: c.authorityPlan, Open: c.authorityOpen, OpenPlan: c.authorityOpenPlan})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(proxy.Close)
			phase, pid := persistentChild(t, proxy, host, origin.Certificate().Raw)
			expected.Store(pid)
			phase("before")
			now := time.Now()
			c.antiCheat.observe(c, now, []string{"bootstrapper.exe"}, nil)
			waitAntiCheatStop(t, c.antiCheat)
			if b.ready.Load() {
				t.Fatal("missing pause")
			}
			phase("during")
			phase("reconnect")
			c.antiCheat.observe(c, now.Add(time.Second), nil, nil)
			c.antiCheat.observe(c, now.Add(7*time.Second), nil, nil)
			if !b.ready.Load() {
				t.Fatal("missing resume")
			}
			phase("after")
			if verified.Load() != 2 || relay.opens.Load() != 2 || calls.Load() != 4 {
				t.Fatalf("owner=%d relay=%d responses=%d", verified.Load(), relay.opens.Load(), calls.Load())
			}
		})
	}
}

func fixtureIdentity(t *testing.T, c *Controller, _ *continuityTLS, _ uint32) {
	self, err := wp.NewDiscovery().Lookup(uint32(os.Getpid()))
	if err != nil {
		t.Fatal("fixture identity unavailable")
	}
	c.BrowserOwnerSID, err = wp.ProcessUserSID(self)
	if err != nil {
		t.Fatal("fixture owner unavailable")
	}
}
