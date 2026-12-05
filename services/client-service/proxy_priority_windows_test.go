//go:build windows

package clientservice

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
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
	p, err := c.browserPlan(context.Background(), q)
	if err != nil || p.Policy.Source != "local_direct" {
		t.Fatal(p, err)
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
