package clientservice

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestOwnerConnectMultipleAddressesDuringPause(t *testing.T) {
	for _, tc := range []struct {
		name         string
		strict, both bool
		want         flowpolicy.Action
	}{
		{"second_eligible", false, false, flowpolicy.Direct},
		{"both_restricted", false, true, flowpolicy.Block},
		{"strict", true, false, flowpolicy.Block},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, id, q := compatConnectFixture(t)
			now := time.Now()
			c.network.Store(&wp.NetworkContext{Fingerprint: "n", ObservedAt: now})
			if tc.strict {
				c.mu.Lock()
				c.settings.Failover = "BLOCK"
				c.mu.Unlock()
			}
			a, b := [4]byte{93, 184, 216, 34}, [4]byte{93, 184, 216, 35}
			c.BrowserResolver = proxyAddressResolver(t, a, a, b)
			rows := []wp.DNSCacheEntry{{Name: "chatgpt.com", Address: netip.AddrFrom4(a).String(), TTL: 60}}
			if tc.both {
				rows = append(rows, wp.DNSCacheEntry{Name: "chatgpt.com", Address: netip.AddrFrom4(b).String(), TTL: 60})
			}
			c.browser.domains.replace("n", rows, nil, now)
			p, e := c.authorityPlanForOwner(context.Background(), id, q)
			if e != nil || p.Policy.Action != tc.want || tc.want == flowpolicy.Direct && p.Destination.Addr() != netip.AddrFrom4(b) {
				t.Fatalf("got %+v err=%v", p.Policy, e)
			}
			q.Owner.Birth++
			if p, e = c.authorityPlanForOwner(context.Background(), id, q); e == nil && p.Policy.Action != flowpolicy.Block {
				t.Fatal("owner changed")
			}
		})
	}
}

func TestOwnerConnectFreshPeer(t *testing.T) {
	plan := browserproxy.Plan{Destination: netip.MustParseAddrPort("93.184.216.34:443")}
	for _, peer := range []string{"93.184.216.35:443", "127.0.0.1:443", "93.184.216.35:8443"} {
		actual := netip.MustParseAddrPort(peer)
		want := plan.Destination
		if actual.Port() == 443 && !actual.Addr().IsLoopback() {
			want = actual
		}
		if got := directPeerPlan(plan, net.TCPAddrFromAddrPort(actual)); got.Destination != want {
			t.Fatal(got.Destination)
		}
	}
}
