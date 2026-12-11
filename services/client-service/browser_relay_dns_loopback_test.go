package clientservice

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/profiles"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestBrowserRelayDNSLoopbackScope(t *testing.T) {
	relay := flowpolicy.Result{Action: flowpolicy.RelayRequired, Source: "browser_known_relay_group"}
	direct := flowpolicy.Result{Action: flowpolicy.Direct, Source: "browser_domain"}
	for _, tc := range []struct {
		name, host, ip string
		policy         flowpolicy.Result
		port           uint16
		want           bool
	}{
		{"known relay HTTPS", "web.telegram.org", "127.0.0.3", relay, 443, true},
		{"known relay HTTPS on another port", "web.telegram.org", "127.0.0.3", relay, 14443, true},
		{"mapped loopback", "web.telegram.org", "::ffff:127.0.0.3", relay, 443, true},
		{"ordinary loopback", "ordinary.example", "127.0.0.1", direct, 443, false},
		{"private LAN", "web.telegram.org", "192.168.1.4", relay, 443, false},
		{"IP literal", "127.0.0.1", "127.0.0.1", relay, 443, false},
		{"explicit block", "web.telegram.org", "127.0.0.3", flowpolicy.Result{Action: flowpolicy.Block, Source: "rule"}, 443, false},
		{"explicit direct", "web.telegram.org", "127.0.0.3", flowpolicy.Result{Action: flowpolicy.Direct, Source: "rule"}, 443, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := browserproxy.Request{Host: tc.host, Secure: true, Port: tc.port}
			p := browserproxy.Plan{Destination: netip.AddrPortFrom(netip.MustParseAddr(tc.ip), tc.port), Policy: tc.policy}
			cur := profilesResult{enabled: true, network: "test"}
			if got := browserRelayDNSLoopback(q, cur, p); got != tc.want {
				t.Fatalf("recovery eligibility: got %v, want %v", got, tc.want)
			}
			for _, altered := range []browserproxy.Request{
				{Host: q.Host, Port: q.Port, Secure: false},
				{Host: q.Host, Port: q.Port, Secure: true, HintOnly: true},
				{Host: q.Host, Port: q.Port, Secure: true, OriginAmbiguous: true},
			} {
				if browserRelayDNSLoopback(altered, cur, p) {
					t.Fatal("an unauthenticated or ambiguous origin was allowed")
				}
			}
			cur.routingDisabled = true
			if browserRelayDNSLoopback(q, cur, p) || browserRelayDNSLoopback(q, profilesResult{}, p) {
				t.Fatal("DNS recovery allowed with routing disabled")
			}
		})
	}
}

func TestBrowserRelayDNSLoopbackFailureNeverReturnsDirectCandidate(t *testing.T) {
	ctx := context.Background()
	c := New(ctx)
	defer c.Close()
	cur := profilesResult{profile: profiles.Profile{ID: "chrome", Mode: profiles.Auto, Executables: []string{`C:\Apps\chrome.exe`}}, network: "test", enabled: true}
	lookups := 0
	c.BrowserAlternativeDNS = func(context.Context, string, browserproxy.DNSOpen) (browserproxy.DNSAnswer, error) {
		lookups++
		return browserproxy.DNSAnswer{}, errors.New("controlled temporary lookup failure")
	}
	q := browserproxy.Request{Host: "web.telegram.org", Secure: true, Port: 443}
	dst := netip.MustParseAddrPort("127.0.0.3:443")
	p := browserproxy.Plan{Destination: dst, DirectCandidates: []netip.AddrPort{dst}, RelayCandidates: []netip.AddrPort{dst}}
	p.Policy = c.browserFlow(cur.profile, cur.id, wp.Tuple{Protocol: "tcp", Destination: dst}, q.Host, cur.network)
	got, handled, err := c.recoverBrowserRelayDNSLoopback(ctx, q, cur, p)
	if !handled || !errors.Is(err, browserproxy.ErrOriginDNS) || lookups != 1 || got.DNSRecovery == nil || got.DNSRecovery.Failure != "DNS_ALTERNATIVE_FAILED" {
		t.Fatalf("recovery not attempted or evidence missing: handled=%v lookups=%d err=%v plan=%+v", handled, lookups, err, got)
	}
	if got.Destination.IsValid() || len(got.DirectCandidates) != 0 || len(got.RelayCandidates) != 0 {
		t.Fatalf("loopback leaked back into fallback candidates: %+v", got)
	}
}
