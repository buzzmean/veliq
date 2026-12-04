package clientservice

import (
	"net/netip"
	"testing"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/profiles"
	"github.com/buzzmean/veliq/core/routing"
)

func TestBrowserRelayBalanceSpreadsOnlyComparableRelays(t *testing.T) {
	var r browserRelayBalance
	counts := map[string]int{}
	for i := 0; i < 80; i++ {
		order := r.order([]browserRelayCandidate{{"FI", "a", 25}, {"NL", "b", 29}, {"DE", "c", 100}})
		if len(order) != 2 || order[0].id == "DE" || order[1].id == "DE" || order[0].id == order[1].id {
			t.Fatal(order)
		}
		counts[order[0].id]++
	}
	if counts["FI"] <= counts["NL"] || counts["NL"] == 0 {
		t.Fatal(counts)
	}
}

func TestBrowserRelayBalancePreservesPolicyAndExactFallback(t *testing.T) {
	base := &routing.Policy{Route: routing.Route{RelayID: legacyBrowserRelay}, ImplicitRelay: true, BlockOnFailure: true}
	f := routing.Flow{PinnedPolicy: base}
	out := withBrowserRelayOrder(f, []browserRelayCandidate{{"FI", "a", 25}, {"NL", "b", 29}})
	p := out.PinnedPolicy
	if p == base || !p.BlockOnFailure || !p.ExactRelay || p.RelayAddress != "a" || p.Route.RelayID != "FI" ||
		len(p.Backups) != 2 || p.Backups[0].RelayID != "NL" || p.ExactBackupAddresses["NL"] != "b" || p.Backups[1].RelayID != legacyBrowserRelay || base.Route.RelayID != legacyBrowserRelay {
		t.Fatal(p)
	}
	if withBrowserRelayOrder(f, nil).PinnedPolicy != base {
		t.Fatal("no proof changed old route")
	}
}

func TestBrowserRelayBalanceDoesNotExtendRoutingAuthority(t *testing.T) {
	cur := profilesResult{enabled: true, network: "current", profile: profiles.Profile{Mode: profiles.Auto, Executables: []string{"chrome.exe"}}}
	q := browserproxy.Request{Host: "example.com", Port: 443}
	plan := browserproxy.Plan{Policy: flowpolicy.Result{Action: flowpolicy.RelayRequired, RelayID: legacyBrowserRelay}}
	f := routing.Flow{Destination: netip.MustParseAddrPort("93.184.216.34:443"), PinnedPolicy: &routing.Policy{Route: routing.Route{RelayID: legacyBrowserRelay}, ImplicitRelay: true, BlockOnFailure: true}}
	if !browserRelayBalanceAllowed(cur, q, plan, f) {
		t.Fatal("eligible browser rejected")
	}
	for _, tc := range []struct {
		name  string
		alter func(*profilesResult, *browserproxy.Request, *browserproxy.Plan, *routing.Flow)
	}{
		{"manual", func(c *profilesResult, _ *browserproxy.Request, _ *browserproxy.Plan, _ *routing.Flow) {
			c.profile.Mode = profiles.Manual
		}},
		{"protected", func(_ *profilesResult, q *browserproxy.Request, _ *browserproxy.Plan, _ *routing.Flow) {
			q.Host = "chatgpt.com"
		}},
		{"dns", func(_ *profilesResult, q *browserproxy.Request, _ *browserproxy.Plan, _ *routing.Flow) {
			q.Host = "dns.google"
		}},
		{"local", func(_ *profilesResult, _ *browserproxy.Request, _ *browserproxy.Plan, f *routing.Flow) {
			f.Destination = netip.MustParseAddrPort("192.168.1.1:443")
		}},
		{"direct", func(_ *profilesResult, _ *browserproxy.Request, p *browserproxy.Plan, _ *routing.Flow) {
			p.Policy.Action = flowpolicy.Direct
		}},
		{"local-strategy", func(_ *profilesResult, _ *browserproxy.Request, p *browserproxy.Plan, _ *routing.Flow) {
			p.Policy.Action = flowpolicy.DirectPlus
		}},
		{"explicit", func(_ *profilesResult, _ *browserproxy.Request, p *browserproxy.Plan, _ *routing.Flow) {
			p.Policy.RuleID = "manual"
		}},
		{"ambiguous", func(_ *profilesResult, q *browserproxy.Request, _ *browserproxy.Plan, _ *routing.Flow) {
			q.HintOnly = true
		}},
		{"off", func(c *profilesResult, _ *browserproxy.Request, _ *browserproxy.Plan, _ *routing.Flow) {
			c.enabled = false
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cc, qq, pp, ff := cur, q, plan, f
			tc.alter(&cc, &qq, &pp, &ff)
			if browserRelayBalanceAllowed(cc, qq, pp, ff) {
				t.Fatal("extended route authority")
			}
		})
	}
}
