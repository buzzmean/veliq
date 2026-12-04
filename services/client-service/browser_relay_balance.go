package clientservice

import (
	"context"
	"math"
	"sort"
	"sync/atomic"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/profiles"
	"github.com/buzzmean/veliq/core/routing"
	"github.com/buzzmean/veliq/core/transport"
)

const legacyBrowserRelay = "VPS-01"

type browserRelayBalance struct{ next atomic.Uint64 }

type browserRelayCandidate struct {
	id, address string
	score       float64
}

// Select among near-equal healthy relays; a substantially worse link can never
// win the primary slot. Explicit fallbacks stay inside the authenticated pool.
func (r *browserRelayBalance) order(nodes []browserRelayCandidate) []browserRelayCandidate {
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].score == nodes[j].score {
			return nodes[i].id < nodes[j].id
		}
		return nodes[i].score < nodes[j].score
	})
	if len(nodes) == 0 {
		return nil
	}
	var weights []uint64
	var total uint64
	for _, n := range nodes {
		delta := n.score - nodes[0].score
		if delta > 32 {
			break
		}
		w := uint64(max(1, 8-int(delta/4)))
		weights, total = append(weights, w), total+w
	}
	ticket := (r.next.Add(1) - 1) % total
	chosen := 0
	for i, w := range weights {
		if ticket < w {
			chosen = i
			break
		}
		ticket -= w
	}
	out := []browserRelayCandidate{nodes[chosen]}
	for i := range weights {
		if i != chosen {
			return append(out, nodes[i])
		}
	}
	return out
}

func browserRelayBalanceAllowed(cur profilesResult, q browserproxy.Request, plan browserproxy.Plan, f routing.Flow) bool {
	p := f.PinnedPolicy
	if cur.routingDisabled || !cur.enabled || cur.network == "" || cur.profile.Mode != profiles.Auto || cur.profile.Trial != nil ||
		cur.profile.RelayID != "" || !browserAuto(cur.profile) || p == nil || p.Block || !p.ImplicitRelay || p.ExactRelay ||
		p.Route.RelayID != legacyBrowserRelay || plan.Policy.RuleID != "" || plan.Policy.Source == "rule" ||
		q.Host == "" || q.HintOnly || q.OriginAmbiguous || (q.Port != 443 && q.Port != 80) || !f.Destination.IsValid() ||
		routing.LocalDestination(f.Destination.Addr()) || protectedBrowserDomain(q.Host) ||
		plan.YouTubeLocalGeneration != 0 {
		return false
	}
	// Keep Secure DNS on its existing route and do not rewrite explicit
	// origin rules even when a built-in fallback supplied their decision.
	if browserproxy.KnownDoHEndpoint(q.Host, f.Destination) ||
		(plan.Policy.Action != flowpolicy.Relay && plan.Policy.Action != flowpolicy.RelayRequired) {
		return false
	}
	_, explicit := flowpolicy.Evaluate(cur.profile.Rules, flowpolicy.Input{Protocol: "tcp", Domain: q.Host, Destination: f.Destination, Network: cur.network})
	return !explicit
}

func (c *Controller) balanceBrowserRelay(ctx context.Context, cur profilesResult, q browserproxy.Request, plan browserproxy.Plan, f routing.Flow, now time.Time) routing.Flow {
	if routing.ExistingFlow(ctx) || c.fleet == nil || c.fleet.Enabled() || !browserRelayBalanceAllowed(cur, q, plan, f) {
		return f
	}
	type candidatePool struct {
		id, address string
		pool        *transport.Pool
	}
	c.mu.Lock()
	var candidates []candidatePool
	for id, s := range c.acceptanceRelays {
		if id != legacyBrowserRelay && id != primaryRelayID && s.address != "" && c.relayPools[id] != nil {
			candidates = append(candidates, candidatePool{id, s.address, c.relayPools[id]})
		}
	}
	c.mu.Unlock()
	var eligible []browserRelayCandidate
	for _, v := range candidates {
		score, ok := c.Selector.AuthenticatedRelayScore(v.id, v.address, cur.network, now)
		if !ok {
			continue
		}
		pressure, ok := v.pool.SelectionPressure(now)
		if !ok || math.IsNaN(pressure) {
			continue
		}
		eligible = append(eligible, browserRelayCandidate{v.id, v.address, score + 35*pressure})
	}
	return withBrowserRelayOrder(f, c.browserRelayBalance.order(eligible))
}

func withBrowserRelayOrder(f routing.Flow, order []browserRelayCandidate) routing.Flow {
	if len(order) == 0 {
		return f
	}
	p := *f.PinnedPolicy
	p.Route = routing.Route{RelayID: order[0].id}
	p.ExactRelay, p.RelayAddress = true, order[0].address
	p.LegacyBalanceFallback = legacyBrowserRelay
	p.Backups = nil
	p.ExactBackupAddresses = nil
	if len(order) > 1 {
		p.Backups = append(p.Backups, routing.Route{RelayID: order[1].id})
		p.ExactBackupAddresses = map[string]string{order[1].id: order[1].address}
	}
	p.Backups = append(p.Backups, routing.Route{RelayID: legacyBrowserRelay})
	// Neither explicit relay-only policy nor its block-on-failure bit is weakened.
	f.PinnedPolicy = &p
	return f
}
