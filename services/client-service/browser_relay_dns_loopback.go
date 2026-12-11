package clientservice

import (
	"context"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
)

// Scope the DNS recovery exception to known relay groups; ordinary loopback
// and LAN routing, IP literals and ambiguous origins keep their own policies.
func browserRelayDNSLoopback(q browserproxy.Request, current profilesResult, plan browserproxy.Plan) bool {
	return current.enabled && !current.routingDisabled && q.Secure && !q.HintOnly && !q.OriginAmbiguous &&
		plan.Destination.Addr().Unmap().IsLoopback() && browserproxy.ValidPublicDNSName(q.Host) &&
		plan.Policy.Action == flowpolicy.RelayRequired && plan.Policy.Source == "browser_known_relay_group"
}

func (c *Controller) recoverBrowserRelayDNSLoopback(ctx context.Context, q browserproxy.Request, current profilesResult, plan browserproxy.Plan) (browserproxy.Plan, bool, error) {
	if !browserRelayDNSLoopback(q, current, plan) {
		return plan, false, nil
	}
	// The loopback system-DNS address is neither a probe nor a data candidate.
	base := browserproxy.Plan{Network: current.network, Enabled: current.enabled, Policy: plan.Policy, Probe: "NOT_PROBED"}
	recovered, ok := c.recoverBrowserDNS(ctx, q, current, base)
	if !ok {
		return recovered, true, browserproxy.ErrOriginDNS
	}
	return recovered, true, nil
}
