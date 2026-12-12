package clientservice

import (
	"net/netip"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	wp "github.com/buzzmean/veliq/platform/windows"
)

// A native TLS flow must fail closed until its origin is known. Authenticated
// CONNECT already supplied the hostname. Resolve only that provisional guard
// and keep all capture, probing and local transport callbacks out of the plan.
func (c *Controller) compatibleOwnerConnect(id wp.ProcessIdentity, t wp.Tuple, q browserproxy.Request, d, blocked wp.Decision) wp.Decision {
	if d.Block || !d.Deferred || !d.BlockOnFailure || d.ResolveDomain == nil || d.OpenDeferred == nil ||
		q.Ingress != "PAC_CONNECT" || !q.Secure || q.Port != 443 || q.HintOnly || q.OriginAmbiguous ||
		q.Owner.PID != id.PID || q.Owner.Birth != id.CreationTime || q.Owner.Exe != id.Path {
		return blocked
	}
	name := exeName(id.Path)
	if c.antiCheat.hard[name] || c.antiCheat.strict[name] || !c.antiCheat.view.Load().Active {
		return blocked
	}
	host, err := browserproxy.CanonicalHost(q.Host)
	if err != nil || host != q.Host {
		return blocked
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return blocked
	}
	p, ok := c.automaticProfile(id)
	if !ok || !automaticApplication(p) || p.ID != d.Flow.ApplicationID {
		return blocked
	}
	final := d.ResolveDomain(host)
	if final.Block || final.Deferred || final.ResolveDomain != nil || final.ProbeDirect ||
		final.Local != nil || final.LocalStrategyID != "" || final.DNSExchange != nil || final.GameUDP != nil || final.OriginDomain != host {
		return blocked
	}
	r := final.Policy
	switch r.Action {
	case flowpolicy.Direct:
		if final.BlockOnFailure || r.Source != "auto_direct_default" || r.Fallback != flowpolicy.FailOpen ||
			!final.Route.Direct() || c.cs2RestrictedOrigin(host) || c.directProxyRestrictedAddress(p, t) {
			return blocked
		}
	case flowpolicy.RelayRequired:
		if !final.BlockOnFailure || r.Fallback != flowpolicy.Required || r.RelayID == "" || r.RelayID != final.Route.RelayID {
			return blocked
		}
	default:
		return blocked
	}
	// authorityOpen rechecks ownership and policy and builds its own pinned flow.
	return wp.Decision{Policy: r, Network: final.Network, Route: final.Route, BlockOnFailure: final.BlockOnFailure}
}
