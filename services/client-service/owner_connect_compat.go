package clientservice

import (
	"net/netip"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/gameudp"
	wp "github.com/buzzmean/veliq/platform/windows"
)

// A native TLS flow must fail closed until its origin is known. Authenticated
// CONNECT already supplied the hostname. Resolve only that provisional guard
// and keep all capture, probing and local transport callbacks out of the plan.
func (c *Controller) compatibleOwnerConnect(id wp.ProcessIdentity, t wp.Tuple, q browserproxy.Request, d, safe wp.Decision) wp.Decision {
	if d.Block || t.Protocol != "tcp" ||
		q.Ingress != "PAC_CONNECT" || !q.Secure || q.Port != 443 || q.HintOnly || q.OriginAmbiguous ||
		q.Owner.PID != id.PID || q.Owner.Birth != id.CreationTime || q.Owner.Exe != id.Path {
		return safe
	}
	name := exeName(id.Path)
	if c.antiCheat.hard[name] || c.antiCheat.strict[name] || !c.antiCheat.view.Load().Active {
		return safe
	}
	host, err := browserproxy.CanonicalHost(q.Host)
	if err != nil || host != q.Host {
		return safe
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return safe
	}
	p, ok := c.automaticProfile(id)
	if !ok || p.ID != d.Flow.ApplicationID {
		return safe
	}
	// The capture-only fallback may select DIRECT for an optional relay.
	// An authenticated CONNECT already uses the user-mode listener. Keep
	// its original relay and fallback, never any native capture callbacks.
	if !safe.Block {
		if gameudp.IsKnownExecutable(name) || !c.antiCheat.view.Load().Suspended || q.Owner.Profile != p.ID || q.Owner.PID == 0 || q.Owner.Birth == 0 || q.Owner.Exe == "" ||
			t.Source != q.Source || t.Destination.Port() != q.Port || directOnlyFlow(t) {
			return safe
		}
		final := d
		if d.ResolveDomain != nil {
			final = d.ResolveDomain(host)
		}
		r := final.Policy
		mandatory := final.BlockOnFailure || r.Action == flowpolicy.RelayRequired || r.Fallback == flowpolicy.Required || r.Fallback == flowpolicy.FailBlock
		// A domain-specific restriction can be stricter than the IP-level
		// default. Never turn such a restriction into the capture fallback.
		if final.Block || r.Action == flowpolicy.Block || mandatory {
			safe = wp.Decision{Block: true, BlockOnFailure: true, Policy: flowpolicy.Result{Action: flowpolicy.Block, Fallback: flowpolicy.FailBlock, Source: "anticheat_safe_mode"}}
		}
		optionalRelay := r.Action == flowpolicy.Relay && !final.BlockOnFailure && r.Fallback == flowpolicy.FailOpen
		requiredRelay := r.Action == flowpolicy.RelayRequired && final.BlockOnFailure && r.Fallback == flowpolicy.Required
		if (!optionalRelay && !requiredRelay) || final.Block || r.RelayID == "" || final.Route.RelayID != r.RelayID ||
			final.ProbeDirect || final.Local != nil || final.LocalStrategyID != "" || final.GameUDP != nil || final.DNSExchange != nil ||
			final.Deferred || final.ResolveDomain != nil {
			return safe
		}
		return wp.Decision{Policy: r, Network: final.Network, Route: final.Route, BlockOnFailure: final.BlockOnFailure}
	}
	// Even an unrelated domain rule defers an otherwise mandatory relay.
	// Resolve it for this verified CONNECT only. Never transfer capture
	// callbacks, promote DIRECT, or change a blocked domain to a relay.
	if d.Deferred && d.BlockOnFailure && d.ResolveDomain != nil &&
		d.OpenDeferred == nil && d.Policy.Action == flowpolicy.RelayRequired &&
		d.Policy.Fallback == flowpolicy.Required && d.Route.RelayID != "" &&
		d.Policy.RelayID == d.Route.RelayID && c.antiCheat.view.Load().Suspended &&
		q.Owner.Profile == p.ID && q.Owner.PID != 0 && q.Owner.Birth != 0 && q.Owner.Exe != "" &&
		!gameudp.IsKnownExecutable(name) && !directOnlyFlow(t) && t.Source == q.Source && t.Destination.Port() == q.Port &&
		!browserAuto(p) && !riotAuto(p) && p.Trial == nil {
		final := d.ResolveDomain(host)
		r := final.Policy
		if !final.Block && final.BlockOnFailure && r.Action == flowpolicy.RelayRequired && r.Fallback == flowpolicy.Required &&
			r.RelayID != "" && final.Route.RelayID == r.RelayID && !final.ProbeDirect && final.Local == nil &&
			final.LocalStrategyID == "" && final.GameUDP == nil && final.DNSExchange == nil && !final.Deferred && final.OpenDeferred == nil && final.ResolveDomain == nil {
			return wp.Decision{Policy: r, Network: final.Network, Route: final.Route, BlockOnFailure: true}
		}
		return safe
	}
	if !d.Deferred || !d.BlockOnFailure || d.ResolveDomain == nil || d.OpenDeferred == nil || !automaticApplication(p) {
		return safe
	}
	final := d.ResolveDomain(host)
	if final.Block || final.Deferred || final.ResolveDomain != nil || final.ProbeDirect ||
		final.Local != nil || final.LocalStrategyID != "" || final.DNSExchange != nil || final.GameUDP != nil || final.OriginDomain != host {
		return safe
	}
	r := final.Policy
	switch r.Action {
	case flowpolicy.Direct:
		// A successful DIRECT observation changes the source, not the route.
		// Only retain that decision for an authenticated, unpinned AUTO request.
		learned := r.Source == "learned" && r.RuleID == "" && r.RelayID == "" && r.Strategy == "" &&
			p.RelayID == "" && p.Fallback == "" && len(p.Rules) == 0 && !d.Block &&
			d.Policy.Action == flowpolicy.Direct && d.Policy.Fallback == flowpolicy.FailOpen &&
			(d.Policy.Source == "auto_direct_default" || d.Policy.Source == "learned") &&
			d.Route.Direct() && !d.Route.Local() && t.Source == q.Source && t.Destination.Port() == q.Port &&
			c.antiCheat.view.Load().Suspended && !directOnlyFlow(t)
		// Record only the first failed guard. Preserve short-circuit order.
		var blocked string
		switch {
		case final.BlockOnFailure:
			blocked = pauseStrictFallback
		case (r.Source != "auto_direct_default" && !learned) || r.Fallback != flowpolicy.FailOpen || !final.Route.Direct():
			blocked = pauseRoute
		case c.cs2RestrictedOrigin(host):
			blocked = pauseOrigin
		case c.directProxyRestrictedAddress(p, t):
			blocked = pauseAddress
		}
		if blocked != "" {
			safe.Policy.Reason = blocked
			// Only the provisional restriction on a single shared address
			// may carry the network of an otherwise ordinary discovery flow.
			// Never carry an exception for a profile, rule or strict fallback.
			if blocked == pauseAddress && p.AppPreset == "automatic-discovery" &&
				p.RelayID == "" && p.Fallback == "" && len(p.Rules) == 0 &&
				ordinaryOwnerDirect(d.Policy) && ordinaryOwnerDirect(r) &&
				d.Route.Direct() && !d.Route.Local() && !final.Route.Local() &&
				t.Source == q.Source && t.Destination.Port() == q.Port &&
				!directOnlyFlow(t) && c.antiCheat.view.Load().Suspended {
				safe.Network = final.Network
			}
			return safe
		}
	case flowpolicy.RelayRequired:
		if !final.BlockOnFailure || r.Fallback != flowpolicy.Required || r.RelayID == "" || r.RelayID != final.Route.RelayID {
			return safe
		}
	default:
		return safe
	}
	// authorityOpen rechecks ownership and policy and builds its own pinned flow.
	return wp.Decision{Policy: r, Network: final.Network, Route: final.Route, BlockOnFailure: final.BlockOnFailure}
}

// The local listener is verified periodically. A live service alone does not prove
// that the proxy is listening, nor does listening prove a remote exchange.
func (c *Controller) localListenerReady(now time.Time) bool {
	s := c.browser.authority.published.Load()
	if s == nil || !s.localReady || s.reason != "" || s.server == nil || s.verifiedAt.IsZero() {
		return false
	}
	age := now.Sub(s.verifiedAt)
	return age >= 0 && age <= 15*time.Second && s.server.Listening()
}
