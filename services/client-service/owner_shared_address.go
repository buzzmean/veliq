package clientservice

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/routing"
	wp "github.com/buzzmean/veliq/platform/windows"
)

const sharedOwnerRelay = "owner_shared_address"

func sharedOwnerAddress(d wp.Decision) bool {
	return d.Block && d.BlockOnFailure && d.Policy.Action == flowpolicy.Block &&
		d.Policy.Source == "anticheat_safe_mode" && d.Policy.Reason == pauseAddress
}

func sharedOwnerPolicy() flowpolicy.Result {
	return flowpolicy.Result{Action: flowpolicy.RelayRequired, RelayID: "VPS-01", Fallback: flowpolicy.Required,
		Source: sharedOwnerRelay, Reason: "shared public address during capture pause; authenticated relay only"}
}

// Each address must independently pass the original policy. Count distinct A
// records, not AAAA records or duplicates, against the work budget. A shared
// address is never eligible for DIRECT, even if the relay is unavailable.
func (c *Controller) ownerAddressPlan(id wp.ProcessIdentity, t wp.Tuple, q browserproxy.Request, first wp.Decision, addresses []netip.Addr) (wp.Decision, netip.AddrPort, uint8) {
	dst := t.Destination
	var seen [8]netip.Addr
	seen[0] = dst.Addr()
	count := 1
	relay := first.Network != ""
	for _, addr := range addresses {
		addr = addr.Unmap()
		if !addr.Is4() {
			continue
		}
		if !browserproxy.PublicDNSAddress(addr) {
			relay = false
			continue
		}
		if slices.Contains(seen[:count], addr) {
			continue
		}
		if count == len(seen) {
			// Incomplete coverage cannot establish a shared-only set.
			return first, dst, uint8(count + 1)
		}
		seen[count] = addr
		count++
		t.Destination = netip.AddrPortFrom(addr, q.Port)
		d := c.classifyRequest(id, t, &q)
		if !d.Block && !d.BlockOnFailure && !d.Deferred && d.ResolveDomain == nil &&
			ordinaryOwnerDirect(d.Policy) && d.Route.Direct() && !d.Route.Local() {
			return d, t.Destination, uint8(count)
		}
		relay = relay && sharedOwnerAddress(d) && d.Network == first.Network
	}
	if relay {
		if _, ok := c.sharedOwnerScope(id, q, first.Network, dst); ok {
			return wp.Decision{Network: first.Network, Policy: sharedOwnerPolicy(), BlockOnFailure: true}, dst, uint8(count)
		}
	}
	return first, dst, uint8(count)
}

func (c *Controller) sharedOwnerScope(id wp.ProcessIdentity, q browserproxy.Request, network string, dst netip.AddrPort) (profilesResult, bool) {
	if network == "" || q.Owner.Profile != "owner-system-passthrough" || q.Owner.PID != id.PID ||
		q.Owner.Birth != id.CreationTime || q.Owner.Exe != id.Path || !q.Source.Addr().IsLoopback() || q.Source.Port() == 0 ||
		q.Ingress != "PAC_CONNECT" || !q.Secure || q.HintOnly || q.OriginAmbiguous || q.Port != 443 ||
		dst.Port() != q.Port || !browserproxy.PublicDNSAddress(dst.Addr()) || !browserproxy.ValidPublicDNSName(q.Host) ||
		c.antiCheat == nil || !c.activationNetworkAllowed() || c.cs2RestrictedOrigin(q.Host) {
		return profilesResult{}, false
	}
	status := c.antiCheat.view.Load()
	p, ok := discoveredApplication(id)
	if !ok || !status.Active || !status.Suspended || !automaticApplication(p) ||
		c.antiCheat.hard[p.Name] || c.antiCheat.strict[p.Name] || !c.relayConnected() {
		return profilesResult{}, false
	}
	cur := c.captureAutomaticScope(profilesResult{profile: p, id: id, network: network, enabled: true})
	return cur, c.automaticScopeCurrent(cur)
}

// Re-resolve the exact CONNECT authority and recheck identity after DNS.
// Return the actual validated destination even if the answer order changed.
func (c *Controller) openSharedOwnerPlan(ctx context.Context, q browserproxy.Request, plan browserproxy.Plan) (net.Conn, browserproxy.Plan, error) {
	fresh, err := c.authorityPlan(ctx, q)
	if err != nil || fresh.Enabled != plan.Enabled || fresh.Network != plan.Network || fresh.Policy != plan.Policy {
		return nil, plan, errors.New("OWNER_PROXY_APPLICATION_POLICY_CHANGED")
	}
	id, err := c.authorityCurrent(q)
	if err != nil {
		return nil, plan, err
	}
	conn, err := c.openSharedOwner(ctx, id, q, fresh)
	return conn, fresh, err
}

// Called only after authorityCurrent and a fresh authorityPlan. Use the same
// implicit relay admission, quota and byte accounting as native AUTO traffic.
func (c *Controller) openSharedOwner(ctx context.Context, id wp.ProcessIdentity, q browserproxy.Request, plan browserproxy.Plan) (net.Conn, error) {
	if !plan.Enabled || plan.Policy != sharedOwnerPolicy() {
		return nil, errors.New("OWNER_PROXY_APPLICATION_POLICY_CHANGED")
	}
	cur, ok := c.sharedOwnerScope(id, q, plan.Network, plan.Destination)
	if !ok {
		return nil, errAutomaticScopeChanged
	}
	d := applyFlowResult(cur.profile, wp.Decision{}, plan.Policy, plan.Network, c.Local)
	f := routing.Flow{Protocol: "tcp", Source: q.Source, Destination: plan.Destination, PID: id.PID,
		ProcessPath: id.Path, ApplicationID: cur.profile.ID, Network: plan.Network,
		OriginDomain: q.Host, OriginService: c.browserOriginPolicy(q.Host).Group, OriginReason: sharedOwnerRelay, PinnedPolicy: d.Flow.PinnedPolicy}
	conn, err := c.Engine.OpenTCP(ctx, f)
	if err != nil {
		return nil, err
	}
	if !c.activationNetworkAllowed() || !c.automaticScopeCurrent(cur) {
		_ = conn.Close()
		return nil, errAutomaticScopeChanged
	}
	return conn, nil
}
