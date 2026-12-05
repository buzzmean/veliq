package clientservice

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/originpolicy"
	"github.com/buzzmean/veliq/core/routing"
)

func (c *Controller) forceRelayHost(host string) bool {
	if originpolicy.ForceRelay(host) {
		return true
	}
	rule := c.browserOriginPolicy(host)
	return rule.Group == "force-relay" && rule.Kind == "RELAY"
}

func localProxyName(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local")
}
func (c *Controller) proxyPriorityPlan(ctx context.Context, q browserproxy.Request, enabled bool, network string) (browserproxy.Plan, bool, error) {
	if !enabled || q.HintOnly || q.OriginAmbiguous {
		return browserproxy.Plan{}, false, nil
	}
	host := strings.ToLower(strings.TrimSuffix(q.Host, "."))
	ip, ipErr := netip.ParseAddr(strings.Trim(host, "[]"))
	local := ipErr == nil && routing.LocalDestination(ip) || localProxyName(host)
	domestic := domesticBrowserHost(host)
	if !local && !domestic && !c.forceRelayHost(host) {
		return browserproxy.Plan{}, false, nil
	}
	canonical, err := browserproxy.CanonicalHost(host)
	if err != nil {
		return browserproxy.Plan{}, true, err
	}
	p := browserproxy.Plan{Enabled: true, Network: network, FirstFlightManaged: true}
	addresses := []netip.Addr{ip}
	if ipErr != nil {
		resolver := c.BrowserResolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		lookup, cancel := context.WithTimeout(ctx, 2*time.Second)
		addresses, err = resolver.LookupNetIP(lookup, "ip", canonical)
		cancel()
		if err != nil || len(addresses) == 0 {
			if domestic || local || ctx.Err() != nil {
				return browserproxy.Plan{}, true, browserproxy.ErrOriginDNS
			}
			// A forced relay only accepts numeric destinations. Recover a public
			// origin address using authenticated DoH over that same primary.
			resolve := c.BrowserAlternativeDNS
			if resolve == nil {
				resolve = browserproxy.NewDoHResolver().Lookup
			}
			answer, resolveErr := resolve(ctx, canonical, func(attempt context.Context, dst netip.AddrPort) (net.Conn, error) {
				return c.openForceRelay(attempt, q, dst, network, "force_relay_dns")
			})
			if resolveErr != nil || len(answer.Addresses) == 0 {
				return browserproxy.Plan{Probe: "FORCE_RELAY_DNS_FAILED"}, true, errors.Join(browserproxy.ErrOriginDNS, resolveErr)
			}
			for _, addr := range answer.Addresses {
				if !browserproxy.PublicDNSAddress(addr) {
					return browserproxy.Plan{Probe: "FORCE_RELAY_DNS_NONPUBLIC"}, true, browserproxy.ErrOriginDNS
				}
			}
			addresses = answer.Addresses
			p.Probe = "FORCE_RELAY_DNS_RECOVERED"
		}
	}
	for _, addr := range addresses {
		dst := netip.AddrPortFrom(addr.Unmap(), q.Port)
		if !p.Destination.IsValid() || !p.Destination.Addr().Is4() && dst.Addr().Is4() {
			p.Destination = dst
		}
		if domestic || local || routing.LocalDestination(dst.Addr()) {
			p.DirectCandidates = append(p.DirectCandidates, dst)
		}
	}
	if len(p.DirectCandidates) > 0 {
		p.Destination = p.DirectCandidates[0]
		source := "local_direct"
		if domestic {
			source = "domestic_direct"
		}
		p.Policy = flowpolicy.Result{Action: flowpolicy.Direct, Source: source, Fallback: flowpolicy.FailBlock}
	} else {
		p.Policy = flowpolicy.Result{Action: flowpolicy.RelayRequired, RelayID: primaryRelayID, Fallback: flowpolicy.Required, Source: "force_relay"}
	}
	return p, true, nil
}

func priorityProxyPlan(p browserproxy.Plan) bool {
	switch p.Policy.Source {
	case "force_relay", "local_direct", "domestic_direct":
		return true
	}
	return false
}

func (c *Controller) openPriorityProxy(ctx context.Context, q browserproxy.Request, p browserproxy.Plan) (net.Conn, error) {
	if p.Policy.Action == flowpolicy.Direct {
		if p.Policy.Source == "domestic_direct" && domesticBrowserHost(q.Host) || p.Policy.Source == "local_direct" && (localProxyName(q.Host) || routing.LocalDestination(p.Destination.Addr())) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", p.Destination.String())
		}
		return nil, errors.New("direct proxy scope changed")
	}
	if p.Policy.Source != "force_relay" || p.Policy.Action != flowpolicy.RelayRequired {
		return nil, errors.New("invalid force relay plan")
	}
	return c.openForceRelay(ctx, q, p.Destination, p.Network, "force_relay")
}

func (c *Controller) openForceRelay(ctx context.Context, q browserproxy.Request, dst netip.AddrPort, network, reason string) (net.Conn, error) {
	if !c.activationNetworkAllowed() || routing.LocalDestination(dst.Addr()) || !c.forceRelayHost(q.Host) || q.Owner.PID == 0 || q.Owner.Exe == "" || q.Owner.Profile == "" {
		return nil, errors.New("force relay unavailable")
	}
	c.relayPrimary.mu.Lock()
	address := c.relayPrimary.primary
	c.relayPrimary.mu.Unlock()
	if address == "" {
		return nil, errors.New("primary relay not configured")
	}
	return c.Engine.OpenTCP(ctx, routing.Flow{PID: q.Owner.PID, ProcessPath: q.Owner.Exe, ApplicationID: q.Owner.Profile, Source: q.Source, Destination: dst, OriginDomain: q.Host, OriginReason: reason, Network: network,
		PinnedPolicy: &routing.Policy{Route: routing.Route{RelayID: primaryRelayID}, ExactRelay: true, RelayAddress: address, BlockOnFailure: true}})
}
