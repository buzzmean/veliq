package clientservice

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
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
		// Защищённое имя с подменённым локальным DNS-ответом также требует
		// разрешения через релей. Числовые адреса LAN сохраняют свой маршрут.
		if !local && !domestic && c.forceRelayHost(host) {
			for _, addr := range addresses {
				if routing.LocalDestination(addr.Unmap()) {
					addresses = nil
					break
				}
			}
		}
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
	if network == "" {
		network = c.gameMeasurementNetwork()
	}
	nodes := c.relayCandidates(network)
	host := strings.TrimSuffix(strings.ToLower(q.Host), ".")
	var failures error
	for _, n := range nodes {
		key := relayCooldownKey{network, host, n.id, n.address}
		// A resolver OPEN failure says nothing about another resolver or
		// the service itself. A real origin cooldown still gates both.
		if reason == "force_relay_dns" {
			if c.forceRelayCooldown.active(key, time.Now()) {
				continue
			}
			key.host += "\x00dns:" + dst.String()
		}
		if c.forceRelayCooldown.active(key, time.Now()) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !c.activationNetworkAllowed() {
			return nil, errors.New("force relay unavailable")
		}
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		conn, err := c.Engine.OpenTCP(attempt, routing.Flow{PID: q.Owner.PID, ProcessPath: q.Owner.Exe, ApplicationID: q.Owner.Profile, Source: q.Source, Destination: dst, OriginDomain: q.Host, OriginReason: reason, Network: network,
			PinnedPolicy: &routing.Policy{Route: routing.Route{RelayID: n.id}, ExactRelay: true, RelayAddress: n.address, BlockOnFailure: true}})
		cancel()
		if err == nil {
			if !q.Secure && reason == "force_relay" && q.Ingress != "NATIVE_TCP" {
				return &httpRelayConn{Conn: conn, relayID: n.id, onLimited: func() { c.forceRelayCooldown.record(key, time.Now()) }}, nil
			}
			return conn, nil
		}
		if errors.Is(err, routing.ErrFlowExists) || errors.Is(err, routing.ErrLimit) {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		c.forceRelayCooldown.record(key, time.Now())
		failures = errors.Join(failures, err)
	}
	return nil, errors.Join(errors.New("force relay unavailable"), failures)
}

type relayCandidate struct{ id, address string }

func (c *Controller) relayCandidates(network string) []relayCandidate {
	c.relayPrimary.mu.Lock()
	address := c.relayPrimary.primary
	c.relayPrimary.mu.Unlock()
	nodes := []relayCandidate{}
	if address != "" {
		nodes = append(nodes, relayCandidate{primaryRelayID, address})
	}
	for _, score := range c.Selector.HealthyRelays(time.Now(), network) {
		if score.ID != primaryRelayID && score.Measurement.RouteAddress != "" {
			nodes = append(nodes, relayCandidate{score.ID, score.Measurement.RouteAddress})
		}
	}
	return nodes
}

type relayCooldownKey struct{ network, host, id, address string }
type relayCooldowns struct {
	mu    sync.Mutex
	until map[relayCooldownKey]time.Time
}

func (c *relayCooldowns) active(key relayCooldownKey, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return now.Before(c.until[key])
}
func (c *relayCooldowns) record(key relayCooldownKey, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.until == nil {
		c.until = make(map[relayCooldownKey]time.Time)
	}
	if len(c.until) >= 256 {
		var oldest relayCooldownKey
		var expiry time.Time
		for k, t := range c.until {
			if expiry.IsZero() || t.Before(expiry) {
				oldest, expiry = k, t
			}
		}
		delete(c.until, oldest)
	}
	c.until[key] = now.Add(time.Minute)
}

// Читаем только начало открытого HTTP-ответа; запрос и ответ передаются один раз.
type httpRelayConn struct {
	net.Conn
	relayID   string
	prefix    [13]byte
	used      int
	onLimited func()
}

func (c *httpRelayConn) BoundRelayID() string { return c.relayID }

func (c *httpRelayConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.used < len(c.prefix) {
		c.used += copy(c.prefix[c.used:], p[:n])
		if c.used == len(c.prefix) && (bytes.Equal(c.prefix[:], []byte("HTTP/1.1 429 ")) || bytes.Equal(c.prefix[:], []byte("HTTP/1.0 429 "))) {
			c.onLimited()
		}
	}
	return n, err
}
