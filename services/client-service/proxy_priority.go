package clientservice

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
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
	service := c.browserOriginPolicy(q.Host).Group
	if reason == "force_relay_dns" {
		service = "dns"
	}
	nodes := c.relayCandidates(network)
	host := strings.TrimSuffix(strings.ToLower(q.Host), ".")
	var failures error
	dnsSuffix := ""
	if reason == "force_relay_dns" {
		dnsSuffix = "\x00dns:" + dst.String()
	}
	split := false
	for i, n := range nodes {
		key, ready := c.forceRelayCooldown.ready(network, host, n, dnsSuffix, time.Now())
		if !ready {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !c.activationNetworkAllowed() {
			return nil, errors.New("force relay unavailable")
		}
		budget := 2 * time.Second
		// The resolver's budget also covers TLS and the HTTP exchange.
		// Leave time for a second OPEN on the dedicated TLS path. Existing
		// CONNECT callers retain their original per-origin deadline.
		// Split only once, never after returning a connection to the caller.
		if deadline, ok := ctx.Deadline(); ok && !split && (dnsSuffix != "" || q.Ingress == "CONTINUITY_TLS") {
			for _, next := range nodes[i+1:] {
				if _, ready := c.forceRelayCooldown.ready(network, host, next, dnsSuffix, time.Now()); ready {
					share := time.Until(deadline) / 2
					if dnsSuffix != "" {
						share = time.Until(deadline) / 3
					}
					budget = min(budget, share)
					split = true
					break
				}
			}
		}
		attempt, cancel := context.WithTimeout(ctx, budget)
		conn, err := c.Engine.OpenTCP(attempt, routing.Flow{PID: q.Owner.PID, ProcessPath: q.Owner.Exe, ApplicationID: q.Owner.Profile, Source: q.Source, Destination: dst, OriginDomain: q.Host, OriginService: service, OriginReason: reason, Network: network,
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
		// A temporary path failure must not mask a newly authenticated
		// connection for a full minute. The 429/service timer is separate.
		c.forceRelayCooldown.hold(key, time.Now(), 3*time.Second)
		failures = errors.Join(failures, err)
	}
	return nil, errors.Join(errors.New("force relay unavailable"), failures)
}

type relayCandidate struct{ id, address string }

// HTTPS continuity and update channels use exact authenticated endpoints,
// never the logical VPS-01 alias. Share the signed pair's hysteresis with
// ordinary traffic. A reachable standby need not wait for a new echo sample
// after a network transition. Preserve cold candidates for session recovery.
func (c *Controller) relayCandidates(network string) []relayCandidate {
	c.relayPrimary.mu.Lock()
	provider, address := c.relayPrimary.provider, c.relayPrimary.primary
	c.relayPrimary.mu.Unlock()

	var preferred, backup relayCandidate
	var firstLive, secondLive bool
	if provider != nil {
		first, id, firstAddr, second, otherID, secondAddr := provider.order()
		preferred = relayCandidate{id, firstAddr}
		backup = relayCandidate{otherID, secondAddr}
		firstLive = first != nil && first.Healthy()
		secondLive = second != nil && second.Healthy()
	} else if address != "" {
		preferred, firstLive = relayCandidate{primaryRelayID, address}, true
	}

	now := time.Now()
	ranked := c.Selector.HealthyRelays(now, network)
	nodes := make([]relayCandidate, 0, 2+len(ranked))
	add := func(n relayCandidate) {
		if n.id == "" || n.id == "DIRECT" || n.address == "" {
			return
		}
		for _, old := range nodes {
			if old.id == n.id {
				return
			}
		}
		nodes = append(nodes, n)
	}
	// A cold primary cannot precede a ready measured path. Address changes
	// are additionally checked atomically by Engine.reserve on every OPEN.
	if firstLive {
		add(preferred)
	}
	var cold []relayCandidate
	for _, score := range ranked {
		if score.ID == primaryRelayID || score.ID == backup.id || score.ID == preferred.id {
			continue
		}
		candidate := relayCandidate{score.ID, score.Measurement.RouteAddress}
		c.mu.Lock()
		source, known := c.acceptanceRelays[score.ID]
		c.mu.Unlock()
		if known {
			// A stale echo from the old address must not shadow a fresh
			// authenticated session with the same ID at its new address.
			if source.address != candidate.address {
				continue
			}
			if !sessionConnected(source.session) {
				cold = append(cold, candidate)
				continue
			}
		}
		add(candidate)
	}
	if secondLive {
		add(backup)
	}
	// Authenticated TCP sessions can still be healthy while the echo
	// service is down. Only take addresses from the current signed config.
	// Do not widen the managed fleet's admission set.
	if !c.fleet.Enabled() && (!firstLive || !secondLive || len(nodes) == 0) {
		c.mu.Lock()
		candidates := make(map[string]acceptanceRelaySource, len(c.acceptanceRelays))
		for id, source := range c.acceptanceRelays {
			if source.address != "" && id != preferred.id && id != backup.id && id != primaryRelayID {
				candidates[id] = source
			}
		}
		c.mu.Unlock()
		var ids []string
		for id, source := range candidates {
			if sessionConnected(source.session) {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		for _, id := range ids {
			add(relayCandidate{id, candidates[id].address})
		}
	}
	add(preferred)
	if secondLive || provider != nil && provider.standby != nil {
		add(backup)
	}
	for _, node := range cold {
		add(node)
	}
	return nodes
}

type relayCooldownKey struct{ network, host, id, address string }
type relayCooldowns struct {
	mu    sync.Mutex
	until map[relayCooldownKey]time.Time
}

// A service cooldown gates both its DNS and origin. A resolver failure
// applies only to the same resolver endpoint and relay.
func (c *relayCooldowns) ready(network, host string, n relayCandidate, dnsSuffix string, now time.Time) (relayCooldownKey, bool) {
	key := relayCooldownKey{network, host, n.id, n.address}
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Before(c.until[key]) {
		return key, false
	}
	if dnsSuffix != "" {
		key.host += dnsSuffix
		if now.Before(c.until[key]) {
			return key, false
		}
	}
	return key, true
}

func (c *relayCooldowns) active(key relayCooldownKey, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return now.Before(c.until[key])
}
func (c *relayCooldowns) record(key relayCooldownKey, now time.Time) {
	c.hold(key, now, time.Minute)
}
func (c *relayCooldowns) hold(key relayCooldownKey, now time.Time, duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.until == nil {
		c.until = make(map[relayCooldownKey]time.Time)
	}
	if prior, ok := c.until[key]; ok {
		if until := now.Add(duration); until.After(prior) {
			c.until[key] = until
		}
		return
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
	c.until[key] = now.Add(duration)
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
