package clientservice

import (
	"context"
	"errors"
	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/routing"
	wp "github.com/buzzmean/veliq/platform/windows"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type browserAuthorityRuntime struct {
	published     atomic.Pointer[browserAuthorityPublished]
	guardRequired atomic.Bool
	mu            sync.Mutex
	server        *browserproxy.Server
	compatibility map[string]*browserproxy.Server
	endpoints     []authorityListenerPublished
	migrated      bool
	localReady    bool
	appliedAt     time.Time
	verifiedAt    time.Time
	checked       time.Time
	lastError     string
	exchange      ownerProxyExchange // isolated test seam; never an IPC setting
	loopback      *uwpLoopback
}
type browserAuthorityPublished struct {
	server     *browserproxy.Server
	listeners  []authorityListenerPublished
	localReady bool
	appliedAt  time.Time
	verifiedAt time.Time
	reason     string
}

func (a *browserAuthorityRuntime) publish() {
	a.published.Store(&browserAuthorityPublished{server: a.server, listeners: append([]authorityListenerPublished(nil), a.endpoints...), localReady: a.localReady, appliedAt: a.appliedAt, verifiedAt: a.verifiedAt, reason: a.lastError})
}

func (c *Controller) authorityOwner(ctx context.Context, source, local netip.AddrPort) (browserproxy.Owner, error) {
	id, err := wp.LookupTCPPeer(source, local)
	if err != nil || !wp.IsCurrent(id) {
		return browserproxy.Owner{}, browserproxy.ErrOwnerLookup
	}
	sid, sidErr := wp.ProcessUserSID(id)
	if err := browserproxy.CheckOwnerSID(c.BrowserOwnerSID, sid, sidErr); err != nil {
		return browserproxy.Owner{}, err
	}
	p, ok := c.matchApplication(id)
	profile := "owner-system-passthrough"
	if ok {
		profile = p.ID
	}
	return browserproxy.Owner{PID: id.PID, Birth: id.CreationTime, Exe: id.Path, Profile: profile}, nil
}
func (c *Controller) authorityCurrent(q browserproxy.Request) (wp.ProcessIdentity, error) {
	id := browserIdentity(q)
	if !wp.IsCurrent(id) {
		return id, browserproxy.ErrOwnerLookup
	}
	sid, sidErr := wp.ProcessUserSID(id)
	if err := browserproxy.CheckOwnerSID(c.BrowserOwnerSID, sid, sidErr); err != nil {
		return id, err
	}
	p, ok := c.matchApplication(id)
	if ok && p.ID != q.Owner.Profile || !ok && q.Owner.Profile != "owner-system-passthrough" {
		return id, browserproxy.ErrOwnerProfile
	}
	return id, nil
}
func (c *Controller) authorityBrowser(q browserproxy.Request) bool {
	p, ok := c.matchApplication(browserIdentity(q))
	return ok && (browserAuto(p) || riotAuto(p))
}

func (c *Controller) lanGameProxyPolicy(host string) flowpolicy.Result {
	origin := c.browserOriginPolicy(host)
	if origin.Protected || origin.Kind == "RELAY" {
		return flowpolicy.Result{Action: flowpolicy.Block, Fallback: flowpolicy.FailBlock, Source: "langame_passthrough", Reason: "protected authority cannot use DIRECT"}
	}
	return flowpolicy.Result{Action: flowpolicy.Direct, Fallback: flowpolicy.FailOpen, Source: "langame_passthrough", Reason: "club control connection uses the OS route"}
}

func (c *Controller) authorityPlan(ctx context.Context, q browserproxy.Request) (browserproxy.Plan, error) {
	id, err := c.authorityCurrent(q)
	if err != nil {
		return browserproxy.Plan{}, err
	}
	return c.authorityPlanForOwner(ctx, id, q)
}

// A stop can precede OS cleanup. The capture driver's empty decision leaves
// the OS alone. It must never authorize a fresh tunnel on a draining listener.
func (c *Controller) ownerSessionCurrent(epoch uint64) bool {
	return c.activationNetworkAllowed() && !c.activation.stopAutomatic.Load() &&
		c.activation.stopEpoch.Load() == epoch
}

func inactiveOwnerPlan() browserproxy.Plan {
	return browserproxy.Plan{Policy: flowpolicy.Result{
		Action: flowpolicy.Block, Fallback: flowpolicy.FailBlock, Source: "owner_inactive",
	}}
}

var errOwnerInactive = errors.New("OWNER_PROXY_INACTIVE")

// A dial may finish after shutdown has begun. Never expose that connection.
func (c *Controller) finishOwnerOpen(epoch uint64, conn net.Conn, err error) (net.Conn, error) {
	if c.ownerSessionCurrent(epoch) {
		return conn, err
	}
	if conn != nil {
		_ = conn.Close()
	}
	return nil, errOwnerInactive
}

// The public authority entry authenticates PID, birth and SID before planning.
func (c *Controller) authorityPlanForOwner(ctx context.Context, id wp.ProcessIdentity, q browserproxy.Request) (browserproxy.Plan, error) {
	epoch := c.activation.stopEpoch.Load()
	if !c.ownerSessionCurrent(epoch) {
		return inactiveOwnerPlan(), nil
	}
	plan, err := c.planCurrentOwner(ctx, id, q)
	if !c.ownerSessionCurrent(epoch) {
		return inactiveOwnerPlan(), nil
	}
	return plan, err
}

func (c *Controller) planCurrentOwner(ctx context.Context, id wp.ProcessIdentity, q browserproxy.Request) (browserproxy.Plan, error) {
	c.mu.Lock()
	active := c.enabled
	c.mu.Unlock()
	override := active && (c.forceRelayHost(q.Host) || domesticBrowserHost(q.Host))
	if !active && c.authorityGuardPending() && c.forceRelayHost(q.Host) {
		return browserproxy.Plan{}, errors.New("AUTHORITY_BOOT_PROTECTED_BLOCKED")
	}
	if !override {
		// Direct game profiles already use OS DNS, dual-stack fallback and
		// per-dial owner verification, including for loopback connections.
		if plan, ok := c.cs2ProxyPlan(id, q); ok {
			return plan, nil
		}
		if plan, ok := c.applicationProxyDirectPlan(id, q); ok {
			return plan, nil
		}
	}
	if p, matched, err := c.proxyPriorityPlan(ctx, q, active, ""); matched {
		return p, err
	}
	if c.isLanGameProcess(id) {
		// An owner-wide Windows proxy can receive the real service's requests.
		// Keep the browser stall/replay watcher off this application.
		return browserproxy.Plan{Policy: c.lanGameProxyPolicy(q.Host)}, nil
	}
	if c.authorityBrowser(q) {
		var plan browserproxy.Plan
		var err error
		if c.authorityGuardPending() {
			plan, err = c.authorityGuardPlan(ctx, q)
		} else {
			plan, err = c.browserPlan(ctx, q)
		}
		plan.BrowserRecoveryAuthorized = true
		return plan, err
	}
	resolver := c.BrowserResolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	// The shared listener already bounds planning to three seconds. A separate
	// one-second DNS cutoff rejects cold lookups before AUTO/rule evaluation and
	// can leave the application's own login retry/backoff waiting much longer.
	lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
	addresses, err := resolver.LookupNetIP(lookup, "ip", q.Host)
	cancel()
	if err != nil || len(addresses) == 0 {
		return browserproxy.Plan{}, browserproxy.ErrOriginDNS
	}
	address := addresses[0].Unmap()
	for _, ip := range addresses {
		if ip.Is4() {
			address = ip.Unmap()
			break
		}
	}
	destination := netip.AddrPortFrom(address, q.Port)
	tuple := wp.Tuple{Protocol: "tcp", Source: q.Source, Destination: destination}
	if active && routing.LocalDestination(destination.Addr()) {
		return browserproxy.Plan{Enabled: true, Destination: destination, DirectCandidates: []netip.AddrPort{destination}, FirstFlightManaged: true, Policy: flowpolicy.Result{Action: flowpolicy.Direct, Source: "local_direct", Fallback: flowpolicy.FailBlock}}, nil
	}
	d := c.classifyRequest(id, tuple, &q)
	var shared uint8
	// A shared-address restriction applies to that address only. Before
	// opening any socket, consider other public A records of the same name.
	if sharedOwnerAddress(d) &&
		q.Owner.Profile == "owner-system-passthrough" && browserproxy.PublicDNSAddress(address) {
		d, destination, shared = c.ownerAddressPlan(id, tuple, q, d, addresses)
	}
	if d.ResolveDomain != nil {
		d = d.ResolveDomain(q.Host)
	}
	r := d.Policy
	if d.Block {
		r.Action = flowpolicy.Block
		r.Fallback = flowpolicy.FailBlock
	}
	if r.Action == "" {
		r = flowpolicy.Result{Action: flowpolicy.Direct, Fallback: flowpolicy.FailOpen, Source: "owner_system_passthrough", Reason: "same-owner application keeps its existing routing policy"}
		if d.Block {
			r.Action = flowpolicy.Block
			r.Fallback = flowpolicy.FailBlock
		} else if d.Route.Local() {
			r.Action = flowpolicy.DirectPlus
			r.Strategy = d.LocalStrategyID
		} else if d.Route.RelayID != "" {
			r.Action = flowpolicy.Relay
			r.RelayID = d.Route.RelayID
			if d.BlockOnFailure {
				r.Fallback = flowpolicy.Required
			}
		}
	}
	c.mu.Lock()
	enabled := c.enabled
	c.mu.Unlock()
	return browserproxy.Plan{Enabled: enabled, Network: d.Network, Destination: destination, Policy: r, SharedAddresses: shared}, nil
}
func (c *Controller) authorityOpen(ctx context.Context, q browserproxy.Request, plan browserproxy.Plan) (net.Conn, error) {
	epoch := c.activation.stopEpoch.Load()
	if !c.ownerSessionCurrent(epoch) {
		return nil, errOwnerInactive
	}
	conn, err := c.openCurrentOwner(ctx, q, plan)
	return c.finishOwnerOpen(epoch, conn, err)
}

func (c *Controller) openCurrentOwner(ctx context.Context, q browserproxy.Request, plan browserproxy.Plan) (net.Conn, error) {
	if plan.Policy.Source == sharedOwnerRelay {
		conn, _, err := c.openSharedOwnerPlan(ctx, q, plan)
		return conn, err
	}
	id, err := c.authorityCurrent(q)
	if err != nil {
		return nil, err
	}
	if priorityProxyPlan(plan) {
		c.mu.Lock()
		active := c.enabled
		c.mu.Unlock()
		if !active {
			return nil, errors.New("owner proxy disabled")
		}
		return c.openPriorityProxy(ctx, q, plan)
	}
	if current, ok := c.cs2ProxyPlan(id, q); ok || plan.Policy.Source == cs2ProxySource {
		if !ok || plan.Enabled || current.Policy != plan.Policy || current.Policy.Action != flowpolicy.Direct {
			return nil, errors.New("CS2_PROXY_DIRECT_UNAVAILABLE")
		}
		return c.openCS2ProxyDirect(ctx, id, q)
	}
	if current, ok := c.applicationProxyDirectPlan(id, q); ok || plan.Policy.Source == applicationProxyDirectSource {
		if !ok || plan.Enabled || current.Policy != plan.Policy || current.Policy.Action != flowpolicy.Direct {
			return nil, errApplicationProxyDirectChanged
		}
		return c.openApplicationProxyDirect(ctx, q)
	}
	if c.isLanGameProcess(id) {
		policy := c.lanGameProxyPolicy(q.Host)
		if policy.Action != flowpolicy.Direct || plan.Policy != policy {
			return nil, errors.New("OWNER_PROXY_APPLICATION_BLOCKED")
		}
		address := net.JoinHostPort(q.Host, strconv.Itoa(int(q.Port)))
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}
	if c.authorityBrowser(q) {
		if plan.Policy.Source == "owner_authority_boot_guard" {
			if !c.authorityGuardPending() {
				return nil, errors.New("AUTHORITY_BOOT_SCOPE_CHANGED")
			}
			if plan.Policy.Action == flowpolicy.Block {
				return nil, errors.New("AUTHORITY_BOOT_PROTECTED_BLOCKED")
			}
			return openBrowserDirectCompatibility(ctx, plan)
		}
		return c.browserOpen(ctx, q, plan)
	}
	fresh, err := c.authorityPlan(ctx, q)
	if err != nil || fresh.Enabled != plan.Enabled || fresh.Network != plan.Network || fresh.Policy != plan.Policy {
		return nil, errors.New("OWNER_PROXY_APPLICATION_POLICY_CHANGED")
	}
	if plan.Policy.Action == flowpolicy.Block {
		return nil, errors.New("OWNER_PROXY_APPLICATION_BLOCKED")
	}
	p, selected := c.matchApplication(id)
	if selected && p.ID != q.Owner.Profile || !selected && q.Owner.Profile != "owner-system-passthrough" {
		return nil, browserproxy.ErrOwnerProfile
	}
	if !selected {
		// Keep the ephemeral AUTO identity as well as its pinned policy. Losing
		// this provenance would bypass implicit/fleet relay admission accounting.
		if discovered, ok := c.automaticProfile(id); ok {
			p = discovered
		}
	}
	d := applyFlowResult(p, wp.Decision{}, plan.Policy, plan.Network, c.Local)
	application := p.ID
	if application == "" {
		application = q.Owner.Profile
	}
	d.Flow = routing.Flow{Protocol: "tcp", Source: q.Source, Destination: plan.Destination, PID: id.PID, ProcessPath: id.Path, ApplicationID: application, Network: plan.Network, PinnedPolicy: d.Flow.PinnedPolicy}
	if d.Route.Local() {
		backend, ok := c.Backend.(interface {
			OpenBrowserLocalTCP(context.Context, wp.ProcessIdentity, netip.AddrPort, netip.AddrPort, wp.Decision) (net.Conn, error)
		})
		if !ok {
			return nil, errors.New("OWNER_PROXY_LOCAL_UNAVAILABLE")
		}
		return backend.OpenBrowserLocalTCP(ctx, id, q.Source, plan.Destination, d)
	}
	// Discovery does not create a stored profile. Its resolved policy still
	// applies: an unregistered process reaching a protected origin must use the
	// pinned relay policy, never the same-owner compatibility DIRECT dial.
	if plan.Policy.Action == flowpolicy.Direct && (!plan.Enabled || !selected) {
		// DNS order and address restrictions may change between planning
		// and OPEN. Dial only the destination just revalidated above.
		return (&net.Dialer{}).DialContext(ctx, "tcp", fresh.Destination.String())
	}
	return c.Engine.OpenTCP(ctx, d.Flow)
}
func (c *Controller) authorityOpenPlan(ctx context.Context, q browserproxy.Request, plan browserproxy.Plan) (net.Conn, browserproxy.Plan, error) {
	epoch := c.activation.stopEpoch.Load()
	if !c.ownerSessionCurrent(epoch) {
		return nil, plan, errOwnerInactive
	}
	if plan.Policy.Source == sharedOwnerRelay {
		conn, actual, err := c.openSharedOwnerPlan(ctx, q, plan)
		conn, err = c.finishOwnerOpen(epoch, conn, err)
		return conn, actual, err
	}
	if priorityProxyPlan(plan) {
		conn, err := c.authorityOpen(ctx, q, plan)
		return conn, plan, err
	}
	if c.authorityBrowser(q) {
		if plan.Policy.Source == "owner_authority_boot_guard" {
			conn, err := c.authorityOpen(ctx, q, plan)
			return conn, plan, err
		}
		conn, actual, err := c.browserOpenPlan(ctx, q, plan)
		conn, err = c.finishOwnerOpen(epoch, conn, err)
		actual.BrowserRecoveryAuthorized = plan.BrowserRecoveryAuthorized
		return conn, actual, err
	}
	conn, err := c.authorityOpen(ctx, q, plan)
	if err == nil && q.Owner.Profile == "owner-system-passthrough" && ordinaryOwnerDirect(plan.Policy) {
		// OPEN rechecks DNS and policy. If the order changed, report the
		// actual TCP peer rather than the address from the first lookup.
		if tcp, ok := conn.(*net.TCPConn); ok {
			plan = directPeerPlan(plan, tcp.RemoteAddr())
		}
	}
	return conn, plan, err
}

// A learned DIRECT result has already passed compatibleOwnerConnect for
// this exact address. Never generalize retries to a pinned or rule route.
func ordinaryOwnerDirect(r flowpolicy.Result) bool {
	return r.Action == flowpolicy.Direct && r.Fallback == flowpolicy.FailOpen &&
		(r.Source == "auto_direct_default" || r.Source == "learned") &&
		r.RuleID == "" && r.RelayID == "" && r.Strategy == ""
}

func directPeerPlan(plan browserproxy.Plan, peer net.Addr) browserproxy.Plan {
	if addr, ok := peer.(*net.TCPAddr); ok && addr != nil {
		endpoint := addr.AddrPort()
		if endpoint.Port() == plan.Destination.Port() && browserproxy.PublicDNSAddress(endpoint.Addr()) {
			plan.Destination = netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())
		}
	}
	return plan
}

func (c *Controller) authorityWatchDirect(q browserproxy.Request, plan browserproxy.Plan) bool {
	epoch := c.activation.stopEpoch.Load()
	if !plan.BrowserRecoveryAuthorized || !c.ownerSessionCurrent(epoch) {
		return false
	}
	if _, err := c.authorityCurrent(q); err != nil {
		return false
	}
	return c.authorityBrowser(q) && c.ownerSessionCurrent(epoch)
}

func (c *Controller) authorityLeasePath() string {
	return filepath.Join(filepath.Dir(c.customPath), "browser-owner-proxy.json")
}

// Keep the owner-checked local endpoint for clients that already use it.
// Neither app discovery, a network change nor a game pause can opt all of
// Windows into it. Unrelated applications keep their normal network path.
func (c *Controller) RetryBrowserAuthority() {
	c.retryBrowserAuthority(false)
}

func (c *Controller) retryBrowserAuthority(force bool) {
	if c.customPath == "" || c.BrowserOwnerSID == "" || c.ctx.Err() != nil || c.shuttingDown.Load() {
		return
	}
	a := &c.browser.authority
	a.mu.Lock()
	defer a.mu.Unlock()
	defer a.publish()
	if !force && time.Since(a.checked) < 5*time.Second {
		return
	}
	a.checked = time.Now()
	a.localReady = false
	// Logon can be later than SCM. Reconcile old leases even when the
	// current user is not activated. Never bind a new listener on that path.
	if !a.migrated {
		if err := c.restoreLegacyProxyLocked(a); err != nil {
			a.lastError = err.Error()
			return
		}
		a.migrated = true
	}
	c.mu.Lock()
	enabled := c.enabled && c.settings.Automatic
	c.mu.Unlock()
	if !enabled || !c.activationNetworkAllowed() || c.activation.stopAutomatic.Load() {
		a.lastError = "AUTHORITY_DISABLED"
		a.appliedAt = time.Time{}
		a.verifiedAt = time.Time{}
		return
	}
	if c.antiCheat == nil && (!c.nativeBackendConfigured() || (!c.nativeAuthorityLane(false) && !c.nativeAuthorityLane(true))) {
		a.lastError = "AUTHORITY_NOT_REQUESTED"
		return
	}
	old := a.server
	if err := c.restoreAuthorityListenerLocked(a, false); err != nil && err.Error() != "AUTHORITY_COMPAT_LISTENER_UNAVAILABLE" {
		a.lastError = err.Error()
		return
	}
	if c.ctx.Err() != nil || !c.activationNetworkAllowed() || a.server == nil || !a.server.Listening() {
		a.lastError = "AUTHORITY_LISTENER_UNAVAILABLE"
		return
	}
	if old != a.server || a.appliedAt.IsZero() {
		a.appliedAt = time.Now()
	}
	a.guardRequired.Store(true)
	a.localReady = true
	a.verifiedAt = time.Now()
	a.lastError = ""
}

func (c *Controller) nativeAuthorityLane(edge bool) bool {
	for _, p := range c.Profiles.List() {
		if nativeBrowserProfile(p) && edgeProfile(p) == edge {
			return true
		}
	}
	return false
}

// Deliberate OFF/SCM stop restores the full original snapshot while listeners
// still answer cached PAC. Infrastructure failures do not call this operation.
func (c *Controller) releaseBrowserAuthority() error {
	if c.customPath == "" || c.BrowserOwnerSID == "" {
		return nil
	}
	a := &c.browser.authority
	a.mu.Lock()
	defer a.mu.Unlock()
	defer a.publish()
	a.localReady = false
	a.verifiedAt = time.Time{}
	a.appliedAt = time.Time{}
	if err := c.restoreLegacyProxyLocked(a); err != nil {
		a.lastError = err.Error()
		return err
	}
	a.guardRequired.Store(false)
	a.migrated = true
	a.lastError = ""
	return nil
}

func (c *Controller) restoreLegacyProxyLocked(a *browserAuthorityRuntime) error {
	exchange := a.exchange
	if exchange == nil {
		exchange = exchangeOwnerProxy
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return releaseOwnerProxy(ctx, c.authorityLeasePath(), c.BrowserOwnerSID, exchange, c.authorityLoopback())
}

// RestoreOwnerBrowserProxy is the explicit installer/uninstaller cleanup path.
// It conditionally restores only the persisted installation owner's own lease.
func (c *Controller) RestoreOwnerBrowserProxy() error { return c.releaseBrowserAuthority() }

// Detach before waiting for handlers. A handler can itself request a
// browser snapshot and must never wait for the lock held by its closer.
func (c *Controller) stopBrowserProxyListeners() {
	var servers []*browserproxy.Server
	a := &c.browser.authority
	a.mu.Lock()
	servers = append(servers, a.server)
	for _, s := range a.compatibility {
		servers = append(servers, s)
	}
	a.server, a.compatibility, a.endpoints = nil, nil, nil
	a.localReady = false
	a.publish()
	a.mu.Unlock()
	c.browser.mu.Lock()
	servers = append(servers, c.browser.server)
	c.browser.server = nil
	if e := c.browser.edge; e != nil {
		servers = append(servers, e.server)
		e.server = nil
	}
	c.browser.mu.Unlock()
	for _, s := range servers {
		if s != nil {
			s.Close()
		}
	}
}
