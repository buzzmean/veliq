package routing

import (
	"context"
	"errors"
	"fmt"
	"github.com/buzzmean/veliq/core/protocol"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

var ErrFlowExists = errors.New("flow already pinned")
var ErrLimit = errors.New("flow limit reached")
var ErrFleetPolicy = errors.New("fleet relay admission failed")

type existingFlowKey struct{}

func WithExistingFlow(ctx context.Context) context.Context {
	return context.WithValue(ctx, existingFlowKey{}, true)
}

func ExistingFlow(ctx context.Context) bool {
	replay, _ := ctx.Value(existingFlowKey{}).(bool)
	return replay
}

type Datagram interface {
	Send([]byte) error
	Receive(context.Context) ([]byte, error)
	Close() error
}
type Relay interface {
	OpenDatagram(context.Context, netip.AddrPort) (Datagram, error)
	OpenTCP(context.Context, netip.AddrPort) (net.Conn, error)
}
type FleetRelay interface {
	Enabled() bool
	OpenTCP(context.Context, Flow) (net.Conn, string, error)
	OpenDatagram(context.Context, Flow) (Datagram, string, error)
}
type Policy struct {
	Route               Route
	BlockOnFailure      bool
	Auto                bool
	Block               bool
	Backups             []Route
	PreferMeasuredRelay bool // Вне режима fleet привязать новый поток к измеренному адресу.
	ExactRelay          bool // This route was measured against a specific physical relay.
	RelayAddress        string
	ImplicitRelay       bool
	fleet               FleetRelay
}
type Key struct {
	Protocol            string
	Source, Destination netip.AddrPort
	PID                 uint32
}
type Engine struct {
	GameQoS        *LocalQoS
	BulkDownload   func(Flow) bool
	// RecoveryTCP may nominate an already authenticated endpoint for a new
	// implicit TCP flow. Configured once before the engine is published.
	RecoveryTCP func(Flow, Route, Relay) (id, address string)
	healthMu       sync.Mutex
	health         map[udpHealthKey]udpHealth
	mu             sync.Mutex
	policies       map[string]Policy
	relays         map[string]Relay
	fleet          FleetRelay
	exactRelays    map[string]exactRelay
	flows          map[Key]*Flow
	legacyImplicit int
	fleetImplicit  int
	limit          int
	selectPolicy   func(Flow) Policy
	onBytes        func(Flow, uint64, uint64)
}

type exactRelay struct {
	address string
	relay   Relay
}

func New(limit int) *Engine {
	if limit <= 0 {
		limit = 4096
	}
	return &Engine{health: map[udpHealthKey]udpHealth{}, policies: make(map[string]Policy), relays: make(map[string]Relay), exactRelays: make(map[string]exactRelay), flows: make(map[Key]*Flow), limit: limit}
}
func (e *Engine) SetAutoSelector(pick func(Flow) Policy) {
	e.mu.Lock()
	e.selectPolicy = pick
	e.mu.Unlock()
}
func (e *Engine) SetPolicy(app string, p Policy) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.policies[app] = p
}
func (e *Engine) SetRelay(id string, r Relay) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if r == nil {
		delete(e.relays, id)
	} else {
		e.relays[id] = r
	}
}
func (e *Engine) SetFleetRelay(relay FleetRelay) {
	e.mu.Lock()
	e.fleet = relay
	e.mu.Unlock()
}
func (e *Engine) SetExactRelay(id, address string, r Relay) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if r == nil {
		delete(e.exactRelays, id)
		return
	}
	e.exactRelays[id] = exactRelay{address, r}
}
func key(f Flow) Key { return Key{f.Protocol, f.Source, f.Destination, f.PID} }
func (e *Engine) reserve(f Flow) (Key, Policy, Relay, error) {
	if !f.Destination.IsValid() || f.Destination.Port() == 0 || !f.Source.IsValid() || f.Source.Port() == 0 {
		return Key{}, Policy{}, nil, errors.New("invalid flow tuple")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	k := key(f)
	if _, ok := e.flows[k]; ok {
		return k, Policy{}, nil, ErrFlowExists
	}
	if len(e.flows) >= e.limit {
		return k, Policy{}, nil, ErrLimit
	}
	p := e.policies[f.ApplicationID]
	// Unidentified processes always bypass optimization, including matching app labels.
	if f.PID == 0 || f.ProcessPath == "" || f.ApplicationID == "" {
		p = Policy{}
	}
	if f.PinnedPolicy != nil && f.PID != 0 && f.ProcessPath != "" && f.ApplicationID != "" {
		p = *f.PinnedPolicy
		p.Backups = append([]Route(nil), p.Backups...)
	} else if p.Auto && e.selectPolicy != nil {
		selected := e.selectPolicy(f)
		selected.BlockOnFailure = p.BlockOnFailure
		selected.ImplicitRelay = p.ImplicitRelay
		p = selected
	}
	if p.Block {
		return k, p, nil, errors.New("application blocked by policy")
	}
	implicit := p.ImplicitRelay && !p.ExactRelay && !p.Route.Direct() && f.Destination.Port() != 53 && !LocalDestination(f.Destination.Addr())
	managedImplicit := implicit
	if scoped, ok := e.fleet.(interface{ ManagesFlow(Flow) bool }); ok {
		managedImplicit = implicit && scoped.ManagesFlow(f)
	}
	if managedImplicit && e.fleet != nil && e.fleet.Enabled() {
		if e.legacyImplicit > 0 {
			return k, p, nil, fmt.Errorf("%w: previous implicit relay flows still bound", ErrFleetPolicy)
		}
		p.fleet = e.fleet
		f.FleetBound = true
		e.fleetImplicit++
	} else if managedImplicit {
		if e.fleetImplicit > 0 {
			return k, p, nil, fmt.Errorf("%w: previous fleet relay flows still bound", ErrFleetPolicy)
		}
		f.legacyImplicit = true
		e.legacyImplicit++
	}
	f.Route = p.Route
	f.CreatedAt = time.Now()
	f.LastActivity = f.CreatedAt
	e.flows[k] = &f
	if p.fleet != nil {
		return k, p, nil, nil
	}
	if p.ExactRelay || p.PreferMeasuredRelay {
		node := e.exactRelays[p.Route.RelayID]
		if p.RelayAddress == "" || p.RelayAddress != node.address {
			return k, p, nil, nil
		}
		return k, p, node.relay, nil
	}
	return k, p, e.relays[p.Route.RelayID], nil
}
func (e *Engine) flowRoute(f Flow) (Route, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	active, ok := e.flows[key(f)]
	if !ok {
		return Route{}, false
	}
	return active.Route, true
}

func (e *Engine) remove(k Key) {
	e.mu.Lock()
	defer e.mu.Unlock()
	f := e.flows[k]
	if f == nil {
		return
	}
	if f.legacyImplicit {
		e.legacyImplicit--
	}
	if f.FleetBound {
		e.fleetImplicit--
	}
	delete(e.flows, k)
}

// Observer runs AFTER releasing the engine lock; accounting cannot reenter or
// stall routing while holding its critical section. It never chooses a route.
func (e *Engine) SetTrafficObserver(fn func(Flow, uint64, uint64)) {
	e.mu.Lock()
	e.onBytes = fn
	e.mu.Unlock()
}

// A read or write may complete after Close releases the tuple for reuse.
// Keep the original reservation alive until its last I/O completion.
func (e *Engine) account(bound *Flow, tx, rx uint64) {
	if bound == nil {
		return
	}
	e.mu.Lock()
	bound.LastActivity = time.Now()
	callback := e.onBytes
	if callback == nil || bound.Route.Direct() {
		e.mu.Unlock()
		return
	}
	snapshot := *bound
	e.mu.Unlock()
	callback(snapshot, tx, rx)
}

func (e *Engine) pinRoute(k Key, r Route) *Flow {
	e.mu.Lock()
	f := e.flows[k]
	if f.legacyImplicit && r.Direct() {
		f.legacyImplicit = false
		e.legacyImplicit--
	}
	f.Route = r
	e.mu.Unlock()
	return f
}
func (e *Engine) direct(k Key) *Flow {
	return e.pinRoute(k, Route{})
}
func (e *Engine) Snapshot() []Flow {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Flow, 0, len(e.flows))
	for _, f := range e.flows {
		out = append(out, *f)
	}
	return out
}
func (e *Engine) OpenUDP(ctx context.Context, f Flow) (Datagram, error) {
	return e.openUDP(ctx, f, protocol.MaxPayload)
}

// OpenLocalUDP gives a locally forwarded IPv4 flow its own OS UDP socket.
// An application, adaptive or fallback relay policy cannot override this pin.
func (e *Engine) OpenLocalUDP(ctx context.Context, f Flow) (Datagram, error) {
	if f.PID == 0 || f.ProcessPath == "" || f.ApplicationID == "" || !f.Destination.Addr().Is4() || f.PinnedPolicy != nil && f.PinnedPolicy.Block {
		return nil, errors.New("local UDP requires an identified IPv4 flow")
	}
	f.PinnedPolicy = &Policy{}
	return e.openUDP(ctx, f, 65507)
}

func (e *Engine) openUDP(ctx context.Context, f Flow, payloadLimit int) (Datagram, error) {
	if f.Voice {
		ctx = protocol.WithVoice(ctx)
	}
	if f.ResumeGame {
		ctx = protocol.WithResumeGame(ctx)
	}
	if f.GameAntiLoss {
		ctx = protocol.WithGameDatagram(ctx)
	}
	f.Protocol = "udp"
	var bound *Flow
	k, p, r, err := e.reserve(f)
	if err != nil {
		return nil, err
	}
	if p.fleet != nil {
		if ExistingFlow(ctx) {
			e.remove(k)
			return nil, fmt.Errorf("%w: fleet requires a new application flow", ErrFleetPolicy)
		}
		d, id, err := p.fleet.OpenDatagram(ctx, f)
		if err != nil || d == nil || id == "" {
			if d != nil {
				_ = d.Close()
			}
			e.remove(k)
			if err == nil {
				err = errors.New("fleet relay returned no datagram or identity")
			}
			return nil, fmt.Errorf("%w: %w", ErrFleetPolicy, err)
		}
		bound = e.pinRoute(k, Route{RelayID: id})
		return &trackedUDP{Datagram: d, e: e, k: k, bound: bound}, nil
	}
	var d Datagram
	if !p.Route.Direct() {
		routes := []Route{p.Route}
		if !p.ExactRelay {
			routes = append(routes, p.Backups...)
		}
		for i, route := range routes {
			if i >= 3 || route.Direct() {
				break
			}
			provider := r
			if i > 0 {
				e.mu.Lock()
				provider = e.relays[route.RelayID]
				e.mu.Unlock()
			}
			if provider == nil {
				err = errors.New("relay unavailable")
				continue
			}
			attempt, stop := context.WithTimeout(ctx, 3*time.Second)
			d, err = provider.OpenDatagram(attempt, f.Destination)
			stop()
			if err == nil && d != nil {
				bound = e.pinRoute(k, route)
				break
			}
			d = nil
		}
		if d == nil && p.BlockOnFailure {
			e.remove(k)
			return nil, err
		}
	}
	if d == nil {
		bound = e.direct(k)
		c, er := (&net.Dialer{}).DialContext(ctx, "udp", f.Destination.String())
		err = er
		if err == nil {
			d = &directUDP{c: c, payloadLimit: payloadLimit}
		}
	}
	if err != nil {
		e.remove(k)
		return nil, err
	}
	if p.BlockOnFailure && !p.Route.Direct() && !p.ExactRelay {
		// Reopen only this protected UDP mapping, retaining its pinned relay decision.
		// No policy reevaluation, DIRECT fallback, endpoint-cache learning or payload replay.
		e.mu.Lock()
		route := e.flows[k].Route
		provider := e.relays[route.RelayID]
		e.mu.Unlock()
		d = &recoveringUDP{current: d, open: func(ctx context.Context) (Datagram, error) {
			e.mu.Lock()
			provider = e.relays[route.RelayID]
			e.mu.Unlock()
			if provider == nil {
				return nil, errors.New("required relay unavailable")
			}
			return provider.OpenDatagram(ctx, f.Destination)
		}}
	}
	return &trackedUDP{Datagram: d, e: e, k: k, bound: bound}, nil
}
func (e *Engine) OpenTCP(ctx context.Context, f Flow) (net.Conn, error) {
	f.Protocol = "tcp"
	var bound *Flow
	k, p, r, err := e.reserve(f)
	if err != nil {
		return nil, err
	}
	if p.fleet != nil {
		if ExistingFlow(ctx) {
			e.remove(k)
			return nil, fmt.Errorf("%w: fleet requires a new application flow", ErrFleetPolicy)
		}
		conn, id, err := p.fleet.OpenTCP(ctx, f)
		if err != nil || conn == nil || id == "" {
			if conn != nil {
				_ = conn.Close()
			}
			e.remove(k)
			if err == nil {
				err = errors.New("fleet relay returned no connection or identity")
			}
			return nil, fmt.Errorf("%w: %w", ErrFleetPolicy, err)
		}
		bound = e.pinRoute(k, Route{RelayID: id})
		return e.download(f, &trackedTCP{Conn: conn, e: e, k: k, bound: bound, relayID: id, fleetBound: true}), nil
	}
	// A mandatory AUTO route can outlive both sessions behind a logical
	// provider. Switch only before the very first OPEN. Never reinterpret
	// explicit rules, measured targets, existing flows, fleet or UDP.
	if e.RecoveryTCP != nil && !p.Route.Direct() && p.ImplicitRelay && p.BlockOnFailure &&
		!p.ExactRelay && !p.PreferMeasuredRelay && len(p.Backups) == 0 &&
		f.Destination.Port() != 53 && !LocalDestination(f.Destination.Addr()) && !ExistingFlow(ctx) {
		id, address := e.RecoveryTCP(f, p.Route, r)
		if id != "" && address != "" && id != p.Route.RelayID {
			e.mu.Lock()
			node := e.exactRelays[id]
			if node.address == address && node.relay != nil && (e.fleet == nil || !e.fleet.Enabled()) {
				p.Route, r = Route{RelayID: id}, node.relay
			}
			e.mu.Unlock()
		}
	}
	var c net.Conn
	var relayID string
	if !p.Route.Direct() {
		routes := append([]Route{p.Route}, p.Backups...)
		for i, route := range routes {
			if i >= 3 || route.Direct() {
				break
			}
			provider := r
			if i > 0 {
				e.mu.Lock()
				provider = e.relays[route.RelayID]
				e.mu.Unlock()
			}
			if provider == nil {
				err = errors.New("relay unavailable")
				continue
			}
			attempt, stop := context.WithTimeout(ctx, 3*time.Second)
			c, err = provider.OpenTCP(attempt, f.Destination)
			stop()
			if err == nil && c != nil {
				bound = e.pinRoute(k, route)
				relayID = route.RelayID
				break
			}
			c = nil
		}
		if c == nil && p.BlockOnFailure {
			e.remove(k)
			return nil, err
		}
	}
	if c == nil {
		bound = e.direct(k)
		c, err = (&net.Dialer{}).DialContext(ctx, "tcp", f.Destination.String())
	}
	if err != nil {
		e.remove(k)
		return nil, err
	}
	return e.download(f, &trackedTCP{Conn: c, e: e, k: k, bound: bound, relayID: relayID}), nil
}

type trackedUDP struct {
	bound *Flow
	Datagram
	e    *Engine
	k    Key
	once sync.Once
}

func (f *trackedUDP) Send(b []byte) error {
	err := f.Datagram.Send(b)
	if err == nil {
		f.e.account(f.bound, uint64(len(b)), 0)
	}
	return err
}
func (f *trackedUDP) Receive(ctx context.Context) ([]byte, error) {
	b, err := f.Datagram.Receive(ctx)
	if err == nil {
		f.e.account(f.bound, 0, uint64(len(b)))
	}
	return b, err
}
func (f *trackedUDP) Close() error {
	err := f.Datagram.Close()
	f.once.Do(func() { f.e.remove(f.k) })
	return err
}

type directUDP struct {
	payloadLimit  int
	receiveBuffer []byte // large IPv4 scratch owned by readMu
	c             net.Conn
	readMu        sync.Mutex
}

func (f *directUDP) Send(b []byte) error {
	if len(b) > f.payloadLimit {
		return protocol.ErrFrame
	}
	n, err := f.c.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}
func (f *directUDP) Receive(ctx context.Context) ([]byte, error) {
	f.readMu.Lock()
	defer f.readMu.Unlock()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	d := time.Time{}
	if t, ok := ctx.Deadline(); ok {
		d = t
	}
	f.c.SetReadDeadline(d)
	finished := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { f.c.SetReadDeadline(time.Now()); close(finished) })
	defer func() {
		if !stop() {
			<-finished
		}
		f.c.SetReadDeadline(time.Time{})
	}()
	var b []byte
	if f.payloadLimit > protocol.MaxPayload {
		if f.receiveBuffer == nil {
			f.receiveBuffer = make([]byte, f.payloadLimit+1)
		}
		b = f.receiveBuffer
	} else {
		b = make([]byte, f.payloadLimit+1)
	}
	n, err := f.c.Read(b)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if n > f.payloadLimit {
		return nil, protocol.ErrFrame
	}
	if f.receiveBuffer != nil {
		data := make([]byte, n)
		copy(data, b[:n])
		return data, err
	}
	return b[:n], err
}
func (f *directUDP) Close() error { return f.c.Close() }

type trackedTCP struct {
	bound *Flow
	net.Conn
	relayID    string
	e          *Engine
	k          Key
	once       sync.Once
	fleetBound bool
}

func (f *trackedTCP) BoundRelayID() string { return f.relayID }

func (f *trackedTCP) FleetRelayBound() bool { return f.fleetBound }

func (f *trackedTCP) Read(b []byte) (int, error) {
	n, err := f.Conn.Read(b)
	if n > 0 {
		f.e.account(f.bound, 0, uint64(n))
	}
	return n, err
}
func (f *trackedTCP) Write(b []byte) (int, error) {
	n, err := f.Conn.Write(b)
	if n > 0 {
		f.e.account(f.bound, uint64(n), 0)
	}
	return n, err
}
func (f *trackedTCP) Close() error {
	err := f.Conn.Close()
	f.once.Do(func() { f.e.remove(f.k) })
	return err
}
func (f *trackedTCP) CloseWrite() error {
	if h, ok := f.Conn.(interface{ CloseWrite() error }); ok {
		return h.CloseWrite()
	}
	return errors.New("half-close unsupported")
}

// Abort is used only for an explicit per-application policy activation. It drops
// native pending sends rather than flushing an obsolete DIRECT egress on close.
func (f *trackedTCP) Abort() error {
	if a, ok := f.Conn.(interface{ SetLinger(int) error }); ok {
		_ = a.SetLinger(0)
	}
	if a, ok := f.Conn.(interface{ Abort() error }); ok {
		_ = a.Abort()
	}
	return f.Close()
}
