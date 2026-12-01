package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/buzzmean/veliq/core/protocol"
	"github.com/buzzmean/veliq/core/security"
)

// PilotConfig is nil by default. CurrentCheck must use authenticated HTTPS to
// the existing control plane and return its signed, short current-state reply.
type PilotConfig struct {
	Enabled      bool
	Keys         map[string]ed25519.PublicKey
	CurrentCheck func(context.Context, []byte, string) ([]byte, error)
}
type pilotAdmission struct {
	mu                   sync.Mutex
	node, boot, relayKey string
	keys                 map[string]ed25519.PublicKey
	check                func(context.Context, []byte, string) ([]byte, error)
	used                 map[string]time.Time
	sessions, flows      int
	flowUsed             bool
}

func newPilotAdmission(node string, c *PilotConfig, tlsConfig *tls.Config) (*pilotAdmission, error) {
	if c == nil || !c.Enabled {
		return nil, nil
	}
	if !security.FleetNodeID(node) || len(c.Keys) == 0 || c.CurrentCheck == nil || len(tlsConfig.Certificates) != 1 || tlsConfig.Certificates[0].Leaf == nil && len(tlsConfig.Certificates[0].Certificate) == 0 {
		return nil, security.ErrPilot
	}
	cert, e := tlsConfig.Certificates[0].Leaf, error(nil)
	if cert == nil {
		cert, e = x509.ParseCertificate(tlsConfig.Certificates[0].Certificate[0])
	}
	if e != nil {
		return nil, security.ErrPilot
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, security.ErrPilot
	}
	boot, e := security.NewID()
	if e != nil {
		return nil, e
	}
	keys := map[string]ed25519.PublicKey{}
	for id, k := range c.Keys {
		keys[id] = append(ed25519.PublicKey(nil), k...)
	}
	return &pilotAdmission{node: node, boot: boot, relayKey: security.Fingerprint(pub), keys: keys, check: c.CurrentCheck, used: map[string]time.Time{}}, nil
}
func (p *pilotAdmission) current(ctx context.Context, raw []byte, g security.PilotGrant, now time.Time) bool {
	if g.Scope.Node != p.node || g.Scope.Boot != p.boot || g.Scope.RelayKey != p.relayKey || g.Validate(now) != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	nonce, e := security.NewID()
	if e != nil {
		return false
	}
	check, e := p.check(ctx, raw, nonce)
	return e == nil && security.VerifyPilotCheck(p.keys, check, g, nonce, time.Now())
}
func (p *pilotAdmission) reserveSession(ctx context.Context, raw []byte, peer ed25519.PublicKey) (security.PilotGrant, func(), error) {
	now := time.Now()
	g, e := security.VerifyPilot(p.keys, raw, now)
	if e != nil || g.Scope.DeviceKey != security.Fingerprint(peer) || !p.current(ctx, raw, g, now) {
		return g, nil, security.ErrPilot
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, exp := range p.used {
		if !exp.After(now) {
			delete(p.used, id)
		}
	}
	if _, exists := p.used[g.ID]; exists || len(p.used) >= 128 || p.sessions >= 1 || p.flows != 0 {
		return g, nil, security.ErrPilot
	}
	p.used[g.ID] = g.ExpiresAt
	p.sessions++
	p.flowUsed = false
	var once sync.Once
	return g, func() { once.Do(func() { p.mu.Lock(); p.sessions--; p.mu.Unlock() }) }, nil
}
func (p *pilotAdmission) reserveFlow(ctx context.Context, raw []byte, g security.PilotGrant, dst netip.AddrPort, kind byte) (func(), byte) {
	if kind != protocol.TCP || dst != g.Scope.Target || !p.current(ctx, raw, g, time.Now()) {
		return nil, 7
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.flows >= 1 || p.flowUsed {
		return nil, 3
	}
	p.flows++
	p.flowUsed = true
	var once sync.Once
	return func() { once.Do(func() { p.mu.Lock(); p.flows--; p.mu.Unlock() }) }, 0
}
func (g *FleetAdmission) pilotResource(device string, flow bool, now time.Time, rate uint64) (func(), bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	l := g.policy.Limits
	if g.policy.Phase != security.FleetDrain || !g.policy.AdmitUntil.After(now) || !g.belowRateLocked() || rate > l.Bits-g.used.Bits {
		return nil, false
	}
	d := g.devices[device]
	if flow {
		if g.flows >= l.Flows || d.flows >= 48 || !g.newOpens.take(now, l.Opens, min(l.Flows, 32)) {
			return nil, false
		}
		g.flows++
		d.flows++
	} else {
		if g.sessions >= l.Sessions || d.sessions >= 2 {
			return nil, false
		}
		g.sessions++
		d.sessions++
	}
	g.devices[device] = d
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			d := g.devices[device]
			if flow {
				g.flows--
				d.flows--
			} else {
				g.sessions--
				d.sessions--
			}
			g.putDevice(device, d)
		})
	}, true
}
func (g *FleetAdmission) pilotHandshake(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	l := g.policy.Limits
	return g.policy.Phase == security.FleetDrain && g.policy.AdmitUntil.After(now) && g.belowRateLocked() && g.sessions < l.Sessions && g.handshakes.take(now, min(l.Opens, 16), min(l.Sessions, 8))
}

// PilotDescriptor contains no device, target, ticket or secret. Operators pin
// this boot over their existing authenticated relay management channel.
func (s *Server) PilotDescriptor() (node, boot, key string, enabled bool) {
	if s.pilot == nil {
		return "", "", "", false
	}
	return s.pilot.node, s.pilot.boot, s.pilot.relayKey, true
}
func (x *session) authenticatePilot() error {
	p := x.server.pilot
	if p == nil || x.conn.ConnectionState().TLS.NegotiatedProtocol != protocol.PilotALPN {
		return security.ErrPilot
	}
	ctx, cancel := context.WithTimeout(x.conn.Context(), 3*time.Second)
	defer cancel()
	stream, e := x.conn.AcceptStream(ctx)
	if e != nil {
		return e
	}
	defer stream.Close()
	defer stream.CancelRead(0)
	stream.SetDeadline(time.Now().Add(3 * time.Second))
	raw, e := protocol.ReadTicket(stream)
	if e != nil {
		return e
	}
	certs := x.conn.ConnectionState().TLS.PeerCertificates
	if len(certs) < 1 {
		return security.ErrPilot
	}
	peer, ok := certs[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return security.ErrPilot
	}
	g, release, e := p.reserveSession(ctx, raw, peer)
	if e != nil {
		protocol.WriteLeaseAck(stream, protocol.LeaseAck{Status: 1})
		return e
	}
	fleetRelease, ok := x.server.config.Fleet.pilotResource(g.Scope.Device, false, time.Now(), g.Scope.BitsPerSecond)
	if !ok {
		release()
		protocol.WriteLeaseAck(stream, protocol.LeaseAck{Status: 1})
		return security.ErrPilot
	}
	x.fleetRelease = func() { fleetRelease(); release() }
	x.pilot = &g
	x.pilotRaw = append([]byte(nil), raw...)
	x.deviceID = g.Scope.Device
	x.peerKey = peer
	x.leaseExpires = g.ExpiresAt
	duration := time.Until(g.ExpiresAt)
	if duration <= 0 {
		return security.ErrPilot
	}
	return protocol.WriteLeaseAck(stream, protocol.LeaseAck{Deadline: g.ExpiresAt, Duration: duration})
}

type pilotPacer struct {
	mu        sync.Mutex
	remaining uint64
	next      time.Time
	rate      uint64
	deadline  time.Time
	ctx       context.Context
}
type pilotWriter struct {
	target io.Writer
	budget *pilotPacer
}

func (w pilotWriter) Write(b []byte) (int, error) {
	p := w.budget
	p.mu.Lock()
	if uint64(len(b)) > p.remaining {
		p.mu.Unlock()
		return 0, security.ErrPilot
	}
	p.remaining -= uint64(len(b))
	now := time.Now()
	at := p.next
	if at.Before(now) {
		at = now
	}
	at = at.Add(time.Duration(uint64(len(b)) * 8 * uint64(time.Second) / p.rate))
	if !at.Before(p.deadline) {
		p.mu.Unlock()
		return 0, security.ErrPilot
	}
	p.next = at
	p.mu.Unlock()
	timer := time.NewTimer(time.Until(at))
	defer timer.Stop()
	select {
	case <-p.ctx.Done():
		return 0, p.ctx.Err()
	case <-timer.C:
	}
	return w.target.Write(b)
}
