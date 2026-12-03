package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/buzzmean/veliq/core/protocol"
	"github.com/buzzmean/veliq/core/security"
	"github.com/quic-go/quic-go"
)

// PilotClient has no renewal, pool or ordinary route-selection API. It debits
// the existing shared budget while leaving its Enabled bit and old pins alone.
type PilotClient struct {
	client  *Client
	grant   security.PilotGrant
	mu      sync.Mutex
	opened  bool
	once    sync.Once
	release func()
}

func (b *FleetBudget) reserveIsolated() (func(), bool) {
	if b == nil {
		return nil, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used[fleetSession] >= FleetSessionLimit || b.used[fleetProbe] >= FleetProbeLimit || b.used[fleetApplication]+b.used[fleetProbe] >= FleetApplicationLimit+FleetProbeLimit || b.priority != 0 && time.Now().Before(b.priorityUntil) {
		return nil, false
	}
	b.used[fleetSession]++
	b.used[fleetProbe]++
	b.isolated++
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			b.used[fleetSession]--
			b.used[fleetProbe]--
			b.isolated--
			b.signalLocked()
			b.mu.Unlock()
		})
	}, true
}
func DialPilot(ctx context.Context, enabled bool, raw []byte, keys map[string]ed25519.PublicKey, expected security.PilotScope, t *tls.Config, budget *FleetBudget) (*PilotClient, error) {
	return DialPilotWithLifetime(ctx, ctx, enabled, raw, keys, expected, t, budget)
}

// DialPilotWithLifetime separates the open deadline from the tunnel lifetime.
// Both contexts must be owned by the caller; a detached flow is not supported.
func DialPilotWithLifetime(ctx, lifetime context.Context, enabled bool, raw []byte, keys map[string]ed25519.PublicKey, expected security.PilotScope, t *tls.Config, budget *FleetBudget) (*PilotClient, error) {
	if err := lifetime.Err(); err != nil {
		return nil, err
	}

	fail := func(stage, code string) (*PilotClient, error) {
		return nil, &security.PilotError{Stage: stage, Code: code}
	}
	if !enabled {
		return fail("client", "disabled")
	}
	g, e := security.VerifyPilot(keys, raw, time.Now())
	if e != nil || g.Scope != expected {
		return fail("grant", "invalid_scope")
	}
	if t == nil || t.InsecureSkipVerify {
		return fail("identity", "unavailable")
	}
	var certificate *tls.Certificate
	if t.GetClientCertificate != nil {
		certificate, e = t.GetClientCertificate(&tls.CertificateRequestInfo{})
		if e != nil {
			return fail("identity", "certificate_unavailable")
		}
	} else if len(t.Certificates) == 1 {
		certificate = &t.Certificates[0]
	}
	if certificate == nil {
		return fail("identity", "unavailable")
	}
	pub, ok := certificate.PrivateKey.(ed25519.PrivateKey)
	if !ok || security.Fingerprint(pub.Public().(ed25519.PublicKey)) != g.Scope.DeviceKey {
		return fail("identity", "key_mismatch")
	}
	release, ok := budget.reserveIsolated()
	if !ok {
		return fail("budget", "capacity")
	}
	cfg := t.Clone()
	cfg.NextProtos = []string{protocol.PilotALPN}
	cfg.ServerName = g.Scope.ServerName
	previous := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if previous != nil {
			if e := previous(cs); e != nil {
				return e
			}
		}
		if len(cs.PeerCertificates) < 1 {
			return security.ErrPilot
		}
		key, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
		if !ok || security.Fingerprint(key) != g.Scope.RelayKey {
			return security.ErrPilot
		}
		return nil
	}
	conn, e := quic.DialAddr(ctx, g.Scope.Address, cfg, ClientQUICConfig())
	if e != nil {
		release()
		return fail("relay_tls", "connection_failed")
	}
	closeFail := func(stage, code string) (*PilotClient, error) {
		conn.CloseWithError(1, "pilot rejected")
		release()
		return fail(stage, code)
	}
	stream, e := conn.OpenStreamSync(ctx)
	if e != nil {
		return closeFail("authentication", "stream_failed")
	}
	defer stream.Close()
	defer stream.CancelRead(0)
	deadline := time.Now().Add(3 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	stream.SetDeadline(deadline)
	if protocol.WriteTicket(stream, raw) != nil {
		return closeFail("authentication", "write_failed")
	}
	ack, e := protocol.ReadLeaseAck(stream)
	if e != nil || ack.Status != 0 || ack.Duration <= 0 || ack.Deadline.After(g.ExpiresAt) {
		return closeFail("authentication", "denied")
	}
	c := newClient(conn, 0)
	go c.receive()
	p := &PilotClient{client: c, grant: g, release: release}
	context.AfterFunc(lifetime, func() { p.Close() })
	go func() { <-conn.Context().Done(); p.Close() }()
	time.AfterFunc(time.Until(g.ExpiresAt), func() { p.Close() })
	return p, nil
}
func (p *PilotClient) OpenTCP(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
	p.mu.Lock()
	if p.opened || target != p.grant.Scope.Target || !time.Now().Before(p.grant.ExpiresAt) {
		p.mu.Unlock()
		return nil, &security.PilotError{Stage: "open", Code: "scope_or_replay"}
	}
	p.opened = true
	p.mu.Unlock()
	c, e := p.client.OpenTCP(ctx, target)
	if e != nil {
		return nil, &security.PilotError{Stage: "open", Code: FailureReason(e)}
	}
	return c, nil
}
func (p *PilotClient) Close() error {
	var e error
	p.once.Do(func() { e = p.client.Close(); p.release() })
	return e
}
