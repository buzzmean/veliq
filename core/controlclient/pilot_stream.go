package controlclient

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/buzzmean/veliq/core/security"
	"github.com/buzzmean/veliq/core/transport"
)

// OpenPilotTCP opens exactly one connection from an operator-authorized grant.
// The caller owns the returned connection and must close it. The caller must
// establish end-to-end TLS; this adapter cannot attest the origin hostname.
func (c *Client) OpenPilotTCP(ctx context.Context, enabled bool, id string, expected security.PilotScope, keys map[string]ed25519.PublicKey, relayTLS *tls.Config, budget *transport.FleetBudget) (net.Conn, error) {
	return c.OpenPilotTCPWithLifetime(ctx, ctx, enabled, id, expected, keys, relayTLS, budget)
}

// OpenPilotTCPWithLifetime lets a bounded setup context end after opening
// without interrupting an established TLS tunnel. Lifetime cancellation still
// closes the connection and releases the permit.
func (c *Client) OpenPilotTCPWithLifetime(ctx, lifetime context.Context, enabled bool, id string, expected security.PilotScope, keys map[string]ed25519.PublicKey, relayTLS *tls.Config, budget *transport.FleetBudget) (net.Conn, error) {
	return c.openPilotTCP(ctx, lifetime, enabled, id, expected, keys, relayTLS, budget, func(string, string) {})
}

func (c *Client) openPilotTCP(ctx, lifetime context.Context, enabled bool, id string, expected security.PilotScope, keys map[string]ed25519.PublicKey, relayTLS *tls.Config, budget *transport.FleetBudget, progress func(string, string)) (net.Conn, error) {
	fail := func(stage, code string) (net.Conn, error) {
		return nil, &security.PilotError{Stage: stage, Code: code}
	}
	if !enabled {
		return fail("client", "disabled")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := lifetime.Err(); err != nil {
		return nil, err
	}
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(lifetime, cancel)
	defer stop()
	if _, err := hex.DecodeString(id); len(id) != 32 || err != nil || id != strings.ToLower(id) || !expected.Valid() || expected.Device != c.DeviceID {
		return fail("grant", "invalid_scope")
	}
	progress("issuer", "requesting")
	raw, err := c.PilotTicket(work, true, id)
	if err != nil {
		return fail("issuer", "denied_or_unavailable")
	}
	grant, err := security.VerifyPilot(keys, raw, time.Now())
	if err != nil || grant.ID != id || grant.Scope != expected {
		return fail("grant", "invalid_scope")
	}
	progress("relay_tls", "connecting")
	p, err := transport.DialPilotWithLifetime(work, lifetime, true, raw, keys, expected, relayTLS, budget)
	if err != nil {
		return nil, err
	}
	progress("open", "requesting")
	stream, err := p.OpenTCP(work, expected.Target)
	if err != nil {
		_ = p.Close()
		return nil, err
	}
	deadline := time.Now().Add(time.Duration(expected.FlowMilliseconds) * time.Millisecond)
	if grant.ExpiresAt.Before(deadline) {
		deadline = grant.ExpiresAt
	}
	if d, ok := lifetime.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := stream.SetDeadline(deadline); err != nil {
		_ = stream.Close()
		_ = p.Close()
		return fail("open", "deadline_failed")
	}
	if err := work.Err(); err != nil {
		_ = stream.Close()
		_ = p.Close()
		return nil, err
	}
	owned := &pilotStream{Conn: stream, terminate: p.Close, deadline: deadline}
	// The hard close cannot be extended by a normal caller changing deadlines.
	time.AfterFunc(time.Until(deadline), func() { _ = owned.Close() })
	return owned, nil
}

type pilotStream struct {
	net.Conn
	terminate func() error
	deadline  time.Time
	once      sync.Once
	err       error
}

func (s *pilotStream) Close() error {
	s.once.Do(func() {
		s.err = s.Conn.Close()
		if err := s.terminate(); s.err == nil {
			s.err = err
		}
	})
	return s.err
}

func (s *pilotStream) CloseWrite() error {
	if c, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return s.Close()
}

func (s *pilotStream) limitDeadline(t time.Time) time.Time {
	if t.IsZero() || t.After(s.deadline) {
		return s.deadline
	}
	return t
}

func (s *pilotStream) SetDeadline(t time.Time) error { return s.Conn.SetDeadline(s.limitDeadline(t)) }
func (s *pilotStream) SetReadDeadline(t time.Time) error {
	return s.Conn.SetReadDeadline(s.limitDeadline(t))
}
func (s *pilotStream) SetWriteDeadline(t time.Time) error {
	return s.Conn.SetWriteDeadline(s.limitDeadline(t))
}
