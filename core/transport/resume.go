package transport

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/buzzmean/veliq/core/protocol"
)

type resumePoolKey struct{}

var errResumeDenied = errors.New("relay refused UDP resumption")

func (c *Client) resumeCapable() bool {
	return protocol.ResumeNegotiated(c.conn.ConnectionState().TLS.NegotiatedProtocol)
}

type udpAttachment struct {
	flow    *UDPFlow
	session *poolSession
	next    chan struct{}
}

// Игровой обработчик сохраняет один handle; каждая привязка отдельно владеет местом в QUIC-сессии.
type resumableDatagram struct {
	current atomic.Pointer[udpAttachment]
	cancel  context.CancelFunc
	done    chan struct{}
}

func (p *Pool) resumable(s *poolSession, f *UDPFlow, dst netip.AddrPort, fleet, burst bool, releaseSlot func()) *resumableDatagram {
	ctx, cancel := context.WithCancel(p.ctx)
	d := &resumableDatagram{cancel: cancel, done: make(chan struct{})}
	a := &udpAttachment{f, s, make(chan struct{})}
	d.current.Store(a)
	epoch := s.creationEpoch
	go func() {
		defer close(d.done)
		defer cancel()
		defer releaseSlot()
		for {
			select {
			case <-a.flow.done:
			case <-ctx.Done():
			}
			a.flow.Close()
			p.release(a.session)
			var next *udpAttachment
			var resumed bool
			if ctx.Err() == nil && a.flow.client.conn.Context().Err() != nil && a.flow.token != (protocol.ResumeToken{}) && AuthorizationEndReason(context.Cause(a.flow.client.conn.Context())) == "" {
				next, resumed = p.reattach(ctx, dst, a.flow.token, fleet, burst, epoch)
			}
			d.current.Store(next)
			if resumed {
				p.cfg.UDPResumed()
			}
			close(a.next)
			if next == nil {
				return
			}
			a = next
		}
	}()
	return d
}
func (p *Pool) reattach(parent context.Context, dst netip.AddrPort, token protocol.ResumeToken, fleet, burst bool, epoch uint64) (*udpAttachment, bool) {
	ctx, cancel := context.WithTimeout(parent, 13*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		p.mu.Lock()
		valid := !p.closed && !p.draining && p.admissionEpoch == epoch && p.fleetReuseAllowedLocked(fleet)
		p.mu.Unlock()
		if !valid {
			return nil, false
		}
		s, err := p.acquireScoped(ctx, false, 0, fleet)
		if err == nil {
			if s.creationEpoch != epoch {
				p.release(s)
				return nil, false
			}
			var allowed func() bool
			if burst {
				allowed = p.burstAllowed.Load
			}
			var f *UDPFlow
			resumed := false
			if s.client.resumeCapable() {
				request := token
				f, err = s.client.openGameUDP(ctx, dst, allowed, &request)
				resumed = err == nil
				if errors.Is(err, errResumeDenied) {
					request = protocol.ResumeToken{}
					f, err = s.client.openGameUDP(ctx, dst, allowed, &request)
				}
			} else {
				f, err = s.client.openGameUDP(ctx, dst, allowed, nil)
			}
			if err == nil {
				p.mu.Lock()
				valid = !p.closed && !p.draining && p.admissionEpoch == epoch && !s.draining && p.fleetReuseAllowedLocked(fleet)
				p.mu.Unlock()
				if valid && ctx.Err() == nil {
					return &udpAttachment{f, s, make(chan struct{})}, resumed
				}
				f.Close()
			}
			p.release(s)
			return nil, false
		}
		select {
		case <-ctx.Done():
			return nil, false
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil, false
}
func (d *resumableDatagram) Send(b []byte) error {
	a := d.current.Load()
	if a == nil {
		return ErrClosed
	}
	err := a.flow.Send(b)
	// Потерянная дейтаграмма не воспроизводится на новой сессии.
	if err != nil && a.flow.client.conn.Context().Err() != nil {
		return nil
	}
	return err
}
func (d *resumableDatagram) Receive(ctx context.Context) ([]byte, error) {
	for {
		a := d.current.Load()
		if a == nil {
			return nil, ErrClosed
		}
		b, err := a.flow.Receive(ctx)
		if err == nil || ctx.Err() != nil {
			return b, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-a.next:
		}
	}
}
func (d *resumableDatagram) Close() error { d.cancel(); <-d.done; return nil }
func (d *resumableDatagram) AntiLossNegotiated() bool {
	a := d.current.Load()
	return a != nil && a.flow.burst != nil
}
