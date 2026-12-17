package transport

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/protocol"
	"github.com/quic-go/quic-go"
)

// Только для стенда. Разрыв системного сокета не является штатным Client.Close.
func LoseRelaySocketForTest(t *testing.T, c *Client) {
	t.Helper()
	c.pathMu.Lock()
	if len(c.pathTransports) != 1 {
		c.pathMu.Unlock()
		t.Fatal("ожидался один UDP-сокет релея")
	}
	sock := c.pathTransports[0].Conn
	c.pathMu.Unlock()
	if err := sock.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.Done():
		t.Logf("сокет потерян до проверки пути, причина %T", context.Cause(c.conn.Context()))
	case <-time.After(2 * time.Second):
		t.Fatal("сокет не закрылся")
	}
}

func TestFailoverEndClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"socket", errors.Join(errors.New("opaque"), quic.ErrTransportClosed), "socket_closed"},
		{"socket_write", &net.OpError{Net: "udp", Op: "write", Err: net.ErrClosed}, "socket_closed"},
		{"socket_read", &net.OpError{Net: "udp6", Op: "read", Err: errors.New("private")}, "udp_io_failed"},
		{"not_udp", &net.OpError{Net: "tcp", Op: "write", Err: net.ErrClosed}, ""},
		{"policy_priority", errors.Join(quic.ErrTransportClosed, &quic.ApplicationError{Remote: true, ErrorCode: protocol.RevokedCode}), ""},
		{"timeout", &quic.IdleTimeoutError{}, "idle_timeout"},
		{"reset", &quic.StatelessResetError{}, "stateless_reset"},
		{"local_close", &quic.ApplicationError{}, ""},
		{"peer_close", &quic.ApplicationError{Remote: true}, ""},
		{"revoked", &quic.ApplicationError{Remote: true, ErrorCode: protocol.RevokedCode}, ""},
		{"expired", &quic.ApplicationError{ErrorCode: protocol.ClientLeaseExpiredCode}, ""},
		{"ticket", &quic.ApplicationError{Remote: true, ErrorCode: 1}, ""},
		{"capacity", &quic.ApplicationError{Remote: true, ErrorCode: 2}, ""},
		{"protocol", &quic.TransportError{ErrorCode: quic.ProtocolViolation}, ""},
		{"cancelled", context.Canceled, ""},
		{"unknown", errors.New("socket_closed"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pathFailureCategory(tc.err); got != tc.want {
				t.Fatalf("категория %q, ожидается %q", got, tc.want)
			}
		})
	}
}

func TestFailoverLostSessionAdmission(t *testing.T) {
	now := time.Now()
	for _, mode := range []string{"disabled", "closing", "cancelled", "drain", "epoch", "retired", "fenced", "other", "badaddr", "pending", "allowed"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p := Pool{ctx: ctx, cfg: PoolConfig{Failover: &FailoverConfig{}}}
			s := poolSession{client: &Client{localAddr: &net.UDPAddr{Port: 52342}}, born: now}
			switch mode {
			case "disabled":
				p.cfg.Failover = nil
			case "closing":
				p.closed = true
			case "cancelled":
				cancel()
			case "drain":
				p.draining = true
			case "epoch":
				p.admissionEpoch++
			case "retired":
				s.draining = true
			case "fenced":
				s.fence = 1
			case "other":
				p.sessions = []*poolSession{{}}
			case "badaddr":
				s.client.localAddr = nil
			case "pending":
				p.outage = pathOutage{port: 52343, failures: 2}
			case "allowed":
				p.sessions = []*poolSession{{draining: true}}
			}
			before := p.outage
			p.lostPathLocked(&s, now)
			if mode == "allowed" {
				if p.outage.port != 52342 || !p.outage.lostSession || !p.outage.since.Equal(now) {
					t.Fatal(p.outage)
				}
			} else if p.outage != before {
				t.Fatalf("ошибочно запущено восстановление: %+v", p.outage)
			}
		})
	}
}

func TestFailoverShortSessionBackoff(t *testing.T) {
	now := time.Now()
	for n, delay := range []time.Duration{0, time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, 32 * time.Second} {
		p := Pool{ctx: context.Background(), cfg: PoolConfig{Failover: &FailoverConfig{}}}
		s := poolSession{client: &Client{localAddr: &net.UDPAddr{Port: 52342}}, born: now.Add(-time.Second), quickReconnects: n}
		p.lostPathLocked(&s, now)
		if delay == 0 {
			if !p.retryAfter.IsZero() || p.createError != nil {
				t.Fatal("задержка при первом обрыве")
			}
		} else if p.retryAfter.Sub(now) != delay || !errors.Is(p.createError, ErrClosed) {
			t.Fatal(n, p.retryAfter.Sub(now))
		}
		p.outage = pathOutage{}
		p.retryAfter = time.Time{}
		p.createError = nil
		p.lostPathLocked(&s, now.Add(time.Minute))
		if !p.retryAfter.IsZero() || p.createError != nil {
			t.Fatal("задержка осталась после стабильной работы")
		}
	}
}
