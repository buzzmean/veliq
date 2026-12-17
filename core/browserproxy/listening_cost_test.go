package browserproxy

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
)

func idleProxy(t testing.TB) *Server {
	t.Helper()
	s, err := Listen(t.Context(), Config{
		Authorize: func(context.Context, netip.AddrPort, netip.AddrPort) (Owner, error) { return Owner{}, context.Canceled },
		Plan:      func(context.Context, Request) (Plan, error) { return Plan{}, context.Canceled },
		Open:      func(context.Context, Request, Plan) (net.Conn, error) { return nil, context.Canceled },
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestListeningMatchesSnapshot(t *testing.T) {
	s := idleProxy(t)
	active := s.Listening() && s.Snapshot().Listening
	s.cancel()
	canceled := !s.Listening() && !s.Snapshot().Listening
	s.Close()
	if !active || !canceled || s.Listening() || s.Snapshot().Listening {
		t.Fatal("listener lifecycle mismatch")
	}
}

func BenchmarkIdleListening(b *testing.B) {
	s := idleProxy(b)
	defer s.Close()
	for _, size := range []int{0, 32, 256} {
		s.mu.Lock()
		for i := range size {
			s.records[uint64(i)] = Record{ID: uint64(i)}
		}
		s.mu.Unlock()
		b.Run(fmt.Sprintf("snapshot/%d", size), func(b *testing.B) {
			for b.Loop() {
				if !s.Snapshot().Listening {
					b.Fatal("closed")
				}
			}
		})
		b.Run(fmt.Sprintf("listening/%d", size), func(b *testing.B) {
			for b.Loop() {
				if !s.Listening() {
					b.Fatal("closed")
				}
			}
		})
	}
}
