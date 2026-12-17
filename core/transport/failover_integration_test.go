package transport_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"github.com/buzzmean/veliq/core/protocol"
	"github.com/buzzmean/veliq/core/security"
	"github.com/buzzmean/veliq/core/transport"
	"github.com/buzzmean/veliq/services/relay"
	"github.com/buzzmean/veliq/tools/labcert"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestInstantFailoverTunnel(t *testing.T) {
	for _, mode := range []string{"blackhole", "legacy", "egress", "loss", "wan"} {
		t.Run(mode, func(t *testing.T) { t.Parallel(); testFailoverTunnel(t, mode) })
	}
}
func TestPoolEndpointChangeDrainsWithoutFalseReadiness(t *testing.T) {
	testFailoverTunnel(t, "drain")
}
func TestFailoverLastTransportEnds(t *testing.T) {
	for _, mode := range []string{"socket", "offline_socket", "permission", "retired", "intentional", "revoked", "inflight", "sibling"} {
		t.Run(mode, func(t *testing.T) { t.Parallel(); testFailoverTunnel(t, mode) })
	}
}

func testFailoverTunnel(t *testing.T, mode string) {
	st, ct, err := labcert.Pair()
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if mode == "legacy" {
		legacy := st.Clone()
		legacy.NextProtos = []string{protocol.LeaseALPN, protocol.TicketALPN}
		st.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return legacy, nil }
	}
	keys := map[string]ed25519.PublicKey{"issuer": pub}
	verifier := security.NewTicketVerifier(keys, "test-relay")
	r, err := relay.Listen("127.0.0.1:0", relay.Config{TLS: st, TicketVerifier: verifier, Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	gate := newPathBridge(t, r.Addr().(*net.UDPAddr))
	device := ct.Certificates[0].PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
	var tickets, epochs, recoveries atomic.Int32
	ready := make(chan time.Duration, 2)
	cfg := transport.DefaultPoolConfig()
	if mode == "inflight" || mode == "sibling" {
		cfg.SessionFlows = 1
		cfg.ProbeReserve = 0
	}
	creating, allow := make(chan struct{}), make(chan struct{})
	var hold atomic.Bool
	var original atomic.Pointer[transport.Client]
	cfg.Failover = &transport.FailoverConfig{Offline: hold.Load, Changed: func(time.Time) { epochs.Add(1) }, Restored: func(elapsed time.Duration) { recoveries.Add(1); ready <- elapsed }}
	ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
	defer cancel()
	p, err := transport.NewPool(ctx, cfg, func(ctx context.Context) (*transport.Client, error) {
		now := time.Now()
		n := tickets.Add(1)
		if mode == "inflight" && n == 2 {
			close(creating)
			select {
			case <-allow:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		ticket, err := security.Sign("ticket", "issuer", key, security.Ticket{ID: fmt.Sprintf("failover-%d", n), DeviceID: "test", DeviceKey: security.Fingerprint(device), RelayID: "test-relay", IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
		if err != nil {
			return nil, err
		}
		client, err := transport.DialWithTicket(ctx, gate.gate.LocalAddr().String(), ct, ticket)
		if err == nil {
			original.CompareAndSwap(nil, client)
		}
		return client, err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err = p.Warm(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(800 * time.Millisecond)
	first := gate.first.Load()
	start := time.Now()
	expectedChanges := int32(1)
	switch mode {
	case "drain":
		udp, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		defer udp.Close()
		flow, e := p.OpenDatagram(ctx, udp.LocalAddr().(*net.UDPAddr).AddrPort())
		if e != nil {
			t.Fatal(e)
		}
		defer flow.Close()
		if !p.Healthy() {
			t.Fatal("not ready before replacement")
		}
		p.UpdateFactory(func(context.Context) (*transport.Client, error) { return nil, fmt.Errorf("replacement offline") }, true)
		if p.Healthy() || p.Snapshot().HealthySessions == 0 {
			t.Fatal("old session counted for new opens or prematurely killed")
		}
		if err := flow.Send([]byte("retained")); err != nil {
			t.Fatal(err)
		}
		if err := udp.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var buf [16]byte
		n, _, e := udp.ReadFromUDP(buf[:])
		if e != nil || string(buf[:n]) != "retained" {
			t.Fatal("old flow lost", e)
		}
		return
	case "inflight", "sibling":
		// The second session is requested for capacity before losing the first.
		udp, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		defer udp.Close()
		flow, e := p.OpenDatagram(ctx, udp.LocalAddr().(*net.UDPAddr).AddrPort())
		if e != nil {
			t.Fatal(e)
		}
		defer flow.Close()
		wait := make(chan error, 1)
		go func() { wait <- p.Warm(ctx) }()
		want := int32(0)
		if mode == "inflight" {
			select {
			case <-creating:
			case <-time.After(2 * time.Second):
				t.Fatal("не начато создание второго сеанса")
			}
			want = 1
		} else if err := <-wait; err != nil {
			t.Fatal(err)
		}
		transport.LoseRelaySocketForTest(t, original.Load())
		if end := waitForEndedSession(t, p); end.PathFailure != "socket_closed" {
			t.Fatal("нет категории потери сокета", end.PathFailure)
		}
		if mode == "inflight" {
			close(allow)
			if err := <-wait; err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(700 * time.Millisecond)
		if tickets.Load() != 2 || recoveries.Load() != want || epochs.Load() != 0 || p.Snapshot().HealthySessions != 1 {
			t.Fatalf("тикетов %d, восстановлений %d, изменений %d, живых %d", tickets.Load(), recoveries.Load(), epochs.Load(), p.Snapshot().HealthySessions)
		}
		return
	case "socket", "offline_socket", "permission", "retired", "intentional", "revoked":
		expectedChanges = 0
		hold.Store(mode == "offline_socket" || mode == "retired")
		if mode == "permission" {
			p.SetFleetAdmission(true, false, time.Now().Add(time.Minute), true)
		}
		if mode == "revoked" {
			verifier.Update(keys, []string{"test"})
		} else if mode == "intentional" {
			if err := original.Load().Close(); err != nil {
				t.Fatal(err)
			}
		} else {
			transport.LoseRelaySocketForTest(t, original.Load())
		}
		end := waitForEndedSession(t, p)
		if mode == "revoked" && end.Reason != "device_revoked" {
			t.Fatal(end.Reason)
		}
		if mode != "revoked" && mode != "intentional" && end.PathFailure != "socket_closed" {
			t.Fatal("нет точного этапа ошибки", end.PathFailure)
		}
		if mode != "socket" {
			if mode == "retired" {
				p.SetDraining(true)
				p.SetDraining(false)
				hold.Store(false)
			}
			time.Sleep(700 * time.Millisecond)
			if tickets.Load() != 1 || recoveries.Load() != 0 || epochs.Load() != 0 {
				t.Fatal("самовольное создание сеанса")
			}
			if mode == "retired" || mode == "intentional" || mode == "revoked" {
				return
			}
			if mode == "permission" {
				p.SetFleetAdmission(true, true, time.Now().Add(time.Minute), true)
			}
			hold.Store(false)
			start = time.Now()
		}
	case "egress":
		gate.moveIP.Store(true)
	case "loss":
		gate.lostReplies.Store(2)
		time.Sleep(2200 * time.Millisecond)
		if gate.lostReplies.Load() != 0 || recoveries.Load() != 0 || epochs.Load() != 0 || tickets.Load() != 1 {
			t.Fatal("разовая потеря вызвала замену")
		}
		return
	case "wan":
		gate.dropAll.Store(true)
		// Две реальные неудачные попытки QUIC, затем общая пауза даже при частых OPEN.
		for p.Snapshot().CreationFailures < 2 && ctx.Err() == nil {
			time.Sleep(50 * time.Millisecond)
		}
		if tickets.Load() != 3 {
			t.Fatal("число попыток", tickets.Load())
		}
		for range 12 {
			_ = p.Warm(ctx)
			time.Sleep(100 * time.Millisecond)
		}
		if tickets.Load() != 3 || epochs.Load() != 1 || recoveries.Load() != 0 {
			t.Fatal("шторм")
		}
		hold.Store(true)
		gate.dropAll.Store(false)
		if err := p.Warm(ctx); err == nil {
			t.Fatal("создание при подтверждённом OfflineHold")
		}
		hold.Store(false)
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal("нет восстановления после backoff")
		}
		if tickets.Load() != 4 || recoveries.Load() != 1 {
			t.Fatal(tickets.Load(), recoveries.Load())
		}
		return
	default:
		gate.blackhole.Store(true)
	}
	select {
	case <-time.After(3 * time.Second):
		t.Fatalf("нет восстановления, попыток %d, здоровых сеансов %d, завершений %d", tickets.Load(), p.Snapshot().HealthySessions, len(p.Snapshot().RecentSessionEnds))
	case <-ready:
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		var b [64]byte
		n, peer, e := udp.ReadFromUDP(b[:])
		if e == nil {
			_, _ = udp.WriteToUDP(b[:n], peer)
		}
	}()
	flow, err := p.OpenDatagram(ctx, udp.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	if err = flow.Send([]byte("match")); err != nil {
		t.Fatal(err)
	}
	got, err := flow.Receive(ctx)
	elapsed := time.Since(start)
	if mode == "egress" && elapsed >= 1500*time.Millisecond {
		t.Fatal("ожидание таймаута вместо наблюдения адреса", elapsed)
	}
	if err != nil || string(got) != "match" || elapsed >= 3*time.Second || gate.replyPath.Load() == first || epochs.Load() != expectedChanges || recoveries.Load() != 1 || tickets.Load() != 2 {
		t.Fatal(elapsed, err, epochs.Load(), recoveries.Load(), tickets.Load())
	}
	t.Logf("UDP %d → %d, ответ через %s, восстановлений %d", first, gate.replyPath.Load(), elapsed, recoveries.Load())
}

func waitForEndedSession(t *testing.T, p *transport.Pool) transport.PoolSessionEnd {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ends := p.Snapshot().RecentSessionEnds; len(ends) == 1 {
			return ends[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("служба не зарегистрировала обрыв")
	return transport.PoolSessionEnd{}
}
