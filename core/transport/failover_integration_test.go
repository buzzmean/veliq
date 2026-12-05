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
	r, err := relay.Listen("127.0.0.1:0", relay.Config{TLS: st, TicketVerifier: security.NewTicketVerifier(map[string]ed25519.PublicKey{"issuer": pub}, "test-relay"), Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	gate := newPathBridge(t, r.Addr().(*net.UDPAddr))
	device := ct.Certificates[0].PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
	var tickets, epochs, recoveries atomic.Int32
	ready := make(chan time.Duration, 2)
	cfg := transport.DefaultPoolConfig()
	var hold atomic.Bool
	cfg.Failover = &transport.FailoverConfig{Offline: hold.Load, Changed: func(time.Time) { epochs.Add(1) }, Restored: func(elapsed time.Duration) { recoveries.Add(1); ready <- elapsed }}
	ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
	defer cancel()
	p, err := transport.NewPool(ctx, cfg, func(ctx context.Context) (*transport.Client, error) {
		now := time.Now()
		ticket, err := security.Sign("ticket", "issuer", key, security.Ticket{ID: fmt.Sprintf("failover-%d", tickets.Add(1)), DeviceID: "test", DeviceKey: security.Fingerprint(device), RelayID: "test-relay", IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
		if err != nil {
			return nil, err
		}
		return transport.DialWithTicket(ctx, gate.gate.LocalAddr().String(), ct, ticket)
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
	switch mode {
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
		t.Fatalf("нет восстановления: %+v", p.Snapshot())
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
	if err != nil || string(got) != "match" || elapsed >= 3*time.Second || gate.replyPath.Load() == first || epochs.Load() != 1 || recoveries.Load() != 1 || tickets.Load() != 2 {
		t.Fatal(elapsed, err, epochs.Load(), recoveries.Load(), tickets.Load())
	}
	t.Logf("UDP %d → %d, ответ через %s, восстановлений %d", first, gate.replyPath.Load(), elapsed, recoveries.Load())
}
