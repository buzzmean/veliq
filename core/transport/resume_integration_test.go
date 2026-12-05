package transport_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/protocol"
	"github.com/buzzmean/veliq/core/routing"
	"github.com/buzzmean/veliq/core/security"
	"github.com/buzzmean/veliq/core/transport"
	"github.com/buzzmean/veliq/services/relay"
	"github.com/buzzmean/veliq/tools/labcert"
)

func TestUDPSessionResumptionMatch(t *testing.T) {
	for _, mode := range []string{"resume", "downlink-load", "client-off", "relay-off", "restart"} {
		t.Run(mode, func(t *testing.T) { t.Parallel(); testResumeMatch(t, mode) })
	}
}
func testResumeMatch(t *testing.T, mode string) {
	st, ct, err := labcert.Pair()
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := relay.Config{AdaptiveAntiPacketLossV1: mode == "downlink-load", TLS: st, UDPSessionResumptionV1: mode != "relay-off", TicketVerifier: security.NewTicketVerifier(map[string]ed25519.PublicKey{"issuer": pub}, "test-relay"), Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	r, err := relay.Listen("127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { r.Close() }()
	gate := newPathBridge(t, r.Addr().(*net.UDPAddr))
	device := ct.Certificates[0].PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
	var tickets, resumed atomic.Int32
	pc := transport.DefaultPoolConfig()
	pc.Failover = &transport.FailoverConfig{Offline: func() bool { return false }, Changed: func(time.Time) {}, Restored: func(time.Duration) {}}
	if mode != "client-off" {
		pc.UDPResumed = func() { resumed.Add(1) }
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	pool, err := transport.NewPool(ctx, pc, func(ctx context.Context) (*transport.Client, error) {
		now := time.Now()
		raw, err := security.Sign("ticket", "issuer", priv, security.Ticket{ID: fmt.Sprintf("resume-%d", tickets.Add(1)), DeviceID: "test", DeviceKey: security.Fingerprint(device), RelayID: "test-relay", IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
		if err != nil {
			return nil, err
		}
		if mode == "downlink-load" {
			ctx = protocol.WithGameDatagram(ctx)
		}
		return transport.DialWithTicket(ctx, gate.gate.LocalAddr().String(), ct, raw)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	origin, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	peers := make(chan netip.AddrPort, 4)
	go func() {
		var b [64]byte
		for {
			n, p, e := origin.ReadFromUDPAddrPort(b[:])
			if e != nil {
				return
			}
			peers <- p
			_, _ = origin.WriteToUDPAddrPort(b[:n], p)
		}
	}()
	engine := routing.New(4)
	engine.SetRelay("test-relay", pool)
	pool.SetGameRelayLoad(.1)
	local := routing.Flow{PID: 7, ProcessPath: "game.exe", ApplicationID: "game", Source: netip.MustParseAddrPort("127.0.0.1:30123"), Destination: origin.LocalAddr().(*net.UDPAddr).AddrPort(), ResumeGame: mode != "client-off", GameAntiLoss: mode == "downlink-load", PinnedPolicy: &routing.Policy{Route: routing.Route{RelayID: "test-relay"}, BlockOnFailure: true}}
	flow, err := engine.OpenUDP(ctx, local)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	echo := func(payload string) netip.AddrPort {
		t.Helper()
		if err := flow.Send([]byte(payload)); err != nil {
			t.Fatal(err)
		}
		b, e := flow.Receive(ctx)
		for e == nil && string(b) != "before" && string(b) != "after" {
			b, e = flow.Receive(ctx)
		}
		if e != nil || string(b) != payload {
			t.Fatal(e, string(b))
		}
		return <-peers
	}
	before := echo("before")
	time.Sleep(800 * time.Millisecond)
	port := gate.first.Load()
	start := time.Now()
	gate.blackhole.Store(true)
	if mode == "downlink-load" {
		stop := make(chan struct{})
		done := make(chan struct{})
		defer func() { close(stop); <-done }()
		go func() {
			defer close(done)
			tick := time.NewTicker(2 * time.Millisecond)
			defer tick.Stop()
			var data [1000]byte
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
					_, _ = origin.WriteToUDPAddrPort(data[:], before)
				}
			}
		}()
	}
	if mode == "restart" {
		fresh, err := relay.Listen("127.0.0.1:0", cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer fresh.Close()
		gate.nextRelay.Store(fresh.Addr().(*net.UDPAddr))
		r.Close()
	}
	if mode == "client-off" || mode == "relay-off" {
		_, e := flow.Receive(ctx)
		if e == nil || ctx.Err() != nil || resumed.Load() != 0 {
			t.Fatal("старый handle", e)
		}
		return
	}
	wait := time.NewTicker(10 * time.Millisecond)
	defer wait.Stop()
	for now := range wait.C {
		if mode == "restart" && tickets.Load() >= 2 || resumed.Load() == 1 {
			break
		}
		if now.Sub(start) >= 3*time.Second {
			t.Fatal("нет восстановления", resumed.Load(), tickets.Load(), pool.Snapshot())
		}
	}
	if mode == "restart" { // Отправка во время восстановления может быть потеряна, как в обычном UDP.
		for time.Since(start) < 3*time.Second {
			_ = flow.Send([]byte("next"))
			probe, stop := context.WithTimeout(ctx, 80*time.Millisecond)
			b, e := flow.Receive(probe)
			stop()
			if e == nil && string(b) == "next" {
				if resumed.Load() != 0 {
					t.Fatal("ложное восстановление")
				}
				return
			}
		}
		t.Fatal("не открыт новый поток")
	}
	after := echo("after")
	live := engine.Snapshot()
	if len(live) != 1 || live[0].Source != local.Source || live[0].Route.RelayID != "test-relay" {
		t.Fatal("утрачена локальная привязка игры")
	}
	elapsed := time.Since(start)
	if after != before || gate.replyPath.Load() == port || elapsed >= 3*time.Second || resumed.Load() != 1 || tickets.Load() != 2 {
		t.Fatal(before, after, elapsed, resumed.Load(), tickets.Load())
	}
	t.Logf("локальный порт %d → %d, игровой сервер видел %s → %s, ответ %s, resumed=%d", port, gate.replyPath.Load(), before, after, elapsed, resumed.Load())
}
