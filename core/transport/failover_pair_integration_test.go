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

	"github.com/buzzmean/veliq/core/security"
	"github.com/buzzmean/veliq/core/transport"
	"github.com/buzzmean/veliq/services/relay"
	"github.com/buzzmean/veliq/tools/labcert"
)

// Оба релея уже аутентифицированы. На первом пути пропадают все
// пакеты, на втором — только пакеты исходной сессии.
func TestFailoverPairRestoresReachableRelay(t *testing.T) {
	testFailoverPair(t, false)
}

func TestFailoverIndependentRelayLoss(t *testing.T) {
	testFailoverPair(t, true)
}

func testFailoverPair(t *testing.T, independent bool) {
	t.Helper()
	st, ct, err := labcert.Pair()
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device := ct.Certificates[0].PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	var gates [2]*pathBridge
	var pools [2]*transport.Pool
	var tickets [2]atomic.Int32
	var changed atomic.Int32
	restored := make(chan time.Duration, 2)
	firstRetry := make(chan struct{})
	secondRetry := make(chan struct{})
	cfg := transport.DefaultPoolConfig()
	if independent {
		cfg.CreateTimeout = 1200 * time.Millisecond
	}
	cfg.Failover = &transport.FailoverConfig{
		Offline:  func() bool { return false },
		Changed:  func(time.Time) { changed.Add(1) },
		Restored: func(elapsed time.Duration) { restored <- elapsed },
	}
	for i, id := range []string{"first", "second"} {
		srv, err := relay.Listen("127.0.0.1:0", relay.Config{TLS: st.Clone(), TicketVerifier: security.NewTicketVerifier(map[string]ed25519.PublicKey{"issuer": pub}, id), Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		gate := newPathBridge(t, srv.Addr().(*net.UDPAddr))
		gates[i] = gate
		p, err := transport.NewPool(ctx, cfg, func(ctx context.Context) (*transport.Client, error) {
			n := tickets[i].Add(1)
			if i == 0 && n == 2 {
				close(firstRetry)
			}
			if i == 0 && n == 3 && !independent && tickets[1].Load() == 1 {
				close(secondRetry)
			}
			now := time.Now()
			ticket, err := security.Sign("ticket", "issuer", key, security.Ticket{ID: fmt.Sprintf("%s-%d", id, n), DeviceID: "test", DeviceKey: security.Fingerprint(device), RelayID: id, IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
			if err != nil {
				return nil, err
			}
			return transport.DialWithTicket(ctx, gate.gate.LocalAddr().String(), ct.Clone(), ticket)
		})
		if err != nil {
			t.Fatal(err)
		}
		pools[i] = p
		defer p.Close()
		if err := p.Warm(ctx); err != nil {
			t.Fatal(err)
		}
	}
	gates[0].dropAll.Store(true)
	select {
	case <-firstRetry:
	case <-ctx.Done():
		t.Fatal("нет попытки на первом пути")
	}
	var deadline <-chan time.Time
	if independent {
		// Вторая ошибка первого релея включает паузу в восемь секунд.
		// Второй релей ещё отвечает несколько периодов проверки пути.
		for pools[0].Snapshot().CreationFailures < 2 {
			select {
			case <-ctx.Done():
				t.Fatal("не воспроизведены тайм-ауты первого релея")
			case <-time.After(25 * time.Millisecond):
			}
		}
		time.Sleep(1400 * time.Millisecond)
		deadline = time.After(5 * time.Second)
	}
	gates[1].blackhole.Store(true)
	// Создаём спрос на первый путь сразу после его первой ошибки.
	// Старый таймер с более ранней фазой не должен присвоить повтор.
	pressure := time.NewTicker(10 * time.Millisecond)
	defer pressure.Stop()
wait:
	for {
		select {
		case elapsed := <-restored:
			t.Logf("второй путь восстановлен через %v после последнего ответа", elapsed)
			break wait
		case <-secondRetry:
			t.Fatal("повтор на первом пути до восстановления второго")
		case <-deadline:
			t.Fatal("пауза недоступного релея задержала второй путь")
		case <-pressure.C:
			if !independent && pools[0].Snapshot().CreationFailures > 0 && tickets[1].Load() == 1 {
				_ = pools[0].Warm(ctx)
			}
		case <-ctx.Done():
			t.Fatal("нет восстановления на втором пути")
		}
	}
	if independent && tickets[0].Load() != 3 {
		t.Fatal("ускорен повтор самого недоступного релея")
	}
	if changed.Load() != 2 || pools[0].Healthy() || !pools[1].Healthy() || tickets[1].Load() != 2 || gates[1].first.Load() == gates[1].replyPath.Load() {
		t.Fatal("не подтверждена новая сессия на резервном пути")
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		var buf [32]byte
		if n, peer, err := udp.ReadFromUDP(buf[:]); err == nil {
			_, _ = udp.WriteToUDP(buf[:n], peer)
		}
	}()
	d, err := pools[1].OpenDatagram(ctx, udp.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.Send([]byte("new-flow")); err != nil {
		t.Fatal(err)
	}
	if reply, err := d.Receive(ctx); err != nil || string(reply) != "new-flow" {
		t.Fatalf("нет ответа через второй релей: %v", err)
	}
}
