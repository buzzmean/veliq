package transport_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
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

func TestAntiLossRelayCompatibility(t *testing.T) {
	for _, support := range []bool{false, true} {
		for _, clientEnabled := range []bool{false, true} {
			st, ct, err := labcert.Pair()
			if err != nil {
				t.Fatal(err)
			}
			if clientEnabled {
				ct.NextProtos = protocol.BurstALPNs(ct.NextProtos)
			}
			r, err := relay.Listen("127.0.0.1:0", relay.Config{TLS: st, AdaptiveAntiPacketLossV1: support, Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			pool, err := transport.NewPool(ctx, transport.DefaultPoolConfig(), func(ctx context.Context) (*transport.Client, error) {
				return transport.Dial(ctx, r.Addr().String(), ct)
			})
			if err != nil {
				t.Fatal(err)
			}
			pool.SetGameRelayLoad(.1)
			socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			for _, request := range []bool{false, true} {
				flowCtx := ctx
				if request {
					flowCtx = protocol.WithGameDatagram(ctx)
				}
				d, err := pool.OpenDatagram(flowCtx, socket.LocalAddr().(*net.UDPAddr).AddrPort())
				if err != nil {
					t.Fatal(err)
				}
				if d.(interface{ AntiLossNegotiated() bool }).AntiLossNegotiated() != (request && support && clientEnabled) {
					t.Fatal(request, support)
				}
				data := []byte{0x31, 0x32, 0, 0xff}
				if err = d.Send(data); err != nil {
					t.Fatal(err)
				}
				socket.SetDeadline(time.Now().Add(time.Second))
				var buf [2048]byte
				n, addr, err := socket.ReadFromUDP(buf[:])
				if err != nil || !bytes.Equal(buf[:n], data) {
					t.Fatal(n, err)
				}
				if _, err = socket.WriteToUDP(data, addr); err != nil {
					t.Fatal(err)
				}
				got, err := d.Receive(ctx)
				if err != nil || !bytes.Equal(data, got) {
					t.Fatal(got, err)
				}
				d.Close()
			}
			socket.Close()
			pool.Close()
			cancel()
			r.Close()
		}
	}
}

func TestAntiLossEncryptedLink(t *testing.T) { testBurstLink(t, false) }
func TestVoiceEncryptedLink(t *testing.T)    { testBurstLink(t, true) }
func testBurstLink(t *testing.T, voice bool) {
	st, ct, err := labcert.Pair()
	if err != nil {
		t.Fatal(err)
	}
	ct.NextProtos = protocol.BurstALPNs(ct.NextProtos)
	var gameRecovered, voiceRecovered atomic.Uint64
	cfg := transport.DefaultPoolConfig()
	cfg.GameRecovered = func(n uint64) { gameRecovered.Add(n) }
	size, every := 4, uint32(20)
	if voice {
		ct.NextProtos = protocol.VoiceALPNs(ct.NextProtos)
		cfg.VoiceRecovered = &voiceRecovered
		size, every = 160, 40
	}
	r, err := relay.Listen("127.0.0.1:0", relay.Config{TLS: st, AdaptiveAntiPacketLossV1: true, Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	bridge := newPathBridge(t, r.Addr().(*net.UDPAddr))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := transport.NewPool(ctx, cfg, func(ctx context.Context) (*transport.Client, error) {
		return transport.Dial(ctx, bridge.gate.LocalAddr().String(), ct)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	pool.SetGameRelayLoad(.2)
	origin, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	op := protocol.WithGameDatagram(ctx)
	if voice {
		op = protocol.WithVoice(ctx)
	}
	d, err := pool.OpenDatagram(op, origin.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if !d.(interface{ AntiLossNegotiated() bool }).AntiLossNegotiated() {
		t.Fatal("нет согласования")
	}
	bridge.dropEvery.Store(every)
	bridge.dropReplyEvery.Store(every)
	replies := make(chan map[uint32]int, 1)
	read, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		seen := make(map[uint32]int)
		for {
			b, err := d.Receive(read)
			if err != nil {
				break
			}
			if len(b) == size {
				seen[binary.BigEndian.Uint32(b)]++
			}
		}
		replies <- seen
	}()

	const packets = 1000
	done := make(chan map[uint32]int, 1)
	go func() {
		seen := make(map[uint32]int)
		b := make([]byte, size)
		for {
			n, peer, err := origin.ReadFromUDP(b[:])
			if err != nil {
				break
			}
			if n == size {
				seen[binary.BigEndian.Uint32(b[:4])]++
				_, _ = origin.WriteToUDP(b[:n], peer)
			}
		}
		done <- seen
	}()
	b := make([]byte, size)
	for i := range packets {
		binary.BigEndian.PutUint32(b[:], uint32(i))
		if err := d.Send(b[:]); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	origin.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	seen := <-done
	for seq, n := range seen {
		if n != 1 {
			t.Fatal(seq, n)
		}
	}
	stop()
	returned := <-replies
	for seq, n := range returned {
		if n != 1 {
			t.Fatal("дубликат в игре", seq, n)
		}
	}
	d.Close()
	until := time.Now().Add(time.Second)
	for r.Metrics.Flows.Load() != 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	down := pool.Snapshot().RecoveredPackets
	if gameRecovered.Load() != down {
		t.Fatal("неверный игровой счётчик службы", gameRecovered.Load(), down)
	}
	if voice {
		if down != 0 || r.Metrics.RecoveredPackets.Load() != 0 {
			t.Fatal("голос попал в игровые счётчики")
		}
		down = voiceRecovered.Load()
	}
	t.Logf("Клиент получил %d/%d уникальных ответов; счётчик восстановлений службы %d", len(returned), len(seen), down)
	if len(returned) < len(seen)-20 || down == 0 {
		t.Fatal("защита обратного направления")
	}
	recovered := r.Metrics.RecoveredPackets.Load()
	if voice {
		recovered = r.Metrics.VoicePacketsRecovered.Load()
	}
	t.Logf("UDP-сервер получил %d/%d уникальных пакетов; восстановлено релеем %d", len(seen), packets, recovered)
	if len(seen) < 980 || recovered == 0 {
		t.Fatal("недостаточная доставка")
	}
}

func TestAntiLossTicketLease(t *testing.T) {
	st, ct, err := labcert.Pair()
	if err != nil {
		t.Fatal(err)
	}
	issuer, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, err := relay.Listen("127.0.0.1:0", relay.Config{TLS: st, AdaptiveAntiPacketLossV1: true, TicketVerifier: security.NewTicketVerifier(map[string]ed25519.PublicKey{"issuer": issuer}, "lab-relay")})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	now := time.Now()
	device := ct.Certificates[0].PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
	ticket, err := security.Sign("ticket", "issuer", key, security.Ticket{ID: "loss-lease-once", DeviceID: "lab-client", DeviceKey: security.Fingerprint(device), RelayID: "lab-relay", IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c, err := transport.DialWithTicket(protocol.WithGameDatagram(ctx), r.Addr().String(), ct, ticket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if lease := c.Lease(); !lease.Supported || lease.State != "authorized" {
		t.Fatal(lease)
	}
}
