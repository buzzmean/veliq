package transport_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/protocol"
	"github.com/buzzmean/veliq/core/security"
	"github.com/buzzmean/veliq/core/transport"
	"github.com/buzzmean/veliq/services/relay"
	"github.com/buzzmean/veliq/tools/labcert"
)

func TestVoiceTicketCompatibility(t *testing.T) {
	for _, mode := range []string{"voice", "plain", "old-apl", "client-off"} {
		t.Run(mode, func(t *testing.T) {
			st, ct, err := labcert.Pair()
			if err != nil {
				t.Fatal(err)
			}
			if mode == "old-apl" {
				old := st.Clone()
				old.NextProtos = protocol.BurstALPNs([]string{protocol.LeaseALPN})
				st.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return old, nil }
			}
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			r, err := relay.Listen("127.0.0.1:0", relay.Config{TLS: st, AdaptiveAntiPacketLossV1: mode != "plain", Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, TicketVerifier: security.NewTicketVerifier(map[string]ed25519.PublicKey{"issuer": pub}, "lab")})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			now := time.Now()
			device := ct.Certificates[0].PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
			ticket, e := security.Sign("ticket", "issuer", key, security.Ticket{ID: "test", DeviceID: "voice", DeviceKey: security.Fingerprint(device), RelayID: "lab", IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			cfg := transport.DefaultPoolConfig()
			var recovered atomic.Uint64
			if mode != "client-off" {
				cfg.VoiceRecovered = &recovered
			}
			p, e := transport.NewPool(ctx, cfg, func(ctx context.Context) (*transport.Client, error) {
				return transport.DialWithTicket(ctx, r.Addr().String(), ct, ticket)
			})
			if e != nil {
				t.Fatal(e)
			}
			defer p.Close()
			p.SetGameRelayLoad(.2)
			socket, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if e != nil {
				t.Fatal(e)
			}
			defer socket.Close()
			for _, load := range []float64{.2, .81} {
				p.SetGameRelayLoad(load)
				flow, e := p.OpenDatagram(protocol.WithVoice(ctx), socket.LocalAddr().(*net.UDPAddr).AddrPort())
				if e != nil {
					t.Fatal(e)
				}
				if got := flow.(interface{ AntiLossNegotiated() bool }).AntiLossNegotiated(); got != (mode == "voice" && load <= .8) {
					t.Fatal(mode, load, got)
				}
				if e = flow.Send([]byte("voice")); e != nil {
					t.Fatal(e)
				}
				var b [32]byte
				socket.SetReadDeadline(time.Now().Add(time.Second))
				n, peer, e := socket.ReadFromUDP(b[:])
				if e != nil || string(b[:n]) != "voice" {
					t.Fatal(e)
				}
				if _, e = socket.WriteToUDP(b[:n], peer); e != nil {
					t.Fatal(e)
				}
				got, e := flow.Receive(ctx)
				if e != nil || string(got) != "voice" {
					t.Fatal(e)
				}
				flow.Close()
			}
			if recovered.Load() != 0 || r.Metrics.VoicePacketsRecovered.Load() != 0 {
				t.Fatal("чистый канал")
			}
		})
	}
}
