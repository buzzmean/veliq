package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/protocol"
	"github.com/buzzmean/veliq/core/security"
	"github.com/buzzmean/veliq/core/transport"
	"github.com/buzzmean/veliq/tools/labcert"
	"github.com/quic-go/quic-go"
)

func TestResumeAuthenticatedGrace(t *testing.T) {
	st, ct, err := labcert.Pair()
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server, err := Listen("127.0.0.1:0", Config{TLS: st, TicketVerifier: security.NewTicketVerifier(map[string]ed25519.PublicKey{"issuer": pub}, "test"), UDPSessionResumptionV1: true, Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	origin, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	target := origin.LocalAddr().(*net.UDPAddr).AddrPort()
	ct.NextProtos = protocol.ResumeALPNs([]string{protocol.LeaseALPN})
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	var ticketID int
	login := func(id string) *quic.Conn {
		t.Helper()
		q, e := quic.DialAddr(ctx, server.Addr().String(), ct, transport.ClientQUICConfig())
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { q.CloseWithError(0, "test") })
		ticketID++
		now := time.Now()
		raw, e := security.Sign("ticket", "issuer", priv, security.Ticket{ID: fmt.Sprintf("wire-%d", ticketID), DeviceID: id, DeviceKey: security.Fingerprint(ct.Certificates[0].PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)), RelayID: "test", IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
		if e != nil {
			t.Fatal(e)
		}
		s, e := q.OpenStreamSync(ctx)
		if e != nil {
			t.Fatal(e)
		}
		s.SetDeadline(now.Add(time.Second))
		if e = protocol.WriteTicket(s, raw); e != nil {
			t.Fatal(e)
		}
		if ack, e := protocol.ReadLeaseAck(s); e != nil || ack.Status != 0 {
			t.Fatal("тикет", e)
		}
		s.Close()
		return q
	}
	open := func(q *quic.Conn, id uint32, token protocol.ResumeToken, want byte) protocol.ResumeToken {
		t.Helper()
		s, e := q.OpenStreamSync(ctx)
		if e != nil {
			t.Fatal(e)
		}
		s.SetDeadline(time.Now().Add(time.Second))
		if e = (protocol.Open{Kind: protocol.UDP, ID: id, Destination: target}).WriteGameOpen(s, false, &token); e != nil {
			t.Fatal(e)
		}
		var ack [1]byte
		if _, e = io.ReadFull(s, ack[:]); e != nil || ack[0] != want {
			t.Fatal("ответ OPEN", ack, e)
		}
		if want == 0 {
			if _, e = io.ReadFull(s, token[:]); e != nil {
				t.Fatal(e)
			}
		} else {
			s.Close()
		}
		return token
	}
	owner := login("device")
	tok := open(owner, 1, protocol.ResumeToken{}, 0)
	other := login("other")
	open(other, 1, tok, protocol.ResumeDenied)
	replacement := login("device")
	bad := tok
	bad[0] ^= 1
	open(replacement, 1, bad, protocol.ResumeDenied)
	next := open(replacement, 2, tok, 0)
	if tok == next {
		t.Fatal("повтор токена")
	}
	open(replacement, 3, tok, protocol.ResumeDenied)
	entry := server.resume.find(next)
	if entry == nil {
		t.Fatal("нет привязки")
	}
	replacement.CloseWithError(0, "path lost")
	until := time.Now().Add(time.Second)
	for {
		server.resume.mu.Lock()
		parked := server.resume.parked
		server.resume.mu.Unlock()
		if parked == 1 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("сокет не переведён в PARKED")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n, e := origin.WriteToUDP([]byte("parked"), entry.socket.LocalAddr().(*net.UDPAddr)); e != nil || n != 6 {
		t.Fatal(e)
	}
	deadline := time.Now().Add(11 * time.Second)
	for server.resume.find(next) != nil && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if server.resume.find(next) != nil {
		t.Fatal("истекший токен доступен")
	}
	open(owner, 4, next, protocol.ResumeDenied)
	done := make(chan struct{})
	go func() { server.resume.readers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("читатель не завершился")
	}
	if _, e := entry.socket.Write([]byte("expired")); e == nil {
		t.Fatal("дескриптор ещё открыт")
	}
}
