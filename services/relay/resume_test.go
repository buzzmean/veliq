package relay

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/protocol"
)

func resumeFixture(t *testing.T, r *udpRegistry) (protocol.ResumeToken, *udpAssociation, *flow) {
	t.Helper()
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := new(flow)
	x := &session{deviceID: "owner", peerKey: []byte("test-key")}
	tok, ok := r.bind(nil, sock, udpBinding{x, f, 1}, netip.MustParseAddrPort("192.0.2.1:7766"), protocol.ResumeToken{})
	if !ok {
		t.Fatal("регистрация")
	}
	return tok, f.association, f
}
func TestResumeGraceAndLimit(t *testing.T) {
	r := newRegistry(80*time.Millisecond, 1)
	defer r.close()
	tok, a, f := resumeFixture(t, r)
	tok2, b, g := resumeFixture(t, r)
	a.detach(f, true)
	b.detach(g, true)
	if r.find(tok) != a || r.find(tok2) != nil {
		t.Fatal("лимит парковки")
	}
	if _, err := b.socket.WriteToUDP([]byte{1}, a.socket.LocalAddr().(*net.UDPAddr)); err == nil {
		t.Fatal("сокет сверх лимита открыт")
	}
	done := make(chan struct{})
	go func() { r.readers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("чтение не завершилось")
	}
	if r.find(tok) != nil {
		t.Fatal("токен пережил срок")
	}
	if _, err := a.socket.WriteToUDP([]byte{1}, a.socket.LocalAddr().(*net.UDPAddr)); err == nil {
		t.Fatal("сокет пережил срок")
	}
}
func TestResumeTokenOwnershipAndRotation(t *testing.T) {
	r := newRegistry(time.Second, 2)
	defer r.close()
	tok, a, f := resumeFixture(t, r)
	a.detach(f, true)
	claimant := &session{deviceID: "owner", peerKey: []byte("test-key")}
	claim := func(tk protocol.ResumeToken, dst netip.AddrPort) (protocol.ResumeToken, bool) {
		return r.bind(a, a.socket, udpBinding{claimant, new(flow), 8}, dst, tk)
	}
	bad := tok
	bad[7] ^= 1
	if _, ok := claim(bad, a.dst); ok {
		t.Fatal("неверный токен")
	}
	claimant.deviceID = "other"
	if _, ok := claim(tok, a.dst); ok {
		t.Fatal("чужое устройство")
	}
	claimant.deviceID = "owner"
	claimant.peerKey = []byte("other-key")
	if _, ok := claim(tok, a.dst); ok {
		t.Fatal("чужой ключ")
	}
	claimant.peerKey = []byte("test-key")
	if _, ok := claim(tok, netip.MustParseAddrPort("192.0.2.2:7766")); ok {
		t.Fatal("другая цель")
	}
	next, ok := claim(tok, a.dst)
	if !ok || next == tok || r.find(tok) != nil || r.find(next) != a {
		t.Fatal("ротация")
	}
	if _, ok := claim(tok, a.dst); ok {
		t.Fatal("повтор токена")
	}
	a.detach(a.owner.f, false)
}
