package gameudp

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func BenchmarkClubEstablishedUDP(b *testing.B) {
	e := NewLadder(nil)
	e.Configure(app, true)
	e.SetReason("")
	at := time.Unix(1000, 0)
	f, err := e.Open(Key{Network: strings.Repeat("a", 64), Application: app, PID: 1, Birth: 2, Source: netip.MustParseAddrPort("192.0.2.1:50000"), Destination: netip.MustParseAddrPort("18.157.46.1:7766")}, at)
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i <= 8; i++ {
		at = at.Add(time.Second)
		e.Outgoing(f, 80, at)
		e.Reply(f, 100, at)
		e.Tick(at)
	}
	if !f.learned {
		b.Fatal("нет подтверждения обмена")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Outgoing(f, 80, at)
		e.Reply(f, 100, at)
	}
}
