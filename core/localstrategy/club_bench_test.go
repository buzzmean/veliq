package localstrategy

import "testing"

func BenchmarkClubEstablishedTCP(b *testing.B) {
	e := New()
	if err := e.Reload(Config{Version: 1, Enabled: true, User: []Profile{profile()}}); err != nil {
		b.Fatal(err)
	}
	m := metadata()
	raw := packet(6, make([]byte, 900))
	raw[33] = 0x18
	s := e.current.Load()
	st := State{done: true, applied: true, generation: s.generation, applicationRevision: applicationDigest(s, m.Application), selectedID: "test"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !e.Process(raw, &st, m).Active {
			b.Fatal("утрачено состояние соединения")
		}
	}
}
