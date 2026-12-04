package protocol

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAntiLossNegotiation(t *testing.T) {
	o := Open{UDP, 1, netip.MustParseAddrPort("192.0.2.1:7777")}
	for _, on := range []bool{false, true} {
		var b bytes.Buffer
		if err := o.WriteOptions(&b, on); err != nil || b.Len() != OpenSize {
			t.Fatal(err)
		}
		old, err := ReadOpen(bytes.NewReader(b.Bytes()))
		if (!on && (err != nil || old != o)) || (on && err == nil) {
			t.Fatal(old, err)
		}
		var option bool
		got, err := ReadOpenOptions(&b, &option)
		if got != o {
			t.Fatal(got, o)
		}
		if err != nil || option != on {
			t.Fatal(option, err)
		}
	}
}
func TestAntiLossWindow(t *testing.T) {
	var w BurstWindow
	for _, s := range []uint32{0xfffffffe, 0, 0xffffffff, 1} {
		if ok, _ := w.Accept(s, false); !ok {
			t.Fatal(s)
		}
		if ok, _ := w.Accept(s, true); ok {
			t.Fatal("дубликат", s)
		}
	}
	w.Accept(2, true)
	w.Accept(2, false)
	w.Accept(3, true)
	if ok, n := w.Accept(131, false); !ok || n != 1 {
		t.Fatal(ok, n)
	}
	if ok, _ := w.Accept(3, false); ok {
		t.Fatal("слишком старый пакет")
	}
	var seq uint32 = 132
	if n := testing.AllocsPerRun(1000, func() { seq++; w.Accept(seq, false); w.Accept(seq, true) }); n != 0 {
		t.Fatal(n)
	}
}
func TestAntiLossTrigger(t *testing.T) {
	at := time.Now()
	var b trigger
	if b.active(at, 100, 1000) || b.active(at.Add(time.Second), 100, 1100) {
		t.Fatal("чистый канал")
	}
	if !b.active(at.Add(2*time.Second), 102, 1200) {
		t.Fatal("две потери")
	}
	if !b.active(at.Add(4*time.Second), 104, 1300) {
		t.Fatal("продление")
	}
	if !b.active(at.Add(15*time.Second), 104, 1400) || b.active(at.Add(16*time.Second), 104, 1400) {
		t.Fatal("cooldown")
	}
}
func TestAntiLossDatagrams(t *testing.T) {
	var sent, lost atomic.Uint64
	var overloaded atomic.Bool
	var mu sync.Mutex
	delivered := map[uint32]int{}
	var recovered uint64
	var w BurstWindow
	var copies int
	send := func(b []byte) error {
		id, seq, dup, ok := ProtectedFrame(b)
		if !ok || id != 7 {
			t.Error("кадр")
			return nil
		}
		number := binary.BigEndian.Uint32(b[BurstHeader:])
		mu.Lock()
		defer mu.Unlock()
		sent.Add(1)
		if dup {
			copies++
		}
		// Потери 5% в каждом классе, включая совпадающие потери обеих попыток.
		if !dup && number%20 == 0 || dup && (number/20+number)%20 == 0 {
			lost.Add(1)
			return nil
		}
		accept, n := w.Accept(seq, dup)
		recovered += n
		if accept {
			delivered[number]++
		}
		return nil
	}
	s := NewBurstSender(func() (uint64, uint64) { return lost.Load(), sent.Load() }, func() bool { return !overloaded.Load() }, send)
	defer s.Close()
	var p [4]byte
	for i := range 1000 {
		binary.BigEndian.PutUint32(p[:], uint32(i))
		handled, err := s.Try(7, p[:])
		if err != nil {
			t.Fatal(err)
		}
		if !handled {
			sent.Add(1)
			if i%20 == 0 {
				lost.Add(1)
			} else {
				mu.Lock()
				delivered[uint32(i)]++
				mu.Unlock()
			}
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	if handled, _ := s.Try(7, make([]byte, BurstMax-BurstHeader+1)); handled {
		t.Fatal("MTU")
	}
	overloaded.Store(true)
	if handled, _ := s.Try(7, p[:]); handled {
		t.Fatal("нагрузка")
	}
	mu.Lock()
	defer mu.Unlock()
	for id, n := range delivered {
		if n != 1 {
			t.Fatal(id, n)
		}
	}
	if len(delivered) < 985 || recovered == 0 || copies == 0 {
		t.Fatal(len(delivered), recovered, copies)
	}
	t.Logf("уникальных %d/1000, копий %d, подтверждённых восстановлений %d", len(delivered), copies, recovered)
}

func TestAntiLossCleanAndRecoveryAccounting(t *testing.T) {
	sent := uint64(0)
	b := NewBurstSender(func() (uint64, uint64) { return 0, sent }, func() bool { return true }, func([]byte) error { t.Fatal("копия на чистом канале"); return nil })
	defer b.Close()
	for range 500 {
		if handled, _ := b.Try(1, []byte{1}); handled {
			t.Fatal("изменён формат")
		}
		sent++
	}
	var recovered atomic.Uint64
	d := FlowDelivery{Recovered: &recovered}
	yes := func() bool { return true }
	d.Deliver(1, true, yes)
	d.Deliver(1, false, func() bool { t.Fatal("поздний оригинал"); return false })
	d.Deliver(2, true, func() bool { return false })
	d.Deliver(2, false, yes)
	d.Deliver(3, true, yes)
	d.Close()
	d.Close()
	if recovered.Load() != 1 {
		t.Fatal(recovered.Load())
	}
}
