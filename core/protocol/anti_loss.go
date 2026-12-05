package protocol

import (
	"context"
	"encoding/binary"
	"math/bits"
	"strings"
	"sync"
	"sync/atomic"

	"time"
)

const burstSuffix = "+apl1"

func BurstALPNs(base []string) []string {
	out := make([]string, 0, len(base)*2)
	for _, name := range base {
		out = append(out, name+burstSuffix, name)
	}
	return out
}
func BurstNegotiated(name string) bool {
	return strings.HasSuffix(withoutVoice(name), burstSuffix)
}
func BaseALPN(name string) string {
	return strings.TrimSuffix(withoutVoice(name), burstSuffix)
}

const ProtectedAck byte = 0xa1
const burstOriginal byte = 0x31
const burstCopy byte = 0x32
const BurstHeader = 9
const BurstMax = 1100 // Консервативный бюджет QUIC DATAGRAM вместе с заголовком VELIQ.
type gameKey struct{}

func WithGameDatagram(ctx context.Context) context.Context {
	return context.WithValue(ctx, gameKey{}, true)
}
func GameDatagram(ctx context.Context) bool { return ctx.Value(gameKey{}) == true }

func ProtectedFrame(b []byte) (id, seq uint32, copyFrame, ok bool) {
	if len(b) < BurstHeader || len(b) > BurstMax || (b[0] != burstOriginal && b[0] != burstCopy) {
		return
	}
	return binary.BigEndian.Uint32(b[1:]), binary.BigEndian.Uint32(b[5:]), b[0] == burstCopy, true
}

// Окно допускает переупорядочение и переход uint32 через ноль.
type BurstWindow struct {
	seen, pending [2]uint64
	top           uint32
	ready         bool
}

func bits128(a [2]uint64) uint64 { return uint64(bits.OnesCount64(a[0]) + bits.OnesCount64(a[1])) }
func shift128(a *[2]uint64, d uint32) {
	if d >= 128 {
		*a = [2]uint64{}
		return
	}
	if d >= 64 {
		a[1] = a[0] << (d - 64)
		a[0] = 0
		return
	}
	a[1] = a[1]<<d | a[0]>>(64-d)
	a[0] <<= d
}
func (w *BurstWindow) Accept(seq uint32, copyFrame bool) (bool, uint64) {
	var recovered uint64
	if !w.ready {
		w.ready = true
		w.top = seq
	}
	if d := int32(seq - w.top); d > 0 {
		before := bits128(w.pending)
		shift128(&w.pending, uint32(d))
		shift128(&w.seen, uint32(d))
		recovered = before - bits128(w.pending)
		w.top = seq
	}
	age := w.top - seq
	if age >= 128 {
		return false, recovered
	}
	i, mask := age/64, uint64(1)<<(age%64)
	if !copyFrame {
		w.pending[i] &^= mask
	}
	if w.seen[i]&mask != 0 {
		return false, recovered
	}
	w.seen[i] |= mask
	if copyFrame {
		w.pending[i] |= mask
	}
	return true, recovered
}

type trigger struct {
	last, until time.Time
	lost, sent  uint64
	initialized bool
}

func (t *trigger) active(now time.Time, lost, sent uint64) bool {
	return t.sample(now, lost, sent, false)
}
func (t *trigger) sample(now time.Time, lost, sent uint64, voice bool) bool {
	if voice {
		if t.initialized && now.Sub(t.last) <= 2*time.Second && lost > t.lost && sent >= t.sent {
			t.until = now.Add(10 * time.Second)
		}
		t.initialized = true
		t.last, t.lost, t.sent = now, lost, sent
		return now.Before(t.until)
	}
	window, duration := 3*time.Second, 12*time.Second
	if !t.initialized || now.Sub(t.last) > window || lost < t.lost || sent < t.sent {
		t.initialized = true
		t.last = now
		t.lost = lost
		t.sent = sent
	} else if n, total := lost-t.lost, sent-t.sent; n >= 2 || total >= 64 && float64(n) >= .015*float64(total) {
		t.until = now.Add(duration)
		t.last = now
		t.lost = lost
		t.sent = sent
	}
	return now.Before(t.until)
}

type queuedCopy struct {
	at    time.Time
	frame []byte
}
type BurstSender struct {
	voice    bool
	mu       sync.Mutex
	trigger  trigger
	seq      uint32
	q        chan queuedCopy
	done     chan struct{}
	closed   bool
	stats    func() (uint64, uint64)
	allowed  func() bool
	send     func([]byte) error
	lastPoll time.Time
	active   bool
}

func NewBurstSender(stats func() (uint64, uint64), allowed func() bool, send func([]byte) error) *BurstSender {
	return &BurstSender{stats: stats, allowed: allowed, send: send}
}
func NewVoiceBurstSender(stats func() (uint64, uint64), allowed func() bool, send func([]byte) error) *BurstSender {
	s := NewBurstSender(stats, allowed, send)
	s.voice = true
	return s
}
func (s *BurstSender) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.done != nil {
		close(s.done)
		s.done = nil
	}
}

// Try отправляет оригинал синхронно. Только отложенная копия попадает в очередь.
func (s *BurstSender) Try(id uint32, p []byte) (bool, error) {
	if len(p)+BurstHeader > BurstMax || s.voice && len(p) >= 400 {
		return false, nil
	}
	now := time.Now()
	s.mu.Lock()
	if s.closed || !s.allowed() {
		s.active = false
		s.trigger = trigger{}
		s.lastPoll = time.Time{}
		s.mu.Unlock()
		return false, nil
	}
	if now.Sub(s.lastPoll) >= 50*time.Millisecond {
		lost, sent := s.stats()
		s.active = s.trigger.sample(now, lost, sent, s.voice)
		s.lastPoll = now
	}
	if !s.active {
		s.mu.Unlock()
		return false, nil
	}
	s.seq++
	seq := s.seq
	if s.q == nil {
		s.q = make(chan queuedCopy, 64)
		s.done = make(chan struct{})
		go s.worker(s.q, s.done)
	}
	q := s.q
	s.mu.Unlock()
	b := make([]byte, BurstHeader+len(p))
	b[0] = burstOriginal
	binary.BigEndian.PutUint32(b[1:], id)
	binary.BigEndian.PutUint32(b[5:], seq)
	copy(b[BurstHeader:], p)
	if err := s.send(b); err != nil {
		return true, err
	}
	// Копия имеет собственный буфер и отдельный признак в заголовке.
	dup := append([]byte(nil), b...)
	dup[0] = burstCopy
	select {
	case q <- queuedCopy{time.Now().Add(3 * time.Millisecond), dup}:
	default:
	}
	return true, nil
}
func (s *BurstSender) worker(q <-chan queuedCopy, done <-chan struct{}) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		select {
		case <-done:
			return
		case packet := <-q:
			timer.Reset(max(0, time.Until(packet.at)))
			select {
			case <-done:
				return
			case <-timer.C:
			}
			if time.Since(packet.at) > 2*time.Millisecond {
				continue
			}
			s.mu.Lock()
			allowed := !s.closed && s.allowed() && time.Now().Before(s.trigger.until)
			s.mu.Unlock()
			if allowed {
				_ = s.send(packet.frame)
			}
		}
	}
}

// Если локальная очередь или UDP-сокет отвергли первый экземпляр,
// разрешаем доставить следующий и исключаем ошибочный recovered_packets.
func (w *BurstWindow) Undelivered(seq uint32) {
	age := w.top - seq
	if age < 128 {
		mask := uint64(1) << (age % 64)
		w.seen[age/64] &^= mask
		w.pending[age/64] &^= mask
	}
}

// FlowDelivery сериализует закрытие с немедленной передачей первого экземпляра.
// Уже отправленная копия становится доказанным восстановлением после выхода
// номера из окна либо закрытия потока, если оригинал так и не был принят.
type FlowDelivery struct {
	mu              sync.Mutex
	window          BurstWindow
	closed          bool
	Recovered       *atomic.Uint64
	ReportRecovered func(uint64)
}

func (d *FlowDelivery) addRecovered(n uint64) {
	if n == 0 {
		return
	}
	d.Recovered.Add(n)
	if d.ReportRecovered != nil {
		d.ReportRecovered(n)
	}
}
func (d *FlowDelivery) Deliver(seq uint32, dup bool, forward func() bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	ok, n := d.window.Accept(seq, dup)
	d.addRecovered(n)
	if ok && !forward() {
		d.window.Undelivered(seq)
	}
}
func (d *FlowDelivery) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed && d.Recovered != nil {
		d.addRecovered(bits128(d.window.pending))
		d.closed = true
	}
}
