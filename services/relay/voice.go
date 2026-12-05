package relay

import (
	"encoding/binary"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// Передаём накопительный итог по управляющему потоку только при изменении.
// Один слот объединяет уведомления; доставка речи не ждёт записи в QUIC.
type voiceReport struct {
	total                atomic.Uint64
	changed, ready, done chan struct{}
}

func newVoiceReport() *voiceReport {
	return &voiceReport{changed: make(chan struct{}, 1), ready: make(chan struct{}), done: make(chan struct{})}
}
func (v *voiceReport) add(n uint64) {
	v.total.Add(n)
	select {
	case v.changed <- struct{}{}:
	default:
	}
}
func (v *voiceReport) run(s *quic.Stream) {
	defer s.Close()
	select {
	case <-v.ready:
	case <-v.done:
		return
	}
	var previous uint64
	flush := func() bool {
		total := v.total.Load()
		if total == previous {
			return true
		}
		var frame [8]byte
		binary.BigEndian.PutUint64(frame[:], total)
		s.SetWriteDeadline(time.Now().Add(time.Second))
		_, err := s.Write(frame[:])
		previous = total
		return err == nil
	}
	for {
		select {
		case <-v.done:
			flush()
			return
		case <-v.changed:
			if !flush() {
				<-v.done
				return
			}
		}
	}
}
