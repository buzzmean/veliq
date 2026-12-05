package optimizer

import (
	"math"
	"sync"
	"time"
)

type TrafficProfile uint8

const (
	WebMedia TrafficProfile = iota
	Game
	Voice
)

type relayKey struct{ id, address string }
type passiveSample struct {
	lastRTT         time.Duration
	jitter          float64
	bps             float64
	rateAt, probeAt time.Time
	failures        float64
}
type RelayQuality struct {
	mu      sync.Mutex
	network string
	offline bool
	epoch   uint64
	since   time.Time
	samples map[relayKey]*passiveSample
}

func (t *RelayQuality) reset() {
	if t.epoch > 0 {
		t.since = time.Now()
	}
	t.epoch++
	t.samples = nil
}
func (t *RelayQuality) Network(network string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.network != network {
		t.network = network
		t.reset()
	}
}
func (t *RelayQuality) Hold(active bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if active != t.offline {
		t.offline = active
		t.reset()
	}
}
func (t *RelayQuality) sample(key relayKey) *passiveSample {
	if s := t.samples[key]; s != nil {
		return s
	}
	if t.samples == nil {
		t.samples = make(map[relayKey]*passiveSample)
	}
	if len(t.samples) >= 256 {
		var oldest relayKey
		var seen time.Time
		for k, s := range t.samples {
			at := s.probeAt
			if s.rateAt.After(at) {
				at = s.rateAt
			}
			if oldest.id == "" || at.Before(seen) {
				oldest, seen = k, at
			}
		}
		delete(t.samples, oldest)
	}
	s := new(passiveSample)
	t.samples[key] = s
	return s
}
func (t *RelayQuality) Observe(m RouteMeasurement) {
	if m.RouteID == Direct || m.RouteID == "" || m.RouteAddress == "" || m.Network == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.offline || t.network != m.Network || m.ObservedAt.Before(t.since) {
		return
	}
	s := t.sample(relayKey{m.RouteID, m.RouteAddress})
	if !m.ObservedAt.After(s.probeAt) {
		return
	}
	s.failures *= freshness(m.ObservedAt, s.probeAt)
	if m.ObservedAt.Sub(s.probeAt) >= 2*time.Minute {
		s.lastRTT = 0
		s.jitter = 0
	}
	bad := false
	for _, p := range m.Probes {
		switch p.Outcome {
		case Reply:
			if p.RTT > 0 {
				if s.lastRTT > 0 {
					delta := math.Abs(float64(p.RTT-s.lastRTT) / float64(time.Millisecond))
					s.jitter += (delta - s.jitter) / 16
				}
				s.lastRTT = p.RTT
			}
		case Timeout, TransportFailure:
			bad = true
		}
	}
	if bad || m.TransportError == "transport_io_failed" {
		s.failures = math.Min(5, s.failures+1)
	}
	s.probeAt = m.ObservedAt
}
func freshness(now, at time.Time) float64 {
	age := now.Sub(at)
	if at.IsZero() || age < 0 || age >= 2*time.Minute {
		return 0
	}
	return math.Exp2(-age.Seconds() / 30)
}

// Начатый до смены сети поток не может обучать новую сеть даже после возврата на прежний интерфейс.
func (t *RelayQuality) Stream(id, address string) func(int64, time.Duration, time.Time) {
	t.mu.Lock()
	epoch := t.epoch
	ready := !t.offline && t.network != ""
	t.mu.Unlock()
	if !ready {
		return nil
	}
	return func(bytes int64, elapsed time.Duration, now time.Time) {
		if bytes < 256*1024 || elapsed <= 0 {
			return
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.epoch != epoch {
			return
		}
		s := t.sample(relayKey{id, address})
		if now.Before(s.rateAt) {
			return
		}
		rate := 8 * float64(bytes) / elapsed.Seconds()
		old := .75 * freshness(now, s.rateAt)
		s.bps = s.bps*old + rate*(1-old)
		s.rateAt = now
	}
}

type PassiveMetrics struct {
	JitterMS              float64 `json:"jitter_ms"`
	ObservedThroughputBPS float64 `json:"observed_throughput_bps,omitempty"`
	StallPenalty          float64 `json:"stall_penalty,omitempty"`
	rateConfidence        float64
}

func (t *RelayQuality) Metrics(network, id, address string, now time.Time) PassiveMetrics {
	if t == nil {
		return PassiveMetrics{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.samples[relayKey{id, address}]
	if s == nil || network == "" || network != t.network || t.offline {
		return PassiveMetrics{}
	}
	f := freshness(now, s.probeAt)
	m := PassiveMetrics{JitterMS: s.jitter * f, StallPenalty: 12 * math.Max(0, s.failures-1) * f, rateConfidence: freshness(now, s.rateAt)}
	if m.rateConfidence > 0 {
		m.ObservedThroughputBPS = s.bps
	}
	return m
}
func (m PassiveMetrics) penalty(profile TrafficProfile) float64 {
	if profile == Game || profile == Voice {
		return 3*m.JitterMS + m.StallPenalty
	}
	return 2*m.JitterMS + m.StallPenalty + 65*math.Max(0, 1-m.ObservedThroughputBPS/25e6)*m.rateConfidence
}
func (t *RelayQuality) Penalty(profile TrafficProfile, network, id, address string, now time.Time) float64 {
	return t.Metrics(network, id, address, now).penalty(profile)
}
