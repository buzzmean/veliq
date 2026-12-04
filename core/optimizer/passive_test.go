package optimizer

import (
	"sync"
	"testing"
	"time"
)

func TestRelayQualityColdWebAndDecay(t *testing.T) {
	now := time.Now()
	s := New(DefaultParameters())
	s.Passive = new(RelayQuality)
	s.Passive.Network("A")
	spread := SpreadConfig{Enabled: true, DeviceSeed: 13, ScoreBandMS: 12}
	for i := range 5 {
		for _, route := range []struct {
			id  string
			rtt float64
		}{{"near", 25}, {"far", 45}} {
			m := sample(route.id, route.rtt, 0, now.Add(time.Duration(i-4)*time.Second))
			m.Network = "A"
			m.RouteAddress = route.id
			m.Load = .2
			s.Observe(m)
		}
	}
	best := func() string { return s.BestRelay(now, "A", spread).RouteID }
	if best() != "near" {
		t.Fatal("холодный старт", best())
	}
	near := s.Passive.Stream("near", "near")
	far := s.Passive.Stream("far", "far")
	near(375000, time.Second, now)
	far(5625000, time.Second, now)
	if s.Passive.Penalty(Game, "A", "near", "near", now) != 0 {
		t.Fatal("скорость загрузки повлияла на игру")
	}
	if best() != "far" {
		t.Fatal("медиа", best())
	}
	tracker := s.Passive
	s.Passive = nil
	if best() != "near" {
		t.Fatal("исходный выбор без трекера")
	}
	s.Passive = tracker
	penalty := func(at time.Time) float64 { return s.Passive.Penalty(WebMedia, "A", "near", "near", at) }
	if penalty(now.Add(30*time.Second)) != penalty(now)/2 || penalty(now.Add(2*time.Minute)) != 0 {
		t.Fatal("затухание")
	}
	s.Passive.Hold(true)
	near(375000, time.Second, now)
	s.Passive.Hold(false)
	if best() != "near" {
		t.Fatal("общий обрыв")
	}
	near = s.Passive.Stream("near", "near")
	s.Passive.Network("B")
	s.Passive.Network("A")
	near(375000, time.Second, now)
	if best() != "near" {
		t.Fatal("устаревший поток")
	}
}
func TestRelayQualityGameAndDegradation(t *testing.T) {
	now := time.Now()
	tracker := new(RelayQuality)
	tracker.Network("A")
	cfg := SpreadConfig{Enabled: true, DeviceSeed: 2, ScoreBandMS: 12}
	var scores []RouteScore
	for _, r := range []struct {
		id     string
		rtt, j time.Duration
	}{{"near", 25, 20}, {"far", 32, 2}} {
		m := RouteMeasurement{Network: "A", RouteID: r.id, RouteAddress: r.id, ObservedAt: now}
		for i := range 100 {
			m.Probes = append(m.Probes, ProbeSample{Outcome: Reply, RTT: (r.rtt - r.j/2 + r.j*time.Duration(i%2)) * time.Millisecond})
		}
		tracker.Observe(m)
		q := Quality{NetworkSamples: 100, Health: "healthy", Stability: 1, MedianRTT: r.rtt * time.Millisecond, EWMARTT: r.rtt * time.Millisecond}
		score := cfg.ScoredRelay(r.id, q, .1)
		score.Score += tracker.Penalty(Game, "A", r.id, r.id, now)
		scores = append(scores, score)
	}
	if cfg.PreferredRelay(scores) != "far" {
		t.Fatal(scores)
	}
	for i := range 3 {
		tracker.Observe(RouteMeasurement{Network: "A", RouteID: "far", RouteAddress: "far", ObservedAt: now.Add(time.Duration(i+1) * time.Second), Probes: []ProbeSample{{Outcome: Timeout}}})
	}
	if tracker.Metrics("A", "far", "far", now.Add(3*time.Second)).StallPenalty <= 0 {
		t.Fatal("повторные таймауты")
	}
}

func TestRelayQualityConcurrent(t *testing.T) {
	tracker := new(RelayQuality)
	tracker.Network("A")
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 500 {
				now := time.Now()
				switch i % 4 {
				case 0:
					if report := tracker.Stream("FI", "fi:1"); report != nil {
						report(300000, time.Second, now)
					}
				case 1:
					tracker.Observe(RouteMeasurement{Network: "A", RouteID: "FI", RouteAddress: "fi:1", ObservedAt: now, Probes: []ProbeSample{{Outcome: Reply, RTT: time.Millisecond}}})
				case 2:
					_ = tracker.Metrics("A", "FI", "fi:1", now)
				case 3:
					tracker.Network("B")
					tracker.Hold(true)
					tracker.Hold(false)
					tracker.Network("A")
				}
			}
		}()
	}
	wg.Wait()
}
