package optimizer

import (
	"math"
	"testing"
	"time"
)

func sample(id string, rtt, loss float64, at time.Time) RouteMeasurement {
	return RouteMeasurement{RouteID: id, RTT: time.Duration(rtt * float64(time.Millisecond)), Loss: loss, Stability: 1, Available: true, ObservedAt: at, Samples: 100}
}
func observePair(s *RouteSelector, at time.Time, direct, relay, loss, relayLoss float64) {
	s.Observe(sample(Direct, direct, loss, at))
	s.Observe(sample("FRA-01", relay, relayLoss, at))
}
func TestScoringHysteresis(t *testing.T) {
	for _, tc := range []struct {
		direct, relay, loss, relayLoss float64
		want                           string
	}{{24, 28, 0, 0, Direct}, {55, 37, .025, .001, "FRA-01"}, {30, 29, 0, 0, Direct}, {55, 48, 0, .02, Direct}, {80, 58, .015, .001, "FRA-01"}} {
		n := time.Unix(1000, 0)
		s := New(Parameters{5, 20 * time.Second, 10 * time.Second, time.Minute})
		for i := 0; i < 9; i++ {
			at := n.Add(time.Duration(i) * 5 * time.Second)
			observePair(s, at, tc.direct, tc.relay, tc.loss, tc.relayLoss)
			got := s.Select(at)
			if i < 4 && got.Primary != Direct {
				t.Fatal("early switch", got)
			}
		}
		if got := s.Select(n.Add(40 * time.Second)).Primary; got != tc.want {
			t.Fatalf("case %+v got %s", tc, got)
		}
	}
}
func TestConfirmationResetAndFailover(t *testing.T) {
	n := time.Unix(1000, 0)
	s := New(Parameters{5, 0, 10 * time.Second, time.Minute})
	for i := 0; i < 6; i++ {
		at := n.Add(time.Duration(i) * 5 * time.Second)
		observePair(s, at, 80, 20, 0, 0)
		s.Observe(sample("WAW", 35, 0, at))
		s.Select(at)
	}
	got := s.Select(n.Add(25 * time.Second))
	if got.Primary != "FRA-01" || got.Secondary != "WAW" || got.Tertiary != Direct {
		t.Fatal(got)
	}
	generation := s.RegisterTransport("FRA-01")
	s.ReportTransportFailure("FRA-01", generation, "closed", n.Add(26*time.Second))
	if got := s.Select(n.Add(26 * time.Second)); got.Primary != "WAW" {
		t.Fatal("no immediate failure", got)
	}
	if got := s.Select(n.Add(2 * time.Minute)); got.Primary != Direct {
		t.Fatal("stale route", got)
	}
}
func TestInvalidAndUnknown(t *testing.T) {
	n := time.Unix(1000, 0)
	s := New(DefaultParameters())
	for i := 0; i < 8; i++ {
		at := n.Add(time.Duration(i) * 5 * time.Second)
		s.Observe(sample("FRA", 1, 0, at))
		if s.Select(at).Primary != Direct {
			t.Fatal("unknown direct optimized")
		}
	}
	m := sample(Direct, 1, math.NaN(), n)
	if !math.IsInf(Score(m), 1) {
		t.Fatal("NaN accepted")
	}
}
func TestPollingCannotReplaceConfirmationEvidence(t *testing.T) {
	n := time.Unix(1000, 0)
	s := New(DefaultParameters())
	for i := 0; i < 3; i++ {
		observePair(s, n.Add(time.Duration(i)*time.Second), 80, 20, 0, 0)
	}
	s.Select(n.Add(2 * time.Second))
	if s.Select(n.Add(40*time.Second)).Primary != Direct {
		t.Fatal("switched without new observations")
	}
}

func TestClubSpread36(t *testing.T) {
	run := func(seed uint64, spread bool, directRTT float64) string {
		s := New(DefaultParameters())
		s.SetFlapGuard(DefaultFlapGuard())
		s.SetSpreadConfig(SpreadConfig{Enabled: spread, DeviceSeed: seed})
		start := time.Unix(1000, 0)
		var primary string
		for i := 0; i < 9; i++ {
			at := start.Add(time.Duration(i) * 5 * time.Second)
			s.Observe(sample(Direct, directRTT, 0, at))
			for _, r := range []struct {
				id        string
				rtt, load float64
			}{{"busy", 20, .9}, {"free-A", 35, .1}, {"free-B", 36, .1}} {
				m := sample(r.id, r.rtt, 0, at)
				m.Load = r.load
				s.Observe(m)
			}
			primary = s.Select(at).Primary
			if i < 6 && primary != Direct {
				t.Fatal("нарушена минимальная длительность маршрута", primary)
			}
		}
		return primary
	}
	counts := make(map[string]int)
	for seed := uint64(0); seed < 36; seed++ {
		if got := run(seed, false, 95); got != "busy" {
			t.Fatalf("выключенная опция изменила базу: %s", got)
		}
		id := run(seed, true, 95)
		if run(seed, true, 95) != id || run(seed, true, 15) != Direct {
			t.Fatalf("нестабильный выбор или смена лучшего DIRECT: %d", seed)
		}
		counts[id]++
	}
	t.Logf("36 ПК: база busy=36; Spread: busy=%d, free-A=%d, free-B=%d", counts["busy"], counts["free-A"], counts["free-B"])
	if len(counts) != 2 || counts["free-A"] < 10 || counts["free-B"] < 10 {
		t.Fatal(counts)
	}
}

func TestClubLoadPenalty(t *testing.T) {
	q := qualityFor(packets("relay", time.Unix(500, 0), 30*time.Millisecond, nil, nil))
	prev := qualityScore(q, 0, true)
	for i := 1; i <= 100; i++ {
		load := float64(i) / 100
		score := qualityScore(q, load, true)
		if math.IsNaN(score) || math.IsInf(score, 0) || score <= prev ||
			(load <= .70 && score != QualityScore(q, load)) ||
			(load > .70 && score <= QualityScore(q, load)) {
			t.Fatalf("нагрузка %v, оценка %v", load, score)
		}
		prev = score
	}
}

func TestClubSpreadWeightsAndDirectTie(t *testing.T) {
	a := RouteScore{ID: "A", Score: 30, Measurement: RouteMeasurement{Load: .1}}
	b := RouteScore{ID: "B", Score: 30, Measurement: RouteMeasurement{Load: .9}}
	cheap := 0
	for seed := uint64(0); seed < 512; seed++ {
		cfg := SpreadConfig{Enabled: true, DeviceSeed: seed, ScoreBandMS: 12}
		id := cfg.preferred([]RouteScore{a, b})
		if id != cfg.preferred([]RouteScore{b, a}) || cfg.preferred([]RouteScore{a, {ID: Direct, Score: 30}}) != Direct {
			t.Fatal("порядок кандидатов или равенство с DIRECT", seed)
		}
		if id == a.ID {
			cheap++
		}
	}
	if cheap < 370 || cheap > 475 {
		t.Fatal("ожидалось преимущество малой нагрузки с весами 5:1", cheap)
	}
}
