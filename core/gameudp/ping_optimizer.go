package gameudp

import (
	"maps"
	"math"
	"math/rand/v2"
	"net/netip"
	"sync"
	"time"

	"github.com/buzzmean/veliq/core/optimizer"
)

// PingOptimizer использует те же аутентифицированные раунды до точной цели.
// RTT через релей измерен на всём пути, поэтому складывать его с RTT узла нельзя.
type PingOptimizer struct {
	Passive *optimizer.RelayQuality
	mu      sync.Mutex
	spread  optimizer.SpreadConfig
	network string
	offline bool
	regions map[netip.Prefix]netip.AddrPort
	targets map[netip.AddrPort]*pingTarget
}
type pingTarget struct {
	validUntil time.Time
	configured map[string]string
	quality    TargetQuality
	expires    time.Time
	relay      string
	address    string
}

func NewPingOptimizer(seed uint64) *PingOptimizer {
	return &PingOptimizer{spread: optimizer.SpreadConfig{Enabled: true, DeviceSeed: seed, ScoreBandMS: 12}, targets: make(map[netip.AddrPort]*pingTarget)}
}

// Каждая область задаётся оператором по известному размещению контрольной точки.
func (p *PingOptimizer) SetRegions(regions map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.regions = make(map[netip.Prefix]netip.AddrPort)
	for cidr, addr := range regions {
		prefix, e := netip.ParsePrefix(cidr)
		target, err := netip.ParseAddrPort(addr)
		if e == nil && err == nil && prefix.Masked().String() == cidr && target.Port() != 0 {
			p.regions[prefix] = target
		}
	}
}
func (p *PingOptimizer) Network(network string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if network != p.network {
		clear(p.targets)
		p.network = network
	}
}
func (p *PingOptimizer) Hold(active bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.offline = active
	if active {
		clear(p.targets)
	}
}
func (p *PingOptimizer) Offline() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.offline }
func (p *PingOptimizer) Observe(m optimizer.RouteMeasurement) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.offline || p.network == "" || p.network != m.Network || !m.AuthenticatedTarget || !m.Target.IsValid() {
		return
	}
	t := p.targets[m.Target]
	if t == nil || !t.expires.After(m.ObservedAt) {
		if t == nil && len(p.targets) >= 128 {
			var victim netip.AddrPort
			for k, v := range p.targets {
				if !victim.IsValid() || v.expires.Before(p.targets[victim].expires) {
					victim = k
				}
			}
			delete(p.targets, victim)
		}
		t = &pingTarget{expires: m.ObservedAt.Add((240 + time.Duration(rand.IntN(121))) * time.Second)}
		p.targets[m.Target] = t
	}
	t.quality.Observe(m)
	t.validUntil = time.Time{}
}
func pingAdvantage(d, r TargetSample, keep bool) bool {
	if d.Samples != r.Samples || r.Loss >= .03 {
		return false
	}
	improvedRounds := 0
	for i := range d.roundLoss {
		if r.roundLoss[i] < d.roundLoss[i] {
			improvedRounds++
		}
	}
	lossWin := improvedRounds >= 2 && d.Loss >= .03 && r.Loss < .01 && r.RTT <= d.RTT
	for i := range d.roundRTT {
		if d.roundAt[i].Sub(r.roundAt[i]).Abs() > 5*time.Second || d.roundSent[i] != r.roundSent[i] {
			return false
		}
		gain := d.roundRTT[i] - r.roundRTT[i]
		if lossWin && gain >= 0 {
			continue
		}
		if keep && gain >= 5*time.Millisecond {
			continue
		}
		if gain < 12*time.Millisecond || float64(gain) < .15*float64(d.roundRTT[i]) || r.Loss > d.Loss {
			return false
		}
	}
	return true
}
func (p *PingOptimizer) Choose(network string, target netip.AddrPort, configured map[string]string, now time.Time) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.targets[target]
	if t == nil {
		bits := -1
		for prefix, echo := range p.regions {
			if prefix.Contains(target.Addr()) && prefix.Bits() > bits {
				bits = prefix.Bits()
				t = p.targets[echo]
			}
		}
		if t != nil {
			target = t.quality.routes[optimizer.Direct].endpoint
		}
	}
	if p.offline || p.network != network || t == nil || !t.expires.After(now) {
		return ""
	}
	if p.Passive == nil && now.Before(t.validUntil) && maps.Equal(configured, t.configured) {
		return t.relay
	}
	d, ok := targetSample(t.quality.routes[optimizer.Direct], optimizer.Direct, network, "", target, now)
	if !ok {
		t.relay = ""
		return ""
	}
	t.validUntil = d.roundAt[0].Add(targetQualityWindow)
	t.configured = maps.Clone(configured)
	var scores []optimizer.RouteScore
	for id, addr := range configured {
		series := t.quality.routes[id]
		r, ok := targetSample(series, id, network, addr, target, now)
		if !ok {
			continue
		}
		last := series.rounds[len(series.rounds)-1]
		if !last.Available || math.IsNaN(last.Load) || last.Load < 0 || last.Load > .85 {
			continue
		}
		keep := id == t.relay && addr == t.address
		if !pingAdvantage(d, r, keep) {
			continue
		}
		t.validUntil = minTime(t.validUntil, r.roundAt[0].Add(targetQualityWindow))
		if keep {
			return id
		}
		q := optimizer.Quality{Health: "healthy", NetworkSamples: r.Samples, MedianRTT: r.RTT, EWMARTT: r.RTT, Loss: r.Loss, Stability: 1}
		score := p.spread.ScoredRelay(id, q, last.Load)
		score.Score += p.Passive.Penalty(optimizer.Game, network, id, addr, now)
		scores = append(scores, score)
	}
	t.relay = ""
	if len(scores) > 0 {
		t.relay = p.spread.PreferredRelay(scores)
	}
	t.address = configured[t.relay]
	return t.relay
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
