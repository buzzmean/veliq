package clientservice

import (
	"net/netip"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	catalog "github.com/buzzmean/veliq/apps/desktop-core/Resources"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/profiles"
	"github.com/buzzmean/veliq/core/routing"
	wp "github.com/buzzmean/veliq/platform/windows"
)

type gameAutoKey struct {
	process, protocol string
	subnet            netip.Prefix
}
type gameAttempt struct {
	tuple    wp.Tuple
	relay    string
	expires  time.Time
	rejected bool
	owner    *gameAutopilot
	key      gameAutoKey
	epoch    string
	made     time.Time
	first    time.Time // доступ под owner.mu
	sent     atomic.Uint32
	result   atomic.Uint32 // 1 — ответ, 2 — RST до установления TCP
}
type gameAutopilot struct {
	offline   atomic.Bool
	recovered atomic.Uint64
	games     map[string]bool
	mu        sync.Mutex
	epoch     string
	rows      map[gameAutoKey]*gameAttempt
	maxRTT    time.Duration
	maxLoss   float64
}
type gameAutoDecision struct {
	Process   string `json:"process"`
	Step      string `json:"step"`
	Reason    string `json:"reason"`
	Candidate string `json:"relay_candidate,omitempty"`
}
type gameAutoStatus struct {
	RelaySuccess uint64           `json:"relay_successes"`
	Enabled      bool             `json:"enabled"`
	Entries      int              `json:"cached_entries"`
	Last         gameAutoDecision `json:"last_decision"`
}

func newGameAutopilot(m Manifest) *gameAutopilot {
	if !m.UniversalGameAutopilotV1 {
		return nil
	}
	games, err := catalog.Executables()
	if err != nil {
		panic(err)
	} // Встроенный ресурс проверяется тестом.
	rtt := m.GameAutopilotMaxRTTMS
	if rtt == 0 {
		rtt = 150
	}
	loss := 0.03
	if m.GameAutopilotMaxLoss != nil {
		loss = *m.GameAutopilotMaxLoss
	}
	return &gameAutopilot{games: games, rows: make(map[gameAutoKey]*gameAttempt), maxRTT: time.Duration(rtt) * time.Millisecond, maxLoss: loss}
}
func (a *gameAutopilot) game(exe string) bool {
	full := strings.ToLower(strings.ReplaceAll(exe, "\\", "/"))
	name := path.Base(full)
	if !strings.HasSuffix(name, ".exe") {
		return false
	}
	for _, s := range []string{"anticheat", "anti-cheat", "battleye", "launcher", "updat", "bootstrap", "crash", "helper", "setup", "installer", "uninstall", "riotclient", "faceit", "beservice", "ubisoftconnect", "uplay", "epicweb", "steamweb", "eac_launcher", "belauncher", "steamservice", "eabackground", "ubisoftgamelauncher", "battle.net", "cefsubprocess"} {
		if strings.Contains(name, s) {
			return false
		}
	}
	switch name {
	case "vgc.exe", "vgtray.exe", "steam.exe", "agent.exe", "eadesktop.exe", "battle.net.exe":
		return false
	}
	for _, component := range []string{"/easyanticheat/", "/battleye/", "/anticheat/", "/launcher/", "/updater/", "/redist/", "/_commonredist/"} {
		if strings.Contains(full, component) {
			return false
		}
	}
	if a.games[name] {
		return true
	}
	for _, s := range []string{"/steamapps/common/", "/epic games/", "/battle.net/", "/riot games/", "/ea games/", "/ubisoft/"} {
		if strings.Contains(full, s) {
			return true
		}
	}
	return false
}
func (a *gameAutopilot) network(epoch string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.epoch != epoch {
		a.epoch = epoch
		clear(a.rows)
	}
}
func (a *gameAutopilot) watch(id wp.ProcessIdentity, t wp.Tuple, epoch string) *gameAttempt {
	if epoch == "" || !t.Destination.Addr().Is4() || !a.game(id.Path) {
		return nil
	}
	return &gameAttempt{tuple: t, expires: time.Now().Add(10 * time.Minute), owner: a, key: gameAutoKey{exeName(id.Path), t.Protocol, netip.PrefixFrom(t.Destination.Addr(), 24).Masked()}, epoch: epoch, made: time.Now()}
}
func (f *gameAttempt) Sent() {
	if f.result.Load() != 0 || f.sent.Load() >= 3 {
		return
	}
	a := f.owner
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.epoch != f.epoch || a.offline.Load() {
		return
	}
	if f.first.IsZero() {
		f.first = time.Now()
		if prev := a.rows[f.key]; prev != nil && prev.made.After(f.made) {
			return
		}
		if len(a.rows) >= 2048 && a.rows[f.key] == nil {
			var oldest gameAutoKey
			var at time.Time
			for k, v := range a.rows {
				if at.IsZero() || v.first.Before(at) {
					oldest = k
					at = v.first
				}
			}
			delete(a.rows, oldest)
		}
		a.rows[f.key] = f
	}
	f.sent.Add(1)
}
func (f *gameAttempt) Reply(reset bool) {
	if f.result.Load() == 0 {
		f.Sent()
		v := uint32(1)
		if reset {
			v = 2
		}
		if f.result.CompareAndSwap(0, v) && f.relay != "" && !reset {
			f.owner.recovered.Add(1)
		}
	}
}
func (a *gameAutopilot) status(now time.Time) gameAutoStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	var last *gameAttempt
	for k, f := range a.rows {
		if !now.Before(f.expires) {
			delete(a.rows, k)
		} else if last == nil || f.first.After(last.first) {
			last = f
		}
	}
	s := gameAutoStatus{RelaySuccess: a.recovered.Load(), Enabled: true, Entries: len(a.rows)}
	if last == nil {
		return s
	}
	if last.relay != "" {
		s.Last = gameAutoDecision{Process: last.key.process, Step: "BEST_RELAY", Candidate: last.relay, Reason: "RELAY_PENDING"}
		if last.result.Load() == 1 {
			s.Last.Reason = "RELAY_REPLY"
		}
		return s
	}
	reason := "OBSERVING_DIRECT"
	switch {
	case last.result.Load() == 1:
		reason = "DIRECT_REPLY"
	case last.result.Load() == 2:
		reason = "TCP_RESET"
	case last.key.protocol == "tcp" && now.Sub(last.first) >= 2*time.Second:
		reason = "TCP_NO_REPLY"
	case last.key.protocol == "udp" && last.sent.Load() >= 3 && now.Sub(last.first) >= 3*time.Second:
		reason = "UDP_NO_REPLY"
	}
	s.Last = gameAutoDecision{Process: last.key.process, Step: "DIRECT", Reason: reason}
	if last.rejected && last.result.Load() != 1 {
		s.Last.Reason = "RELAY_QUALITY_REJECTED"
	}
	return s
}

// Рассматриваем замену только при классификации нового соединения. Хэндлы
// уже открытых потоков и записи таблицы TCP здесь не изменяются.
func (a *gameAutopilot) retry(f *gameAttempt, now time.Time) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	prev := a.rows[f.key]
	if a.epoch != f.epoch || prev == nil || prev.tuple == f.tuple || !now.Before(prev.expires) {
		return "", false
	}
	result := prev.result.Load()
	if prev.relay != "" {
		if result == 1 {
			f.expires = prev.expires
			return prev.relay, true
		}
		return "", false
	}
	if result == 1 {
		return "", false
	}
	return "", result == 2 || (f.key.protocol == "tcp" && now.Sub(prev.first) >= 2*time.Second) || (f.key.protocol == "udp" && prev.sent.Load() >= 3 && now.Sub(prev.first) >= 3*time.Second)
}
func (c *Controller) gameAutopilotDecision(id wp.ProcessIdentity, t wp.Tuple) (wp.Decision, bool) {
	a := c.gameAuto
	if id.PID == 0 || id.CreationTime == 0 || !t.Destination.Addr().Is4() || wp.IsPrivateClubInfrastructure(t) || routing.LocalDestination(t.Destination.Addr()) || t.Destination.Port() == 53 || (t.Protocol != "tcp" && (t.Protocol != "udp" || t.Destination.Port() < 1024)) || !a.game(id.Path) || c.isLanGameProcess(id) {
		return wp.Decision{}, false
	}
	c.mu.Lock()
	enabled := c.enabled && c.settings.Automatic
	c.mu.Unlock()
	if !enabled {
		return wp.Decision{}, false
	}
	p, matched := c.matchApplication(id)
	if matched && (p.Mode != profiles.Auto || len(p.Rules) > 0 || p.Trial != nil || p.RelayID != "" || p.LocalStrategyID != "" || p.Fallback == flowpolicy.Required || p.Fallback == flowpolicy.FailBlock || len(p.BrowserRecoveryRules) > 0) {
		return wp.Decision{}, false
	}
	appID := p.ID
	if appID == "" {
		appID = "game-autopilot/" + exeName(id.Path)
	}
	network := c.gameMeasurementNetwork()
	flow := routing.Flow{Protocol: t.Protocol, PID: id.PID, ProcessPath: id.Path, Source: t.Source, Destination: t.Destination, ApplicationID: appID, PinnedPolicy: &routing.Policy{}}
	d := wp.Decision{Flow: flow, NewConnectionsOnly: true, Network: network, Policy: flowpolicy.Result{Action: flowpolicy.Direct, Source: "game_autopilot", Reason: "DIRECT_FIRST"}}
	if c.antiCheat != nil && c.antiCheat.protected(id) {
		d.Policy.Reason = "ANTICHEAT_BYPASS"
		return d, true
	}
	attempt := a.watch(id, t, network)
	if attempt == nil || a.offline.Load() {
		return d, true
	}
	d.GameObservation = attempt
	now := time.Now()
	preferred, try := a.retry(attempt, now)
	if !try {
		return d, true
	}
	if preferred == "" && t.Protocol == "udp" && c.games.ping != nil {
		preferred = c.games.ping.Choose(network, t.Destination, c.gameRelayAddresses(), now)
	}
	m := c.selectorForProtocol("udp").GameRelayWithin(now, network, a.maxRTT, a.maxLoss, preferred)
	if m.RouteID == "" && preferred != "" {
		m = c.selectorForProtocol("udp").GameRelayWithin(now, network, a.maxRTT, a.maxLoss, "")
	}
	if c.fleet.Enabled() && c.fleet.ManagesFlow(flow) {
		d.Policy.Reason = "FLEET_POLICY"
		return d, true
	}
	if m.RouteID == "" || m.RouteAddress == "" {
		d.Policy.Reason = "RELAY_QUALITY_REJECTED"
		attempt.rejected = true
		return d, true
	}
	attempt.relay = m.RouteID
	d.Route = routing.Route{RelayID: m.RouteID}
	d.Flow.Route = d.Route
	d.Flow.PinnedPolicy = &routing.Policy{Route: d.Route, RelayAddress: m.RouteAddress, ExactRelay: true, BlockOnFailure: true}
	d.BlockOnFailure = true
	d.Policy = flowpolicy.Result{Action: flowpolicy.RelayRequired, RelayID: m.RouteID, Fallback: flowpolicy.Required, Reason: "RELAY_QUALITY_ACCEPTED", Source: "game_autopilot"}
	return d, true
}
