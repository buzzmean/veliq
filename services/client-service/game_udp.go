package clientservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/gameudp"
	"github.com/buzzmean/veliq/core/profiles"
	"github.com/buzzmean/veliq/core/routing"
	"github.com/buzzmean/veliq/core/security"
	wp "github.com/buzzmean/veliq/platform/windows"
)

const maxGameProfiles = 8
const maxGameDiskBytes = 256 * 1024

// Each selected exact executable has an independent ladder. The byte/packet
// budget is shared across the PC. No baseline optimizer policy is changed.
type gameEntry struct {
	STUNAuto     bool
	ProfileID    string
	Name         string
	Path         string
	Enabled      bool
	LocalOnly    bool
	SteamCS2     bool // Exact CS2 path from Steam discovery or a selected full-path profile.
	CS2Auto      bool
	AntiCheat    string
	Engine       *gameudp.Engine
	persisted    uint64
	cs2Disk      cs2DiskState
	cs2DiskError string
}
type gameRuntime struct {
	mu            sync.Mutex
	items         map[string]*gameEntry
	budget        *gameudp.Budget
	error         string
	ping          *gameudp.PingOptimizer
	quality       gameudp.TargetQuality
	consoleStatus string
}
type gameDiskEntry struct {
	LocalOnly bool               `json:"local_only,omitempty"`
	ProfileID string             `json:"profile_id"`
	Path      string             `json:"exe"`
	Enabled   bool               `json:"enabled"`
	Learning  []gameudp.Learning `json:"learning"`
}
type gameDisk struct {
	Version int             `json:"version"`
	Games   []gameDiskEntry `json:"games"`
}
type GameUDPStatus struct {
	Profiles []GameProfileStatus   `json:"profiles"`
	Guard    wp.GameUDPGuardStatus `json:"guard"`
	Error    string                `json:"error,omitempty"`
}
type GameProfileStatus struct {
	GameGuardCompatibility bool                         `json:"gameguard_compatibility,omitempty"`
	CS2DiskError           string                       `json:"cs2_preference_error,omitempty"`
	CS2Auto                bool                         `json:"cs2_auto,omitempty"`
	CS2Console             string                       `json:"cs2_console,omitempty"`
	Activity               string                       `json:"activity"`
	Ready                  bool                         `json:"ready"`
	ProfileID              string                       `json:"profile_id"`
	Name                   string                       `json:"name"`
	State                  string                       `json:"state"`
	Reason                 string                       `json:"reason"`
	AntiCheat              string                       `json:"anti_cheat"`
	Engine                 gameudp.Snapshot             `json:"engine"`
	TargetQuality          *gameudp.TargetQualityStatus `json:"target_quality,omitempty"`
}

func (c *Controller) loadGames() {
	file, err := os.Open(filepath.Join(filepath.Dir(c.customPath), "game-udp.json"))
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		c.games.error = "GAME_UDP_CONFIG_INVALID"
		return
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxGameDiskBytes+1))
	var v gameDisk
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err != nil || len(raw) > maxGameDiskBytes || decoder.Decode(&v) != nil || decoder.Decode(new(any)) != io.EOF || v.Version != 2 || len(v.Games) > maxGameProfiles {
		c.games.error = "GAME_UDP_CONFIG_INVALID"
		return
	}
	for _, d := range v.Games {
		if d.ProfileID == "" || !gamePath(d.Path) || c.games.items[d.ProfileID] != nil {
			c.games.error = "GAME_UDP_CONFIG_INVALID"
			return
		}
		e := c.newGameLadder(d.Path)
		e.SetLocalOnly(d.LocalOnly)
		e.Configure(d.Path, d.Enabled)
		// Keep the explicit route restriction even when cached evidence is
		// rejected. Rediscovery must not replace it with the legacy relay ladder.
		c.games.items[d.ProfileID] = &gameEntry{ProfileID: d.ProfileID, Path: d.Path, Enabled: d.Enabled, LocalOnly: d.LocalOnly, Engine: e}
		now := time.Now()
		before := len(d.Learning)
		if !c.clubDampingV1 && before > gameudp.MaxNetworks {
			// Сначала проверяем весь снимок по правилам формата, включая хвост.
			if err := gameudp.NewLadderWithExpandedLearning(nil).Restore(d.Learning, now); err != nil {
				c.games.error = "GAME_UDP_CONFIG_INVALID"
				continue
			}
			newestLearningFirst(d.Learning)
			d.Learning = d.Learning[:gameudp.MaxNetworks]
		}
		if err := e.Restore(d.Learning, now); err != nil {
			c.games.error = "GAME_UDP_CONFIG_INVALID"
		} else if before != len(d.Learning) {
			slog.Info("Восстановлен игровой кэш с прежним лимитом", "event", "GAME_UDP_LEARNING_TRIMMED", "before", before, "kept", len(d.Learning))
		}
	}
}
func (c *Controller) saveGamesLocked() error {
	if c.customPath == "" {
		return nil
	}
	v := gameDisk{Version: 2, Games: []gameDiskEntry{}}
	for _, g := range c.games.items {
		// Keep the on-disk history compatible with 708/709. New per-endpoint
		// ladder steps are valid only in-memory on this build.
		snapshot := g.Engine.Snapshot()
		learning := snapshot.Learning[:0]
		for _, entry := range snapshot.Learning {
			if entry.Endpoint == "" || entry.LocalOnly || entry.Stage == gameudp.Direct && entry.Confirmed {
				learning = append(learning, entry)
			}
		}
		v.Games = append(v.Games, gameDiskEntry{ProfileID: g.ProfileID, Path: g.Path, Enabled: g.Enabled, LocalOnly: g.LocalOnly, Learning: learning})
	}
	raw, err := json.Marshal(v)
	if err == nil && len(raw) > maxGameDiskBytes && c.clubDampingV1 {
		// Восемь полных профилей могут превысить бюджет общего файла.
		// Сокращаем только дисковую копию, начиная с ближайшего истечения.
		for i := range v.Games {
			newestLearningFirst(v.Games[i].Learning)
		}
		size := len(raw)
		for size > maxGameDiskBytes {
			victim := -1
			var oldest time.Time
			for i, game := range v.Games {
				rows := game.Learning
				if n := len(rows); n > 0 && (victim < 0 || rows[n-1].Expires.Before(oldest)) {
					victim, oldest = i, rows[n-1].Expires
				}
			}
			if victim < 0 {
				break
			}
			rows := v.Games[victim].Learning
			last := len(rows) - 1
			encoded, _ := json.Marshal(rows[last])
			size -= len(encoded)
			if last > 0 {
				size-- // запятая между соседними объектами
			}
			v.Games[victim].Learning = rows[:last]
		}
		raw, err = json.Marshal(v)
	}
	if err != nil || len(raw) > maxGameDiskBytes {
		return errors.New("GAME_UDP_CONFIG_LIMIT")
	}
	return writeGameStateFile(filepath.Join(filepath.Dir(c.customPath), "game-udp.json"), raw)
}

func newestLearningFirst(rows []gameudp.Learning) {
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Expires.After(rows[j].Expires) })
}

func writeGameStateFile(path string, raw []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return errors.New("GAME_UDP_SAVE_FAILED")
	}
	f, err := os.CreateTemp(dir, ".game-udp-*")
	if err != nil {
		return errors.New("GAME_UDP_SAVE_FAILED")
	}
	defer os.Remove(f.Name())
	f.Chmod(0600)
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err == nil {
		err = ce
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return errors.New("GAME_UDP_SAVE_FAILED")
	}
	return nil
}
func gamePath(path string) bool {
	p := gameudp.Canonical(path)
	return len(p) >= 7 && len(p) <= 2048 && p[1] == ':' && p[2] == '/' && !strings.ContainsAny(p, "\x00\r\n") && strings.HasSuffix(p, ".exe") && !strings.Contains(p, "/../")
}
func gameProfileSafe(p profiles.Profile) bool {
	for _, id := range append([]string{"discord", "steam"}, profiles.BuiltInRelayFirstIDs...) {
		if p.ID == id {
			return false
		}
	}
	if (p.Mode != profiles.Direct && p.Mode != profiles.Auto) || p.Trial != nil || (p.Identity != nil && !exactCS2Identity(p)) || (len(p.Rules) > 0 || len(p.BrowserRecoveryRules) > 0) && !cs2AutoRuleProfile(p) {
		return false
	}
	for _, preset := range gameudp.Presets() {
		if p.AppPreset == "game-udp-"+preset.ID {
			return true
		}
	}
	if p.AppPreset != "" {
		return false
	}
	for _, path := range p.Executables {
		base := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
		base = base[strings.LastIndex(base, "/")+1:]
		switch base {
		case "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "browser.exe", "discord.exe", "chatgpt.exe", "codex.exe", "claude.exe", "telegram.exe", "steam.exe", "veliq-service.exe", "neexitlag-service.exe", "veliq.exe":
			return false
		}
	}
	return true
}
func (c *Controller) registerGame(preset gameudp.Preset, path string) {
	if !gamePath(path) {
		return
	}
	c.games.mu.Lock()
	defer c.games.mu.Unlock()
	p, ok := c.Profiles.Match(wp.ProcessIdentity{PID: 1, CreationTime: 1, Path: path})
	if !ok {
		p = profiles.Profile{ID: preset.ID, Name: preset.Name, Executables: []string{path}, Mode: profiles.Auto, AppPreset: "game-udp-" + preset.ID}
		if err := c.Profiles.Upsert(p); err != nil {
			c.games.error = "GAME_PROFILE_REGISTER_FAILED"
			return
		}
		c.mu.Lock()
		c.localProfiles[p.ID] = p
		c.mu.Unlock()
		if err := c.saveProfiles(); err != nil {
			c.games.error = "GAME_PROFILE_SAVE_FAILED"
			return
		}
	}
	if !gameProfileSafe(p) {
		return
	}
	g := c.games.items[p.ID]
	if g == nil {
		if len(c.games.items) >= maxGameProfiles {
			return
		}
		g = &gameEntry{ProfileID: p.ID, Path: path, Enabled: preset.DefaultEnabled, Engine: c.newGameLadder(path)}
		c.games.items[p.ID] = g
		g.Engine.Configure(path, g.Enabled)
	}
	// Never silently re-enable a user opt-out or move an existing per-path identity.
	if gameudp.Canonical(g.Path) == gameudp.Canonical(path) {
		g.SteamCS2 = preset.ID == "cs2"
		g.syncCS2Mode(p)
		g.Name = preset.Name
		g.AntiCheat = preset.AntiCheat
	}
}
func (c *Controller) discoverGames() {
	// The process list supplies an exact image for Epic/Battle.net and games
	// without a Steam manifest. Explicit profiles, including DIRECT, win.
	if processes, err := c.discovery.List(); err == nil {
		for _, process := range processes {
			if process.PID == 0 || process.CreationTime == 0 || !stunGameImage(process.Path) {
				continue
			}
			image := strings.ToLower(filepath.Base(strings.ReplaceAll(process.Path, `\`, "/")))
			for _, preset := range gameudp.Presets() {
				if strings.EqualFold(image, preset.Executable) || preset.ID == "apex" && image == "r5apex.exe" {
					c.registerGame(preset, process.Path)
					break
				}
			}
		}
	}

	for _, p := range c.Profiles.List() {
		c.registerSelectedSTUNGame(p)
	}
	for _, p := range gameudp.Presets() {
		if p.SteamID == "" {
			continue
		}
		if found := c.steamGameDiscovery(c.BrowserOwnerSID, p); found.Path != "" {
			c.registerGame(p, found.Path)
		}
	}
}
func (c *Controller) gameGuard() wp.GameUDPGuardStatus {
	if b, ok := c.Backend.(interface{ GameUDPGuardStatus() wp.GameUDPGuardStatus }); ok {
		return b.GameUDPGuardStatus()
	}
	return wp.GameUDPGuardStatus{Error: "UDP_CONFLICT_DETECTOR_UNAVAILABLE"}
}
func (c *Controller) updateGamesGate() {
	c.mu.Lock()
	enabled, automatic := c.enabled, c.settings.Automatic
	c.mu.Unlock()
	n := c.network.Load()
	var guard wp.GameUDPGuardStatus
	reason := ""
	switch {
	case !c.activationNetworkAllowed():
		reason = "ACTIVATION_REQUIRED"
	case !enabled || !automatic:
		reason = "OPTIMIZATION_DISABLED"
	case c.Backend == nil || !c.Backend.Status().Ready:
		reason = "CAPTURE_NOT_READY"
	case n == nil || n.Error != "" || len(n.Fingerprint) != 64 || time.Since(n.ObservedAt) > 45*time.Second:
		reason = "NETWORK_FINGERPRINT_PENDING"
	case len(n.VPN) > 0:
		reason = "EXTERNAL_VPN_ACTIVE"
	default:
		guard = c.gameGuard()
		switch {
		case guard.Error != "":
			reason = guard.Error
		case !guard.Ready:
			reason = "UDP_CONFLICT_CHECK_PENDING"
		case guard.Conflict:
			reason = "FOREIGN_UDP_INTERCEPTOR"
		}
	}
	c.games.mu.Lock()
	defer c.games.mu.Unlock()
	for _, g := range c.games.items {
		r := reason
		if r == "" {
			r = gameAntiCheatReason(g.Path, guard)
		}
		p, ok := c.Profiles.Match(wp.ProcessIdentity{PID: 1, CreationTime: 1, Path: g.Path})
		if !ok || p.ID != g.ProfileID || !gameProfileSafe(p) {
			r = "GAME_PROFILE_OVERRIDDEN_OR_REMOVED"
		}
		if c.games.error != "" {
			r = c.games.error
		}
		g.syncCS2Mode(p)
		if !g.Enabled && !g.CS2Auto && !g.STUNAuto {
			r = "DISABLED_BY_USER"
		}
		if c.gameGuardCompatibilityActive() && gameGuardProtected(g.Path) {
			r = gameGuardCompatibilityReason
		}
		if n != nil {
			g.Engine.SetNetwork(n.Fingerprint)
		} else {
			g.Engine.SetNetwork("")
		}
		g.Engine.SetReason(r)
	}
}
func (c *Controller) watchGames() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	nextDiscovery := time.Time{}
	var console cs2ConsoleObserver
	for {
		now := time.Now()
		if !now.Before(nextDiscovery) {
			c.discoverGames()
			nextDiscovery = now.Add(15 * time.Second)
		}
		c.updateGamesGate()
		c.games.mu.Lock()
		dirty := false
		for _, g := range c.games.items {
			g.Engine.Tick(now)
			if g.persisted != g.Engine.Revision() {
				dirty = true
			}
		}
		if dirty {
			if err := c.saveGamesLocked(); err != nil {
				c.games.error = "GAME_UDP_SAVE_FAILED"
			} else {
				for _, g := range c.games.items {
					g.persisted = g.Engine.Revision()
				}
			}
		}
		c.games.mu.Unlock()
		c.observeCS2Console(&console, now)
		c.syncCS2Preferences(now)
		select {
		case <-c.ctx.Done():
			return
		case <-tick.C:
		}
	}
}
func (c *Controller) classifyGameUDP(id wp.ProcessIdentity, t wp.Tuple) (wp.Decision, bool) {
	// No interception override for TCP, DNS, UDP/443, LAN, disabled/unselected games.
	if !gameudp.Eligible(id.Path, id.Path, t.Protocol, t.Destination) {
		return wp.Decision{}, false
	}
	p, ok := c.matchApplication(id)
	if !ok || !gameProfileSafe(p) {
		return wp.Decision{}, false
	}
	c.games.mu.Lock()
	defer c.games.mu.Unlock()
	g := c.games.items[p.ID]
	if g == nil || gameudp.Canonical(g.Path) != gameudp.Canonical(id.Path) {
		return wp.Decision{}, false
	}
	g.syncCS2Mode(p)
	if !g.Enabled && !g.CS2Auto && !g.STUNAuto {
		return wp.Decision{}, false
	}
	n := c.network.Load()
	if !g.Engine.Ready() || n == nil || len(n.Fingerprint) != 64 || time.Since(n.ObservedAt) > 45*time.Second || g.CS2Auto && n.Fingerprint != c.gameMeasurementNetwork() {
		if g.CS2Auto {
			return cs2DirectDecision(p, id, t), true
		}
		if g.LocalOnly || g.STUNAuto {
			// A suspended local trial must not fall through to AUTO's learned
			// relay choice. Guards still prohibit decoys; only originals pass.
			return wp.Decision{NewConnectionsOnly: true, Revision: "game-udp-local-only", Group: p.ID,
				Flow:   routing.Flow{PID: id.PID, ProcessPath: id.Path, ApplicationID: p.ID, Protocol: t.Protocol, Source: t.Source, Destination: t.Destination, PinnedPolicy: &routing.Policy{}},
				Policy: flowpolicy.Result{Action: flowpolicy.Direct, Fallback: flowpolicy.FailOpen, Source: "game_udp_local_only", Reason: "LOCAL_ONLY_TRIAL_UNAVAILABLE_DIRECT"}}, true
		}
		return wp.Decision{}, false
	}
	d := wp.Decision{NewConnectionsOnly: true, Revision: "game-udp-ladder-v2", Group: p.ID, Network: n.Fingerprint, GameUDP: g.Engine, GameRelayID: "VPS-01", Flow: routing.Flow{PID: id.PID, ProcessPath: id.Path, ApplicationID: p.ID, Protocol: t.Protocol, Source: t.Source, Destination: t.Destination, PinnedPolicy: &routing.Policy{ImplicitRelay: p.RelayID == "" && !g.LocalOnly}}, Policy: flowpolicy.Result{Action: flowpolicy.Direct, Fallback: flowpolicy.FailOpen, Source: "game_udp_ladder", Reason: "game route chosen and pinned before first datagram"}}
	d.Flow.ResumeGame = c.udpResume
	d.Flow.GameAntiLoss = c.gameAntiLoss
	if g.CS2Auto {
		d.CS2Auto = true
		d.Revision = "cs2-endpoint-auto-v1"
		d.Policy.Source = "cs2_auto"
		d.GameRelayID = ""
		return d, true
	}
	if g.STUNAuto {
		d.GameRelayID = ""
		return d, true
	}
	if p.RelayID != "" {
		d.GameRelayID = p.RelayID
	}
	// Exact target evidence is never substituted by the global VPS score. A
	// user-pinned relay and LOCAL-only settings also stay in their own policy.
	if p.RelayID == "" && !g.LocalOnly && n.Fingerprint == c.gameMeasurementNetwork() &&
		(c.games.ping != nil || c.games.quality.HasTarget(n.Fingerprint, t.Destination)) {
		relays := c.gameRelayAddresses()
		if c.games.ping != nil {
			if c.fleet.Enabled() && c.fleet.ManagesFlow(d.Flow) {
				return d, true
			}
			d.GameQualityRelayID = c.games.ping.Choose(n.Fingerprint, t.Destination, relays, time.Now())
		} else {
			d.GameQualityRelayID = c.games.quality.Compare(n.Fingerprint, t.Destination, relays, time.Now()).Relay
		}
		d.GameQualityRelayAddress = relays[d.GameQualityRelayID]
	}
	return d, true
}

func (c *Controller) gameMeasurementNetwork() string {
	n := c.network.Load()
	if n == nil || n.Error != "" || len(n.VPN) != 0 || len(n.Conflicts) != 0 ||
		len(n.Fingerprint) != 64 || time.Since(n.ObservedAt) > 45*time.Second {
		return ""
	}
	return n.Fingerprint
}

func (c *Controller) gameRelayAddresses() map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]string, len(c.acceptanceRelays))
	for id, configured := range c.acceptanceRelays {
		if configured.address != "" && sessionConnected(configured.session) {
			out[id] = configured.address
		}
	}
	return out
}

func (c *Controller) gameStatus() GameUDPStatus {
	// Reflect current guard/capture/optimization state without waiting for the tick.
	c.updateGamesGate()
	out := GameUDPStatus{Profiles: []GameProfileStatus{}, Guard: c.gameGuard()}
	c.games.mu.Lock()
	defer c.games.mu.Unlock()
	out.Error = c.games.error
	relays := c.gameRelayAddresses()
	network, now := c.gameMeasurementNetwork(), time.Now()
	for _, g := range c.games.items {
		s := g.Engine.Snapshot()
		state := "PENDING"
		activity := "NOT_ARMED"
		if !s.Enabled {
			state = "DISABLED"
		} else if s.Reason == "" {
			state = "READY_NEW_FLOWS"
			activity = "WAITING_NEW_FLOW"
			if s.InitialPolicy == "LOCAL_FIRST_UNCONFIRMED_ENDPOINT" {
				state = "ACTIVE"
			}
			for _, f := range s.Flows {
				if f.Outgoing > 0 && time.Since(f.LastOutgoing) < 5*time.Second {
					state = "ACTIVE"
					activity = "TRAFFIC_OBSERVED"
					if f.Stage == gameudp.Local && f.Fakes > 0 {
						activity = "LOCAL_DECOYS_OBSERVED"
					}
					break
				}
			}
		}
		if len(s.CS2Endpoints) > 12 {
			s.CS2Endpoints = s.CS2Endpoints[:12]
			s.Truncated = true
		}
		if len(s.Flows) > 12 {
			s.Flows = s.Flows[:12]
			s.Truncated = true
		}
		reason := s.Reason
		if n := c.network.Load(); !g.CS2Auto && n != nil && s.Reason == "" {
			for _, l := range s.Learning {
				if l.Network == n.Fingerprint && l.LocalOnly == s.LocalOnly && (!s.LocalOnly || len(s.Flows) == 0 || l.Endpoint == s.Flows[0].Destination) && l.Exhausted && time.Now().Before(l.Expires) {
					state = "COOLDOWN"
					reason = "GAME_UDP_LADDER_EXHAUSTED"
					if s.LocalOnly {
						reason = "GAME_UDP_LOCAL_ONLY_EXHAUSTED"
					}
					activity = "COOLDOWN"
				}
			}
		}
		name := g.Name
		if name == "" {
			name = g.ProfileID
		}
		row := GameProfileStatus{CS2Auto: g.CS2Auto, ProfileID: g.ProfileID, Name: name, State: state, Reason: reason, AntiCheat: g.AntiCheat, Engine: s, Ready: s.Enabled && reason == "", Activity: activity}
		if c.gameGuardCompatibilityActive() && gameGuardProtected(g.Path) {
			row.GameGuardCompatibility = true
			row.Ready = false
			row.Reason = gameGuardCompatibilityReason
			row.State = "COMPATIBILITY_PENDING"
			if c.antiCheat.view.Load().Unloaded {
				row.State = "COMPATIBILITY_DIRECT"
			}
		}
		if g.CS2Auto {
			row.CS2Console = c.games.consoleStatus
			row.CS2DiskError = g.cs2DiskError
		}
		if !g.CS2Auto && len(s.Flows) != 0 {
			if endpoint, err := netip.ParseAddrPort(s.Flows[0].Destination); err == nil {
				target := c.games.quality.Compare(network, endpoint, relays, now)
				if c.games.ping != nil {
					target.Relay = c.games.ping.Choose(network, endpoint, relays, now)
					target.State = "PING_NO_PROVEN_IMPROVEMENT"
					if target.Relay != "" {
						target.State = "PING_MEASURED_ADVANTAGE"
					}
				}
				row.TargetQuality = &target
			}
		}
		out.Profiles = append(out.Profiles, row)
	}
	sort.Slice(out.Profiles, func(i, j int) bool { return out.Profiles[i].ProfileID < out.Profiles[j].ProfileID })
	// IPC responses must remain within the existing 64 KiB envelope.
	for {
		raw, _ := json.Marshal(out)
		if len(raw) <= 56*1024 {
			break
		}
		trimmed := false
		for i := range out.Profiles {
			f := &out.Profiles[i].Engine
			if len(f.Flows) > 0 {
				f.Flows = f.Flows[:len(f.Flows)-1]
				f.Truncated = true
				trimmed = true
			}
		}
		if !trimmed {
			for i := range out.Profiles {
				if q := out.Profiles[i].TargetQuality; q != nil && len(q.Samples) != 0 {
					q.Samples = nil
					out.Profiles[i].Engine.Truncated = true
					trimmed = true
				}
			}
		}
		if !trimmed {
			for i := range out.Profiles {
				e := &out.Profiles[i].Engine
				if len(e.CS2Endpoints) > 0 {
					e.CS2Endpoints = e.CS2Endpoints[:len(e.CS2Endpoints)-1]
					e.Truncated = true
					trimmed = true
				} else if len(e.Learning) > 0 {
					e.Learning = e.Learning[:len(e.Learning)-1]
					e.Truncated = true
					trimmed = true
				}
			}
			if !trimmed {
				break
			}
		}
	}
	return out
}
func (c *Controller) handleGameUDP(_ context.Context, method string, raw json.RawMessage) (any, error) {
	if strings.HasSuffix(method, ".status") {
		return c.gameStatus(), nil
	}
	var q struct {
		ProfileID string `json:"profile_id"`
		Enabled   *bool  `json:"enabled"`
		LocalOnly *bool  `json:"local_only"`
	}
	if err := security.Parse(raw, &q); err != nil {
		return nil, err
	}
	if method == "pubg.set" && q.ProfileID == "" {
		q.ProfileID = "pubg"
	}
	if q.Enabled == nil {
		return nil, errors.New("GAME_UDP_ENABLED_REQUIRED")
	}
	var p profiles.Profile
	found := false
	for _, v := range c.Profiles.List() {
		if v.ID == q.ProfileID {
			p = v
			found = true
			break
		}
	}
	if !found || !gameProfileSafe(p) {
		return nil, errors.New("GAME_UDP_SELECT_DIRECT_GAME_PROFILE")
	}
	c.games.mu.Lock()
	g := c.games.items[q.ProfileID]
	if g == nil {
		if len(c.games.items) >= maxGameProfiles || len(p.Executables) != 1 || !gamePath(p.Executables[0]) {
			c.games.mu.Unlock()
			return nil, errors.New("GAME_UDP_EXACT_EXECUTABLE_REQUIRED_OR_CAPACITY")
		}
		g = &gameEntry{ProfileID: p.ID, Name: p.Name, Path: p.Executables[0], Engine: c.newGameLadder(p.Executables[0]), AntiCheat: "runtime compatibility unverified"}
		g.Engine.Configure(g.Path, false)
		c.games.items[p.ID] = g
	}
	if *q.Enabled && ((c.gameGuardCompatibilityActive() && gameGuardProtected(g.Path)) || gameAntiCheatReason(g.Path, c.gameGuard()) == gameGuardCompatibilityReason) {
		c.games.mu.Unlock()
		return nil, errors.New(gameGuardCompatibilityReason)
	}
	if *q.Enabled && gameAntiCheatReason(g.Path, c.gameGuard()) != "" {
		c.games.mu.Unlock()
		return nil, errors.New("GAME_UDP_ANTICHEAT_COMPATIBILITY_UNVERIFIED")
	}
	previous, previousLocalOnly := g.Enabled, g.LocalOnly
	if q.LocalOnly != nil {
		g.LocalOnly = *q.LocalOnly
	}
	g.Enabled = *q.Enabled
	if err := c.saveGamesLocked(); err != nil {
		g.Enabled, g.LocalOnly = previous, previousLocalOnly
		c.games.mu.Unlock()
		return nil, err
	}
	g.syncCS2Mode(p)
	g.Engine.SetLocalOnly(g.STUNAuto || g.LocalOnly && !g.CS2Auto)
	g.Engine.Configure(g.Path, g.Enabled || g.CS2Auto || g.STUNAuto)
	c.games.mu.Unlock()
	c.updateGamesGate()
	return c.gameStatus(), nil
}

func (c *Controller) registerSelectedSTUNGame(p profiles.Profile) {
	if len(p.Executables) != 1 || !stunGameImage(p.Executables[0]) || !gameProfileSafe(p) {
		return
	}
	image := strings.ToLower(filepath.Base(strings.ReplaceAll(p.Executables[0], `\`, "/")))
	for _, preset := range gameudp.Presets() {
		if strings.EqualFold(image, preset.Executable) || preset.ID == "apex" && image == "r5apex.exe" {
			c.registerGame(preset, p.Executables[0])
			return
		}
	}
}
