// Package gameudp implements a bounded per-game UDP transport ladder and first-flight decoy.
// It has no relay, protocol decryption, process access or packet capture code.
package gameudp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"github.com/buzzmean/veliq/core/routing"
	"io"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	MaxRepeats            = 16
	MaxCutoff             = 4
	MaxPayload            = 1400
	MaxPerFlow            = MaxRepeats * MaxCutoff
	MaxFlows              = 128
	MaxNetworks           = 16
	MaxEndpointLearning   = 128
	MaxFakePerSecond      = 256
	MaxFakeBytesPerSecond = MaxFakePerSecond * MaxPayload
	Probation             = 6 * time.Second
	ConfirmationSpan      = 2 * time.Second
	Liveness              = 5 * time.Second
	LearnTTL              = 6 * time.Hour
)

type Variant struct {
	ID      string `json:"id"`
	Repeats int    `json:"repeats"`
	Cutoff  int    `json:"cutoff"`
	Size    int    `json:"payload_size"`
	First   byte   `json:"first_byte"`
}

func Variants() []Variant {
	return []Variant{
		{"quic-v1-c8-k12-n2", 12, 2, 1250, 0xc8},
		{"quic-v1-c8-k6-n3", 6, 3, 1250, 0xc8},
		{"quic-v1-c8-k10-n3", 10, 3, 1250, 0xc8},
		{"quic-v1-c8-k14-n3", 14, 3, 1250, 0xc8},
		{"quic-v1-c8-k12-n4", 12, 4, 1250, 0xc8},
		{"quic-v1-c0-k10-n2", 10, 2, 1280, 0xc0},
	}
}
func (v Variant) Validate() error {
	if v.Repeats < 1 || v.Repeats > MaxRepeats || v.Cutoff < 1 || v.Cutoff > MaxCutoff || v.Size < 1200 || v.Size > MaxPayload || (v.First != 0xc8 && v.First != 0xc0) {
		return errors.New("GAME_UDP_VARIANT_INVALID")
	}
	return nil
}

// Generate uses an independent random DCID, SCID and body for every flow. This
// is an intentionally unauthenticated QUIC-shaped datagram, not a QUIC session.
func Generate(v Variant, random io.Reader) ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	if random == nil {
		random = rand.Reader
	}
	p := make([]byte, v.Size)
	if _, err := io.ReadFull(random, p); err != nil {
		return nil, errors.New("GAME_UDP_RANDOM_UNAVAILABLE")
	}
	p[0] = v.First
	binary.BigEndian.PutUint32(p[1:5], 1)
	p[5] = 8
	p[14] = 8
	p[23] = 0
	binary.BigEndian.PutUint16(p[24:26], 0x4000|uint16(len(p)-26))
	return p, nil
}
func Canonical(p string) string { return strings.ToLower(strings.ReplaceAll(p, `\`, "/")) }
func Eligible(application, selected, protocol string, dst netip.AddrPort) bool {
	return protocol == "udp" && dst.IsValid() && dst.Addr().Is4() && dst.Port() >= 1024 &&
		!routing.LocalDestination(dst.Addr()) && selected != "" &&
		(application == selected || Canonical(application) == Canonical(selected))
}

type Key struct {
	Network             string
	Application         string
	PID                 uint32
	Birth               uint64
	Source, Destination netip.AddrPort
}

const (
	Direct                 = "DIRECT"
	Local                  = "LOCAL_UDP"
	Relay                  = "RELAY"
	MeasuredRelaySelection = "EXACT_TARGET_RELAY_IMPROVES_RTT_AND_LOSS"
)

type Evidence struct {
	FakeTTL       uint8       `json:"fake_ttl,omitempty"`
	CS2Auto       bool        `json:"cs2_auto,omitempty"`
	Selection     string      `json:"selection_reason"`
	JoinPhase     string      `json:"join_phase,omitempty"`
	JoinOutcome   string      `json:"join_outcome,omitempty"`
	GameQuality   *CS2Quality `json:"game_quality,omitempty"`
	Sequence      uint64      `json:"update_seq"`
	Stage         string      `json:"stage"`
	ID            uint64      `json:"flow_id"`
	Network       string      `json:"network_fingerprint"`
	PID           uint32      `json:"pid"`
	Birth         uint64      `json:"creation_time"`
	Application   string      `json:"exe"`
	Source        string      `json:"source"`
	Destination   string      `json:"destination"`
	Variant       Variant     `json:"variant"`
	Started       time.Time   `json:"started_at"`
	LastOutgoing  time.Time   `json:"last_outgoing"`
	FirstReply    time.Time   `json:"first_reply"`
	LastReply     time.Time   `json:"last_reply"`
	Outgoing      uint64      `json:"outgoing_packets"`
	OutgoingBytes uint64      `json:"outgoing_bytes"`
	Replies       uint64      `json:"inbound_packets"`
	ReplyBytes    uint64      `json:"inbound_bytes"`
	Fakes         uint64      `json:"fake_packets"`
	FakeBytes     uint64      `json:"fake_bytes"`
	FakeErrors    uint64      `json:"fake_send_errors"`
	RateLimited   uint64      `json:"rate_limited_packets"`
	State         string      `json:"state"`
	Reason        string      `json:"reason"`
}
type cadenceBucket struct {
	second            int64
	replies, outgoing uint64
}
type Flow struct {
	stunPrimer  bool
	dataOrdinal int
	cs2Auto     bool
	cadence     [8]cadenceBucket
	degradedAt  time.Time
	engine      *Engine
	key         Key
	e           Evidence
	payload     []byte
	ordinal     int
	generation  uint64
	learned     bool
	failed      bool
	last        time.Time
}
type Learning struct {
	LocalOnly   bool      `json:"local_only,omitempty"`
	Endpoint    string    `json:"endpoint,omitempty"`
	Stage       string    `json:"stage,omitempty"`
	Exhausted   bool      `json:"exhausted,omitempty"`
	Network     string    `json:"network"`
	Application string    `json:"application"`
	Index       int       `json:"index"`
	Tried       int       `json:"tried"`
	Confirmed   bool      `json:"confirmed"`
	Expires     time.Time `json:"expires"`
}
type Snapshot struct {
	STUNAuto      bool          `json:"stun_auto,omitempty"`
	CS2Endpoints  []CS2Endpoint `json:"cs2_endpoints,omitempty"`
	LocalOnly     bool          `json:"local_only"`
	InitialPolicy string        `json:"initial_policy"`
	Enabled       bool          `json:"enabled"`
	Application   string        `json:"application"`
	Generation    uint64        `json:"generation"`
	Reason        string        `json:"reason"`
	Flows         []Evidence    `json:"flows"`
	Learning      []Learning    `json:"learning"`
	Truncated     bool          `json:"truncated"`
	Lost          uint64        `json:"lost"`
}
type Engine struct {
	OnGameActivity             func(time.Time) // Настраивается до регистрации движка.
	stunAuto                   bool
	cs2Auto                    bool
	cs2Endpoints               map[string]CS2Endpoint
	mu                         sync.Mutex
	ladder                     bool
	localOnly                  bool
	startLocal                 bool
	endpointScoped             bool
	expandedLearning           bool
	shared                     *Budget
	application                string
	network                    string
	enabled                    bool
	generation, next, lost     uint64
	reason                     string
	flows                      map[uint64]*Flow
	learning                   map[string]Learning
	revision                   uint64
	budgetAt                   time.Time
	budgetPackets, budgetBytes int
}

func New() *Engine {
	return &Engine{enabled: true, generation: 1, flows: map[uint64]*Flow{}, learning: map[string]Learning{}, reason: "GAME_NOT_DISCOVERED"}
}

// NewLadder starts every unmeasured network/game DIRECT. Route/variant changes
// apply to NEXT flows only; the caller owns authenticated relay transport.
func NewLadder(b *Budget) *Engine { e := New(); e.ladder = true; e.shared = b; return e }

// NewLadderWithExpandedLearning резервирует независимые лимиты для сети
// и игровых адресов. Обычный NewLadder сохраняет прежний общий лимит.
func NewLadderWithExpandedLearning(b *Budget) *Engine {
	e := NewLadder(b)
	e.expandedLearning = true
	return e
}

// Scope newly learned failures and successes to a single endpoint. Historical
// application-wide results remain readable by older builds but do not select a
// route for a previously unseen game server.
func (e *Engine) SetEndpointScoped() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.endpointScoped {
		e.endpointScoped = true
		e.generation++
	}
}

// SetStartLocal affects only subsequent Open calls; existing tuples keep their
// selected stage and first-flight cutoff. Exact confirmed DIRECT endpoints win.
func (e *Engine) SetStartLocal(enabled bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.startLocal = enabled
}

// SetLocalOnly restricts future flows to DIRECT/local trials. Existing routes
// stay pinned; their observations cannot teach a different policy generation.
func (e *Engine) SetLocalOnly(enabled bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.localOnly != enabled {
		e.generation++
	}
	e.localOnly = enabled
}

func (e *Engine) Configure(application string, enabled bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if Canonical(e.application) != Canonical(application) || e.enabled != enabled {
		e.cs2Endpoints = nil
		e.generation++
	}
	e.application = application
	e.enabled = enabled
}
func (e *Engine) SetReason(reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if (e.reason == "") != (reason == "") {
		e.generation++
	}
	e.reason = reason
}
func (e *Engine) Application() string   { e.mu.Lock(); defer e.mu.Unlock(); return e.application }
func (e *Engine) Enabled() bool         { e.mu.Lock(); defer e.mu.Unlock(); return e.enabled }
func endpointKey(n, a, d string) string { return learnKey(n, a) + "\x00" + d }
func learnKey(n, a string) string       { return n + "\x00" + Canonical(a) }
func (e *Engine) trialKey(k Key) string {
	if e.localOnly || e.endpointScoped {
		return endpointKey(k.Network, k.Application, k.Destination.String())
	}
	return learnKey(k.Network, k.Application)
}

func (e *Engine) Open(k Key, now time.Time) (*Flow, error) {
	return e.OpenWithQuality(k, now, "")
}

func (e *Engine) OpenWithQuality(k Key, now time.Time, measuredRelay string) (*Flow, error) {
	return e.open(k, now, measuredRelay, false)
}

func (e *Engine) open(k Key, now time.Time, measuredRelay string, cs2Only bool) (*Flow, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if (cs2Only && !e.cs2Auto) || !e.enabled || e.reason != "" || (e.network != "" && e.network != k.Network) || len(k.Network) != 64 || k.PID == 0 || k.Birth == 0 || !Eligible(k.Application, e.application, "udp", k.Destination) {
		return nil, errors.New("GAME_UDP_SCOPE_UNAVAILABLE")
	}
	e.cleanup(now)
	if len(e.flows) >= MaxFlows {
		return nil, errors.New("GAME_UDP_FLOW_CAPACITY")
	}
	if e.cs2Auto {
		if !strings.HasSuffix(Canonical(k.Application), "/cs2.exe") || !k.Source.IsValid() || k.Source.Port() == 0 {
			return nil, errors.New("CS2_AUTO_SCOPE_UNAVAILABLE")
		}
		stage, selection := Direct, "CS2_DIRECT_DEFAULT"
		if cs2Only {
			stage, selection = e.cs2Route(k, now)
		}
		var f *Flow
		if e.stunAuto && (selection == "CS2_DIRECT_DEFAULT" || stage == Local) {
			var err error
			f, err = e.openSTUN(k, now)
			if err != nil {
				return nil, err
			}
		} else {
			f = e.addFlow(k, now, stage, selection, Variant{}, nil)
		}
		f.cs2Auto, f.e.CS2Auto = true, true
		return f, nil
	}
	if e.stunAuto {
		return e.openSTUN(k, now)
	}
	cache := e.learning[e.trialKey(k)]
	// Results from another route policy cannot grant relay or carry exhaustion
	// across a policy switch. Confirmed DIRECT endpoints remain safe to reuse.
	if cache.LocalOnly != e.localOnly {
		cache = Learning{}
	}
	// Legacy application-wide DIRECT results are not proof of this endpoint.
	if e.ladder && e.startLocal && cache.Stage == Direct {
		cache = Learning{}
	}
	if e.ladder {
		if direct := e.learning[endpointKey(k.Network, k.Application, k.Destination.String())]; direct.Confirmed && direct.Stage == Direct && now.Before(direct.Expires) {
			cache = direct
		}
	}
	index := 0
	stage := Local
	selection := "LOCAL_FIRST_UNCONFIRMED_ENDPOINT"
	if e.ladder && !e.startLocal {
		stage = Direct
		selection = "DEFAULT_DIRECT_TRIAL"
	}
	if now.Before(cache.Expires) {
		index = cache.Index
		if e.ladder && cache.Stage != "" {
			stage = cache.Stage
		}
		selection = "LEARNED_NETWORK_TRIAL"
		if stage == Direct && cache.Confirmed && cache.Endpoint == k.Destination.String() {
			selection = "CONFIRMED_DIRECT_ENDPOINT"
		}
		if cache.Exhausted || (!e.ladder && cache.Tried >= len(Variants()) && !cache.Confirmed) {
			if e.localOnly {
				return nil, errors.New("GAME_UDP_LOCAL_ONLY_EXHAUSTED")
			}
			return nil, errors.New("GAME_UDP_VARIANTS_EXHAUSTED")
		}
	}
	if e.localOnly && stage == Relay {
		return nil, errors.New("GAME_UDP_LOCAL_ONLY_EXHAUSTED")
	}
	// A transformed LOCAL path is independent evidence. The configured echo
	// samples DIRECT and cannot authorize replacing a working LOCAL path.
	sameEndpointLocal := e.learning[endpointKey(k.Network, k.Application, k.Destination.String())]
	if measuredRelay != "" && e.ladder && !e.localOnly && stage == Direct &&
		!(cache.Confirmed && cache.Stage == Local) &&
		!(sameEndpointLocal.Confirmed && sameEndpointLocal.Stage == Local && now.Before(sameEndpointLocal.Expires)) {
		stage, selection = Relay, MeasuredRelaySelection
	}
	v := Variants()[index]
	if stage != Local {
		v = Variant{}
	}
	var p []byte
	if stage == Local {
		var err error
		p, err = Generate(v, nil)
		if err != nil {
			return nil, err
		}
	}
	return e.addFlow(k, now, stage, selection, v, p), nil
}

func (e *Engine) addFlow(k Key, now time.Time, stage, selection string, v Variant, p []byte) *Flow {
	e.next++
	f := &Flow{engine: e, key: k, generation: e.generation, payload: p, last: now, e: Evidence{Selection: selection, Stage: stage, ID: e.next, Network: k.Network, PID: k.PID, Birth: k.Birth, Application: k.Application, Source: k.Source.String(), Destination: k.Destination.String(), Variant: v, Started: now, State: "PROBATION", Reason: "SUSTAINED_REPLY_NOT_OBSERVED"}}
	e.flows[f.e.ID] = f
	return f
}

// Plan advances the input cutoff even if a decoy fails. Existing flows never
// restart their first flight after settings/learning/network changes.
func (e *Engine) Plan(f *Flow, now time.Time) ([]byte, int) {
	return e.plan(f, now, false)
}

// The framing-bit cutoff and burst sizes are carried over from Build 687.
func (e *Engine) PlanDatagram(f *Flow, payload []byte, now time.Time) ([]byte, int) {
	data := len(payload) >= 7 && payload[0]&0x80 != 0 && !(payload[0] == 255 && payload[1] == 255 && payload[2] == 255 && payload[3] == 255)
	return e.plan(f, now, data)
}
func (e *Engine) plan(f *Flow, now time.Time, data bool) ([]byte, int) {
	if f == nil || f.engine != e {
		return nil, 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	f.last = now
	f.e.Sequence++
	f.ordinal++
	if data {
		f.dataOrdinal++
	}
	withinCutoff := f.ordinal <= f.e.Variant.Cutoff || f.stunPrimer && data && f.dataOrdinal <= 4
	if f.e.Stage != Local || !e.enabled || e.reason != "" || f.generation != e.generation || !withinCutoff || f.stunPrimer && (!e.stunAuto || now.Sub(f.e.Started) > 15*time.Second || f.e.JoinOutcome == "JOINED") {
		return nil, 0
	}
	k := f.e.Variant.Repeats
	if e.budgetAt.IsZero() || now.Sub(e.budgetAt) >= time.Second {
		e.budgetAt = now
		e.budgetPackets = 0
		e.budgetBytes = 0
	}
	if e.budgetPackets+k > MaxFakePerSecond || e.budgetBytes+k*(len(f.payload)+68) > MaxFakeBytesPerSecond {
		f.e.RateLimited += uint64(k)
		f.e.Reason = "DECOY_RATE_LIMITED_ORIGINAL_PASSTHROUGH"
		return nil, 0
	}
	if e.shared != nil && !e.shared.take(k, k*(len(f.payload)+68), now) {
		f.e.RateLimited += uint64(k)
		f.e.Reason = "GLOBAL_DECOY_RATE_LIMITED"
		return nil, 0
	}
	e.budgetPackets += k
	e.budgetBytes += k * (len(f.payload) + 68)
	// Caller treats payload as immutable; no kernel packet references are retained.
	return f.payload, k
}
func (e *Engine) FakeSent(f *Flow, n int, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if f == nil || f.engine != e {
		return
	}
	f.e.Sequence++
	if err != nil {
		f.e.FakeErrors++
		f.e.Reason = "DECOY_SEND_FAILED_ORIGINAL_PASSTHROUGH"
		return
	}
	f.e.Fakes++
	f.e.FakeBytes += uint64(n)
}
func (e *Engine) Outgoing(f *Flow, n int, now time.Time) {
	if f == nil || f.engine != e {
		return
	}
	second := now.Unix()
	e.mu.Lock()
	defer e.mu.Unlock()
	f.e.Sequence++
	if !f.e.LastOutgoing.IsZero() && now.Sub(f.e.LastOutgoing) > 2*time.Second {
		f.degradedAt = now
	}
	b := &f.cadence[uint64(second)%8]
	if b.second != second {
		*b = cadenceBucket{second: second}
	}
	b.outgoing++
	f.e.Outgoing++
	f.e.OutgoingBytes += uint64(n)
	f.e.LastOutgoing = now
	f.last = now
}
func (e *Engine) Reply(f *Flow, n int, now time.Time) {
	if f == nil || f.engine != e {
		return
	}
	second := now.Unix()
	e.mu.Lock()
	defer e.mu.Unlock()
	f.e.Sequence++
	b := &f.cadence[uint64(second)%8]
	if b.second != second {
		*b = cadenceBucket{second: second}
	}
	b.replies++
	f.e.Replies++
	if f.cs2Auto && f.e.Replies == 1 && f.e.JoinOutcome == "TIMEOUT" {
		key := endpointKey(f.key.Network, f.key.Application, f.key.Destination.String())
		if row := e.cs2Endpoints[key]; row.FlowID == f.e.ID {
			row.lateReply = true
			e.cs2Endpoints[key] = row
		}
	}
	f.e.ReplyBytes += uint64(n)
	f.e.LastReply = now
	f.last = now
	if f.e.FirstReply.IsZero() {
		f.e.FirstReply = now
	}
}
func (e *Engine) Tick(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, f := range e.flows {
		if e.OnGameActivity != nil && e.liveGameFlow(f, now) {
			latest := f.e.LastReply
			if f.e.LastOutgoing.After(latest) {
				latest = f.e.LastOutgoing
			}
			e.OnGameActivity(latest)
		}
		e.health(f, now)
	}
	e.cleanup(now)
}
func (e *Engine) health(f *Flow, now time.Time) {
	if f.stunPrimer && !f.cs2Auto {
		if f.generation == e.generation && e.enabled && e.reason == "" && now.Sub(f.e.Started) >= Probation && f.e.Outgoing >= 6 && now.Sub(f.e.LastOutgoing) < 2*time.Second {
			f.e.Sequence++
			if f.e.Replies == 0 {
				f.e.State, f.e.Reason = "INSUFFICIENT_REPLIES", "NO_UDP_REPLY_OBSERVED"
			} else if now.Sub(f.e.LastReply) >= Liveness {
				f.e.State, f.e.Reason = "INSUFFICIENT_REPLIES", "UDP_REPLIES_STOPPED"
			} else {
				f.e.State, f.e.Reason = "REPLIES_OBSERVED", "GAME_ADMISSION_UNVERIFIED"
			}
		}
		return
	}
	if f.cs2Auto || f.failed || f.generation != e.generation || !e.enabled || e.reason != "" || f.e.Outgoing < 6 || now.Sub(f.e.LastOutgoing) > 2*time.Second {
		return
	}
	replies, outgoing, buckets := f.recentCadence(now)
	if outgoing < 6 {
		return
	}
	sustained := f.e.LastOutgoing.Sub(f.e.Started) >= ConfirmationSpan && replies >= 6 && buckets >= 3 && f.e.LastReply.Sub(f.e.FirstReply) >= ConfirmationSpan && now.Sub(f.e.LastReply) < 2*time.Second
	f.e.Sequence++
	if f.e.Stage == Local && (f.e.Fakes < uint64(f.e.Variant.Repeats*f.e.Variant.Cutoff) || f.e.FakeErrors > 0 || f.e.RateLimited > 0) {
		f.e.State = "LOCAL_PRIMING_INCOMPLETE"
		return
	}
	key := e.trialKey(f.key)
	old := e.learning[key]
	if old.LocalOnly != e.localOnly {
		old = Learning{}
	}
	if e.ladder && e.startLocal && old.Stage == Direct {
		old = Learning{}
	}
	if sustained && !f.learned {
		f.learned = true
		f.e.State = "SUSTAINED_REPLIES"
		f.e.Reason = "TRANSPORT_CADENCE_CONFIRMED_NOT_MATCH_LOAD_PROOF"
		if f.e.Selection == MeasuredRelaySelection {
			return // The independent quality evidence expires on its own.
		}
		index := 0
		for i, v := range Variants() {
			if v.ID == f.e.Variant.ID {
				index = i
			}
		}
		endpoint := ""
		if e.localOnly || e.endpointScoped {
			endpoint = f.key.Destination.String()
		}
		if e.ladder && f.e.Stage == Direct {
			endpoint = f.key.Destination.String()
			key = endpointKey(f.key.Network, f.key.Application, endpoint)
		}
		e.putLearning(key, Learning{Endpoint: endpoint, Stage: f.e.Stage, Network: f.key.Network, Application: f.key.Application, Index: index, Confirmed: true, Expires: now.Add(LearnTTL)}, now)
		return
	}
	if f.learned {
		if sustained {
			f.degradedAt = time.Time{}
			f.e.State = "SUSTAINED_REPLIES"
			f.e.Reason = "TRANSPORT_CADENCE_CONFIRMED_NOT_MATCH_LOAD_PROOF"
		} else {
			if f.degradedAt.IsZero() {
				f.degradedAt = now
			}
			f.e.State = "CADENCE_PROBATION"
			f.e.Reason = "SPARSE_REPLIES_WHILE_OUTBOUND_CONTINUES"
		}
	}
	failed := !f.learned && now.Sub(f.e.Started) >= Probation || f.learned && (!f.degradedAt.IsZero() && now.Sub(f.degradedAt) >= Liveness || now.Sub(f.e.LastReply) >= Liveness)
	if !failed {
		return
	}
	f.failed = true
	f.e.State = "INSUFFICIENT_REPLIES"
	f.e.Reason = "NEXT_FLOW_ONLY_NO_REPLAY_OR_MIGRATION"
	if f.e.Selection == MeasuredRelaySelection {
		return
	}
	index := 0
	for i, v := range Variants() {
		if v.ID == f.e.Variant.ID {
			index = i
		}
	}
	// A successful unrelated endpoint must neither hold a broken endpoint
	// DIRECT nor force its own healthy game traffic through relay.
	if e.ladder && f.e.Stage == Direct {
		delete(e.learning, endpointKey(f.key.Network, f.key.Application, f.key.Destination.String()))
		e.revision++
	}
	// Parallel failures of the same candidate advance only once. A losing trial
	// cannot overwrite a different sustained winner or drain all alternatives.
	if now.Before(old.Expires) && (old.Index != index || e.ladder && old.Stage != f.e.Stage) {
		return
	}
	if old.Confirmed {
		for _, peer := range e.flows {
			if peer != f && peer.key.Destination == f.key.Destination && peer.learned && !peer.failed && peer.degradedAt.IsZero() && e.trialKey(peer.key) == key && now.Sub(peer.e.LastReply) < 2*time.Second && now.Sub(peer.e.LastOutgoing) < 2*time.Second {
				f.e.Reason = "FLOW_FAILED_NETWORK_WINNER_STILL_RESPONDING"
				return
			}
		}
	}
	tried := old.Tried + 1
	if !now.Before(old.Expires) {
		tried = 1
	}
	next, stage, exhausted := index+1, f.e.Stage, false
	if e.ladder {
		switch f.e.Stage {
		case Direct:
			stage, next = Local, 0
		case Local:
			if next >= len(Variants()) {
				if e.localOnly {
					exhausted, next = true, index
					f.e.Reason = "GAME_UDP_LOCAL_ONLY_EXHAUSTED"
				} else {
					stage, next = Relay, 0
				}
			}
		case Relay:
			exhausted, next = true, 0
		}
	} else if next >= len(Variants()) {
		next = index
		tried = len(Variants())
		exhausted = true
	}
	expiry := now.Add(10 * time.Minute)
	if exhausted {
		expiry = now.Add(time.Hour)
	}
	endpoint := ""
	if e.localOnly || e.endpointScoped {
		endpoint = f.key.Destination.String()
	}
	e.putLearning(key, Learning{Endpoint: endpoint, Stage: stage, Exhausted: exhausted, Network: f.key.Network, Application: f.key.Application, Index: next, Tried: tried, Expires: expiry}, now)
}
func (e *Engine) putLearning(key string, v Learning, now time.Time) {
	v.LocalOnly = e.localOnly
	limit := MaxNetworks
	if e.expandedLearning && v.Endpoint != "" {
		limit = MaxEndpointLearning
	}
	if _, ok := e.learning[key]; !ok && len(e.learning) >= limit {
		oldest := ""
		var at time.Time
		endpointVictim := false
		count := 0
		for k, entry := range e.learning {
			if e.expandedLearning && (entry.Endpoint == "") != (v.Endpoint == "") {
				continue
			}
			count++
			endpoint := entry.Endpoint != "" && entry.Stage == Direct && entry.Confirmed
			if oldest == "" || (endpoint && !endpointVictim) || (endpoint == endpointVictim && entry.Expires.Before(at)) {
				oldest, at, endpointVictim = k, entry.Expires, endpoint
			}
		}
		// Healthy QoS endpoints must not evict the bounded per-network failure
		// ladder. Evict a healthy endpoint first; no unbounded cache growth.
		if count >= limit {
			if v.Endpoint != "" && v.Stage == Direct && v.Confirmed && !endpointVictim {
				return
			}
			delete(e.learning, oldest)
		}
	}
	e.learning[key] = v
	e.revision++
}
func (e *Engine) cleanup(now time.Time) {
	for k, row := range e.cs2Endpoints {
		if !now.Before(row.ObservedAt.Add(cs2EvidenceTTL)) {
			delete(e.cs2Endpoints, k)
		}
	}
	for id, f := range e.flows {
		if now.Sub(f.last) > 2*time.Minute {
			delete(e.flows, id)
			e.lost++
		}
	}
	for k, v := range e.learning {
		if !now.Before(v.Expires) {
			delete(e.learning, k)
			e.revision++
		}
	}
}
func (e *Engine) Snapshot() Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	initialPolicy := "LOCAL_FIRST_UNCONFIRMED_ENDPOINT"
	if e.ladder && !e.startLocal {
		initialPolicy = "DIRECT_FIRST"
	}
	if e.cs2Auto {
		initialPolicy = "CS2_ENDPOINT_AUTO"
	}
	out := Snapshot{STUNAuto: e.stunAuto, LocalOnly: e.localOnly, InitialPolicy: initialPolicy, Enabled: e.enabled, Application: e.application, Generation: e.generation, Reason: e.reason, Flows: []Evidence{}, Learning: []Learning{}, Lost: e.lost}
	if e.cs2Auto {
		for _, row := range e.cs2Endpoints {
			if !row.restored && (e.network == "" || row.Network == e.network) {
				row.Quality = copyCS2Quality(row.Quality)
				out.CS2Endpoints = append(out.CS2Endpoints, row)
			}
		}
		sort.Slice(out.CS2Endpoints, func(i, j int) bool { return out.CS2Endpoints[i].FlowID > out.CS2Endpoints[j].FlowID })
	}
	for _, f := range e.flows {
		out.Flows = append(out.Flows, f.evidence())
	}
	for _, l := range e.learning {
		out.Learning = append(out.Learning, l)
	}
	sort.Slice(out.Flows, func(i, j int) bool { return out.Flows[i].ID > out.Flows[j].ID })
	sort.Slice(out.Learning, func(i, j int) bool {
		return out.Learning[i].Network+out.Learning[i].Endpoint < out.Learning[j].Network+out.Learning[j].Endpoint
	})
	return out
}
func (e *Engine) Revision() uint64 { e.mu.Lock(); defer e.mu.Unlock(); return e.revision }
func (e *Engine) Restore(all []Learning, now time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(all) > MaxNetworks+MaxEndpointLearning || !e.expandedLearning && len(all) > MaxNetworks {
		return errors.New("GAME_UDP_LEARNING_CAPACITY")
	}
	networks, endpoints := 0, 0
	for _, l := range all {
		if l.Endpoint == "" {
			networks++
		} else {
			endpoints++
		}
		if networks > MaxNetworks || endpoints > MaxEndpointLearning {
			return errors.New("GAME_UDP_LEARNING_CAPACITY")
		}
		if l.LocalOnly && l.Stage == Relay {
			return errors.New("GAME_UDP_LEARNING_INVALID")
		}
		if l.Endpoint != "" {
			dst, err := netip.ParseAddrPort(l.Endpoint)
			if err != nil || !Eligible(l.Application, l.Application, "udp", dst) || !(l.Stage == Direct && l.Confirmed || l.LocalOnly && l.Stage == Local) {
				return errors.New("GAME_UDP_LEARNING_INVALID")
			}
		}
		if len(l.Network) != 64 || len(l.Application) > 2048 || l.Index < 0 || l.Index >= len(Variants()) || l.Tried < 0 || l.Tried > len(Variants())+2 || (l.Stage != "" && l.Stage != Direct && l.Stage != Local && l.Stage != Relay) || l.Expires.After(now.Add(LearnTTL)) {
			return errors.New("GAME_UDP_LEARNING_INVALID")
		}
	}
	// Restore также может объединять данные с уже работающим движком.
	// Проверяем итоговые размеры до публикации первой восстановленной записи.
	merged := make(map[string]Learning, len(e.learning))
	for key, row := range e.learning {
		if now.Before(row.Expires) {
			merged[key] = row
		}
	}
	for _, l := range all {
		if now.Before(l.Expires) {
			key := learnKey(l.Network, l.Application)
			if l.Endpoint != "" {
				key = endpointKey(l.Network, l.Application, l.Endpoint)
			}
			merged[key] = l
		}
	}
	networks = 0
	for _, row := range merged {
		if row.Endpoint == "" {
			networks++
		}
	}
	if networks > MaxNetworks || len(merged)-networks > MaxEndpointLearning || !e.expandedLearning && len(merged) > MaxNetworks {
		return errors.New("GAME_UDP_LEARNING_CAPACITY")
	}
	e.learning = merged
	return nil
}

func (e *Engine) Evidence(f *Flow) Evidence {
	e.mu.Lock()
	defer e.mu.Unlock()
	if f == nil || f.engine != e {
		return Evidence{}
	}
	return f.evidence()
}

func (e *Engine) Ready() bool { e.mu.Lock(); defer e.mu.Unlock(); return e.enabled && e.reason == "" }

// Budget is shared by all game profiles on a PC. It bounds amplification even
// when multiple games start together. No sleeps, queues or delayed originals.
type Budget struct {
	mu             sync.Mutex
	at             time.Time
	packets, bytes int
}

func (b *Budget) take(p, n int, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.at.IsZero() || now.Sub(b.at) >= time.Second {
		b.at = now
		b.packets = 0
		b.bytes = 0
	}
	if b.packets+p > MaxFakePerSecond || b.bytes+n > MaxFakeBytesPerSecond {
		return false
	}
	b.packets += p
	b.bytes += n
	return true
}

// PinUnverifiedDirect is called before the first send when capture cannot prove
// the tuple was born after activation. Never prime or change egress of an
// already-used UDP tuple. This observation must not teach a candidate failure.
func (e *Engine) PinUnverifiedDirect(f *Flow) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if f == nil || f.engine != e || f.e.Outgoing != 0 || f.e.Fakes != 0 {
		return
	}
	if f.cs2Auto && f.e.Selection == "CS2_LOCAL_SOCKET_TRIAL" {
		key := endpointKey(f.key.Network, f.key.Application, f.key.Destination.String())
		if row := e.cs2Endpoints[key]; row.trialFlow == f.e.ID {
			row.trialAt, row.trialFlow = time.Time{}, 0
			e.cs2Endpoints[key] = row
		}
	}
	f.e.Sequence++
	f.e.Stage = Direct
	f.payload = nil
	f.e.Variant = Variant{}
	f.ordinal = MaxCutoff + 1
	f.failed = true
	f.e.Selection = "EXISTING_TUPLE_PINNED_DIRECT"
	f.e.State = "NEW_FLOW_UNVERIFIED"
	f.e.Reason = "EXISTING_UDP_PINNED_DIRECT_NO_FIRST_FLIGHT_PROOF"
}

// Transport failure is evidence, not a fabricated server-health observation.
// A peer session/new flow remains eligible; an established flow is never replayed.
func (e *Engine) TransportFailed(f *Flow, cause string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if f == nil || f.engine != e || f.e.Stage != Relay || f.e.State == "TRANSPORT_FAILED" {
		return
	}
	if cause != "GAME_RELAY_OPEN_FAILED" {
		cause = "GAME_RELAY_TRANSPORT_FAILED"
	}
	f.e.Sequence++
	f.failed = true
	f.e.State = "TRANSPORT_FAILED"
	f.e.Reason = cause
}

// A physical network change invalidates training/remaining first flight of old
// flows. It does not move their packets or reuse results on the new network.
func (e *Engine) SetNetwork(network string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(network) != 64 {
		network = ""
	}
	if e.network != network {
		e.network = network
		e.generation++
	}
}

func (f *Flow) recentCadence(now time.Time) (uint64, uint64, int) {
	replies, outgoing, buckets := uint64(0), uint64(0), 0
	for _, b := range f.cadence {
		if now.Unix()-b.second >= 0 && now.Unix()-b.second < 6 {
			replies += b.replies
			outgoing += b.outgoing
			if b.replies > 0 {
				buckets++
			}
		}
	}
	return replies, outgoing, buckets
}

func (e *Engine) liveGameFlow(f *Flow, now time.Time) bool {
	if !e.enabled || e.reason != "" || f.generation != e.generation || f.failed {
		return false
	}
	if f.cs2Auto && f.e.JoinOutcome != "" && f.e.JoinOutcome != "JOINED" {
		return false
	}
	if now.Sub(f.e.LastReply) >= 2*time.Second || now.Sub(f.e.LastOutgoing) >= 2*time.Second || f.e.LastReply.Sub(f.e.FirstReply) < ConfirmationSpan {
		return false
	}
	replies, outgoing, buckets := f.recentCadence(now)
	return replies >= 6 && outgoing >= 6 && buckets >= 3
}
