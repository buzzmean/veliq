package clientservice

import (
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// Local IPC only. Each slot belongs to a single listener lifetime. No host,
// process identifier, network address, payload or raw error is retained.
const slotWorkers = 32

type slotObservation struct {
	// Same hard bound as the listener. Closing a worker marks the entry
	// reusable before the listener returns its capacity token.
	live                                    [slotWorkers]*slotConnection
	mu                                      sync.Mutex
	started                                 int64
	opened, rejected, openFailed, saturated uint64
	recent                                  [4]*slotConnection
}
type slotConnection struct {
	id             uint64
	role           string
	sent, received atomic.Uint64
	closed         atomic.Bool
}
type slotFlowView struct {
	ID       uint64 `json:"id"`
	Role     string `json:"role"`
	Sent     uint64 `json:"sent"`
	Received uint64 `json:"received"`
	Closed   bool   `json:"closed"`
}
type slotView struct {
	ActiveCount   int            `json:"active_count"`
	OldestDuplex  []slotFlowView `json:"oldest_duplex,omitempty"`
	Slot          int            `json:"slot"`
	BoundUnixNano int64          `json:"bound_unix_ns"`
	Opened        uint64         `json:"opened"`
	Rejected      uint64         `json:"pre_open_failed"`
	Failed        uint64         `json:"open_failed"`
	Saturated     uint64         `json:"capacity_rejected"`
	Omitted       uint64         `json:"omitted"`
	Recent        []slotFlowView `json:"recent"`
}
type pilotView struct {
	TrialUntil int64      `json:"trial_until_unix,omitempty"`
	State      string     `json:"state"`
	Slots      []slotView `json:"slots,omitempty"`
}

func newSlotObservation() *slotObservation { return &slotObservation{started: time.Now().UnixNano()} }
func (o *slotObservation) record(role string) *slotConnection {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.opened++
	f := &slotConnection{id: o.opened, role: role}
	o.recent[(o.opened-1)%uint64(len(o.recent))] = f
	for i, prev := range o.live {
		if prev == nil || prev.closed.Load() {
			o.live[i] = f
			break
		}
	}
	return f
}
func (o *slotObservation) view(index int) slotView {
	o.mu.Lock()
	defer o.mu.Unlock()
	v := slotView{Slot: index, BoundUnixNano: o.started, Opened: o.opened, Rejected: o.rejected, Failed: o.openFailed, Saturated: o.saturated}
	for i := o.opened; i > 0 && len(v.Recent) < len(o.recent); i-- {
		f := o.recent[(i-1)%uint64(len(o.recent))]
		closed := f.closed.Load()
		v.Recent = append(v.Recent, slotFlowView{f.id, f.role, f.sent.Load(), f.received.Load(), closed})
	}
	// Keep the oldest duplex connection per desktop role independently of
	// the recent ring. IDs may overlap; clients must not add the two lists.
	var oldest [2]slotFlowView
	for _, f := range o.live {
		if f == nil || f.closed.Load() {
			continue
		}
		v.ActiveCount++
		var index int
		switch f.role {
		case "codex":
		case "chat":
			index = 1
		default:
			continue
		}
		sent, received := f.sent.Load(), f.received.Load()
		if sent > 0 && received > 0 && (oldest[index].ID == 0 || f.id < oldest[index].ID) {
			oldest[index] = slotFlowView{ID: f.id, Role: f.role, Sent: sent, Received: received}
		}
	}
	for _, f := range oldest {
		if f.ID != 0 {
			v.OldestDuplex = append(v.OldestDuplex, f)
		}
	}
	v.Omitted = o.opened - uint64(len(v.Recent))
	return v
}
func (p *continuityPilot) evidence() *pilotView {
	if p == nil {
		return nil
	}
	if !p.mu.TryLock() {
		return &pilotView{State: "BUSY"}
	}
	defer p.mu.Unlock()
	var until int64
	if p.expiry != nil {
		until = p.deadline.Unix()
	}
	switch {
	case p.dirty && p.session == nil:
		return &pilotView{State: "CLEANUP_PENDING"}
	case p.waitingRelay:
		return &pilotView{State: "WAITING_FOR_RELAY", TrialUntil: until}
	case p.startFailed:
		return &pilotView{State: "CONTINUITY_START_FAILED"}
	case p.session == nil:
		return &pilotView{State: "INACTIVE"}
	case p.session.ctx.Err() != nil:
		return &pilotView{State: "STOPPING"}
	}
	// Publish returned success, not proof of resolver use or application health.
	v := &pilotView{State: "PUBLISH_SUCCEEDED", TrialUntil: until}
	for i, o := range p.session.observations {
		v.Slots = append(v.Slots, o.view(i+1))
	}
	return v
}

type slotWriter struct {
	dst   io.Writer
	total *atomic.Uint64
}

func (w slotWriter) Write(b []byte) (int, error) {
	n, err := w.dst.Write(b)
	w.total.Add(uint64(n))
	return n, err
}

// An open loopback socket alone cannot sustain a paused application.
func (p *continuityPilot) routingReady() bool {
	if p == nil || !p.mu.TryLock() {
		return false
	}
	defer p.mu.Unlock()
	return !p.closed && !p.waitingRelay && !p.startFailed && p.session != nil && p.session.ctx != nil && p.session.ctx.Err() == nil && p.dirty
}
