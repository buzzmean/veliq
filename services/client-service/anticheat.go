package clientservice

import (
	"context"
	"errors"
	"log/slog"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/routing"
	wp "github.com/buzzmean/veliq/platform/windows"
)

type AntiCheatStatus struct {
	GameGuard bool   `json:"gameguard_compatibility,omitempty"`
	Active    bool   `json:"active"`
	Suspended bool   `json:"capture_suspended,omitempty"`
	Mode      string `json:"mode"`
	Trigger   string `json:"trigger_process"`
	Unloaded  bool   `json:"driver_unloaded"`
	Error     string `json:"error,omitempty"`
}

type antiCheat struct {
	mu                         sync.Mutex
	view                       atomic.Pointer[AntiCheatStatus]
	hard, strict               map[string]bool
	list                       func() ([]string, error)
	gameGuard                  func() (bool, error)
	unload                     func(context.Context) error
	suspended, wanted, refresh bool
	clearSince                 time.Time
	stopping                   chan struct{}
	stopTimeout                time.Duration
}

func exeName(s string) string { return path.Base(strings.ToLower(strings.ReplaceAll(s, "\\", "/"))) }
func processSet(defaults string, extra []string) map[string]bool {
	set := map[string]bool{}
	for _, n := range append(strings.Fields(defaults), extra...) {
		if n != "" {
			set[exeName(n)] = true
		}
	}
	return set
}
func newAntiCheat(m Manifest) *antiCheat {
	if !m.AntiCheatSafeModeV1 {
		return nil
	}
	a := &antiCheat{stopTimeout: 4 * time.Second, hard: processSet("cod.exe bootstrapper.exe", m.AntiCheatUnloadProcesses), strict: processSet("faceit.exe faceitclient.exe faceitservice.exe vgc.exe vgtray.exe easyanticheat.exe easyanticheat_eos.exe beservice.exe beservice_x64.exe valorant.exe valorant-win64-shipping.exe spacemarine2.exe warhammer40000spacemarine2.exe", m.AntiCheatStrictProcesses), list: wp.ProcessImageNames, unload: func(ctx context.Context) error { return wp.StopCaptureDriver(ctx, m.Driver) }}
	a.gameGuard = wp.GameGuardPresence
	for _, name := range []string{"ggsvc.exe", "gameguard.exe", "gamemon.des", "gamemon64.des", "gameguard-scm"} {
		a.hard[name] = true
	}
	a.view.Store(&AntiCheatStatus{Mode: "none"})
	return a
}

// Вызывается после установки backend, до публикации IPC и первого Start.
func (c *Controller) StartAntiCheatMonitor() {
	a := c.antiCheat
	if a == nil {
		return
	}
	tick := func() {
		names, err := a.list()
		active, guardErr := a.gameGuard()
		if active {
			names = append(names, "gameguard-scm")
			err = nil
		}
		// A failed scan cannot clear a previously active compatibility gate.
		if guardErr != nil && a.view.Load().GameGuard {
			err = guardErr
		}
		a.observe(c, time.Now(), names, err)
	}
	tick()
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		t := time.NewTicker(1500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-c.ctx.Done():
				return
			case <-t.C:
				tick()
			}
		}
	}()
}

func (a *antiCheat) publish(s AntiCheatStatus) { a.view.Store(&s) }

func (a *antiCheat) observe(c *Controller, now time.Time, names []string, scanErr error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c.ctx.Err() != nil || c.emergencyStopped.Load() {
		return
	}
	old := *a.view.Load()
	if a.stopping != nil {
		return
	}
	if scanErr != nil {
		a.clearSince = time.Time{}
		old.Error = "PROCESS_LIST_UNAVAILABLE"
		a.view.Store(&old)
		return
	}
	var hard, strict string
	gameGuard := false
	for _, s := range names {
		n := exeName(s)
		gameGuard = gameGuard || gameGuardTrigger(n)
		if a.hard[n] && (hard == "" || n < hard) {
			hard = n
		}
		if a.strict[n] && (strict == "" || n < strict) {
			strict = n
		}
	}
	if hard != "" {
		a.clearSince = time.Time{}
		if old.Unloaded {
			old.Trigger = hard
			old.GameGuard = gameGuard
			a.publish(old)
			return
		}
		if !a.suspended {
			a.wanted = a.wanted || c.Backend.Status().Ready
			a.suspended = true
		}
		state := AntiCheatStatus{Active: true, Suspended: true, Mode: "strict_bypass", Trigger: hard, GameGuard: gameGuard}
		a.publish(state)
		a.beginStop(c, &state)
		return
	}
	if a.suspended {
		if a.clearSince.IsZero() {
			a.clearSince = now
		}
		if now.Sub(a.clearSince) < 5*time.Second {
			return
		}
		a.suspended = false
		a.refresh = true
	}
	state := AntiCheatStatus{Mode: "none"}
	if strict != "" {
		state = AntiCheatStatus{Active: true, Mode: "strict_bypass", Trigger: strict}
	}
	entering := state.Active && !old.Active
	a.publish(state)
	if entering {
		if capture, ok := c.Backend.(interface {
			BypassNativeFlows(func(wp.ProcessIdentity) bool)
		}); ok {
			capture.BypassNativeFlows(a.protected)
		}
	}
	if a.refresh {
		if c.Backend.Status().Ready {
			a.beginStop(c, nil)
			return
		}
		if a.wanted && c.activationNetworkAllowed() && !c.emergencyStopped.Load() && c.ctx.Err() == nil {
			if err := c.Backend.Start(c.ctx, c.Classify); err != nil {
				state.Error = "CAPTURE_RESTORE_FAILED"
				a.publish(state)
				return
			}
		}
		a.refresh = false
		a.wanted = false
	}
}

// До фактического завершения Stop запрещены второй вызов и повторный Start.
func (a *antiCheat) beginStop(c *Controller, state *AntiCheatStatus) <-chan error {
	done := make(chan struct{})
	reported := make(chan error, 1)
	a.stopping = done
	go func() {
		timedOut := false
		var err error
		var trigger string
		if state != nil {
			trigger = state.Trigger
		}
		result := make(chan error, 1)
		go func() { result <- stopForAntiCheat(c.Backend.Stop) }()
		timer := time.NewTimer(a.stopTimeout)
		defer timer.Stop()
		select {
		case err = <-result:
			if err != nil {
				slog.Warn("Ошибка остановки захвата", "process", trigger, "error", err)
			}
			if state != nil {
				switch {
				case err != nil:
					state.Error = "CAPTURE_STOP_FAILED"
				case c.ctx.Err() != nil:
					state.Error = "CAPTURE_STOP_CANCELLED"
				default:
					if err = a.unload(c.ctx); err != nil {
						state.Error = "DRIVER_STOP_UNCONFIRMED"
						if d := c.diagnostics.Load(); d != nil && d.smart != nil {
							d.note("WINDIVERT", "DRIVER_STATE", "failed", state.Error, 0, "")
						}
					} else {
						state.Mode = "driver_unloaded"
						state.Unloaded = true
					}
				}
				a.publish(*state)
			}
		case <-timer.C:
			err = errors.New("CAPTURE_STOP_TIMEOUT")
			if state != nil {
				state.Error = err.Error()
				a.publish(*state)
			}
			slog.Warn("Истёк срок остановки захвата", "process", trigger, "timeout", a.stopTimeout)
			reported <- err
			timedOut = true
			<-result
		}
		a.mu.Lock()
		a.stopping = nil
		close(done)
		a.mu.Unlock()
		if !timedOut {
			reported <- err
		}
	}()
	return reported
}

// Keep the control plane and user-mode proxy available on a Go-level
// backend teardown failure. An unconfirmed stop must never authorize unload.
func stopForAntiCheat(stop func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("capture backend panicked during stop")
		}
	}()
	return stop()
}

func (c *Controller) startCapture(classify wp.Classifier, deferDuringPause bool) error {
	if a := c.antiCheat; a != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.suspended {
			if !deferDuringPause {
				return errors.New("SUSPENDED_BY_ANTICHEAT")
			}
			a.wanted = true
			return nil
		}
		if a.stopping != nil {
			return errors.New("CAPTURE_STOP_PENDING")
		}
		if c.ctx.Err() != nil {
			return c.ctx.Err()
		}
		if c.Backend.Status().Ready {
			return nil
		}
	}
	return c.Backend.Start(c.ctx, classify)
}
func (c *Controller) stopCapture() error {
	if a := c.antiCheat; a != nil {
		a.mu.Lock()
		a.wanted = false
		a.refresh = false
		if a.stopping != nil {
			a.mu.Unlock()
			return errors.New("CAPTURE_STOP_PENDING")
		}
		if a.view.Load().Unloaded {
			a.mu.Unlock()
			return nil
		}
		reported := a.beginStop(c, nil)
		a.mu.Unlock()
		return <-reported
	}
	return c.Backend.Stop()
}

func (a *antiCheat) protected(id wp.ProcessIdentity) bool {
	n := exeName(id.Path)
	if a.strict[n] || a.hard[n] {
		return true
	}
	if !a.view.Load().Active {
		return false
	}
	switch n {
	case "chrome.exe", "msedge.exe", "discord.exe", "ts3client_win64.exe", "ts3client_win32.exe", "teamspeak.exe":
		return false
	}
	return true
}

func (c *Controller) safeCaptureDecision(id wp.ProcessIdentity, d wp.Decision) wp.Decision {
	if !c.antiCheat.protected(id) {
		return d
	}
	if d.Block || d.BlockOnFailure {
		if !d.Block && d.Route.RelayID != "" && d.Local == nil && d.LocalStrategyID == "" && d.DNSExchange == nil && d.GameUDP == nil && !d.Deferred && !d.ProbeDirect && d.OpenDeferred == nil && d.ResolveDomain == nil {
			d.Flow.UDPFakePrelude, d.Flow.UDPFakeCutoff = 0, 0
			return d
		}
		return wp.Decision{Block: true, BlockOnFailure: true, Policy: flowpolicy.Result{Action: flowpolicy.Block, Source: "anticheat_safe_mode"}}
	}
	return wp.Decision{Flow: routing.Flow{PinnedPolicy: &routing.Policy{}}, Policy: flowpolicy.Result{Action: flowpolicy.Direct, Source: "anticheat_safe_mode"}}
}
