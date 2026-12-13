package clientservice

import (
	"context"
	"errors"
	"io"
	"net"
	"time"
)

// A field trial is never restored on boot or by a later optimize request.
// Its two slot names are fixed at build time. The ordinary manifest stays intact.
const trialDuration = 10 * time.Minute

func trialNames() []string { return []string{"chatgpt.com", "api.openai.com"} }

func (c *Controller) setTrial(on bool, duration time.Duration) error {
	p := c.continuity
	if p == nil || !p.manual {
		return errContinuityScope
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !on {
		return p.setLocked(c.ctx, false)
	}
	// A duplicate cannot extend the window.
	if p.expiry != nil {
		return nil
	}
	c.mu.Lock()
	enabled := c.enabled
	c.mu.Unlock()
	if p.closed || !enabled || !c.activationNetworkAllowed() || c.activation.stopAutomatic.Load() ||
		c.ctx.Err() != nil || duration <= 0 || duration > trialDuration || p.dirty || p.session != nil {
		return errContinuityScope
	}
	p.generation++
	generation := p.generation
	p.expiry = time.AfterFunc(duration, func() { p.expireTrial(c.ctx, generation) })
	p.deadline = time.Now().Add(duration)
	err := p.setLocked(c.ctx, true)
	if errors.Is(err, errContinuityNoRelay) {
		return nil
	}
	if err != nil {
		p.cancelTrialLocked()
	}
	return err
}

func (p *continuityPilot) cancelTrialLocked() {
	if p.expiry != nil {
		p.expiry.Stop()
		p.expiry = nil
	}
	p.deadline = time.Time{}
}

func (p *continuityPilot) expireTrial(ctx context.Context, generation uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.expiry != nil && p.generation == generation {
		_ = p.setLocked(ctx, false)
	}
}

// A reply confirms the command only. Read browser.native.status separately for
// publication, cleanup and evidence of actual traffic.
func (c *Controller) trialCommand(command byte) byte {
	if command != '+' && command != '-' {
		return 0
	}
	if c.setTrial(command == '+', trialDuration) != nil {
		return 0
	}
	return 1
}

func (c *Controller) serveTrialCommand(conn net.Conn) {
	defer conn.Close()
	if conn.SetDeadline(time.Now().Add(10*time.Second)) != nil {
		return
	}
	var command [1]byte
	if _, err := io.ReadFull(conn, command[:]); err != nil {
		return
	}
	result := c.trialCommand(command[0])
	if conn.SetWriteDeadline(time.Now().Add(2*time.Second)) == nil {
		_, _ = conn.Write([]byte{result})
	}
}

func (p *continuityPilot) shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	return p.setLocked(ctx, false)
}

// An omitted list uses the two R2 trial targets automatically.
// An explicitly empty list keeps the previous manual-only behavior.
// An administrator-supplied list replaces the defaults without widening it.
func continuityConfiguration(names []string) ([]string, bool) {
	if names == nil {
		return trialNames(), false
	}
	if len(names) == 0 {
		return trialNames(), true
	}
	return append([]string(nil), names...), false
}
