package clientservice

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/originpolicy"
)

const continuityBegin = "# BEGIN VELIQ HTTPS CONTINUITY V1"
const continuityEnd = "# END VELIQ HTTPS CONTINUITY V1"

var errContinuityHosts = errors.New("continuity hosts conflict")

func continuityAddress(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{127, 0, 88, byte(i + 1)})
}

// Only exact, built-in protected names are accepted, including during crash
// cleanup when the original configuration may no longer be present.
func continuityBlock(names []string) ([]byte, error) {
	if len(names) == 0 {
		return nil, nil
	}
	if len(names) > 8 {
		return nil, errContinuityScope
	}
	var b strings.Builder
	seen := map[string]bool{}
	b.WriteString(continuityBegin + "\r\n")
	for i, name := range names {
		canonical, err := browserproxy.CanonicalHost(name)
		if err != nil || name != canonical || !browserproxy.ValidPublicDNSName(name) || !originpolicy.ForceRelay(name) || seen[name] {
			return nil, errContinuityScope
		}
		seen[name] = true
		b.WriteString(continuityAddress(i).String() + " " + name + "\r\n")
	}
	b.WriteString(continuityEnd + "\r\n")
	return []byte(b.String()), nil
}

// Only this manifest may retire an existing continuity block. Even a
// syntactically valid block can belong to another configuration.
func editContinuitySession(data []byte, expected, active []string) ([]byte, error) {
	clean, err := removeContinuitySession(data, expected)
	if err != nil || len(active) == 0 {
		return clean, err
	}
	return continuityHosts(clean, active)
}

// Only remove a byte-exact block that could have been generated above.
// Retain BOM, unrelated entries, comments and all original newlines.
func continuityHosts(data []byte, names []string) ([]byte, error) {
	block, err := continuityBlock(names)
	if err != nil {
		return nil, err
	}
	if len(block) == 0 && !bytes.Contains(data, []byte(continuityBegin)) && !bytes.Contains(data, []byte(continuityEnd)) {
		return data, nil
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errContinuityHosts
	}
	body := bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	var out bytes.Buffer
	out.Write(data[:len(data)-len(body)])
	out.Write(block)
	var owned []string
	start := -1
	found := false
	for pos := 0; pos < len(body); {
		n := bytes.IndexByte(body[pos:], '\n') + 1
		if n == 0 {
			n = len(body) - pos
		}
		line := body[pos : pos+n]
		text := strings.TrimSpace(string(line))
		switch text {
		case continuityBegin:
			if found {
				return nil, errContinuityHosts
			}
			found = true
			start = pos
		case continuityEnd:
			if start < 0 || len(owned) == 0 {
				return nil, errContinuityHosts
			}
			expected, e := continuityBlock(owned)
			if e != nil || !bytes.Equal(expected, body[start:pos+n]) {
				return nil, errContinuityHosts
			}
			start = -1
		default:
			if start >= 0 {
				fields := strings.Fields(text)
				if len(fields) != 2 || len(owned) >= 8 {
					return nil, errContinuityHosts
				}
				owned = append(owned, fields[1])
			} else {
				fields := strings.Fields(strings.SplitN(text, "#", 2)[0])
				for i := 1; i < len(fields); i++ {
					for j, name := range names {
						if strings.EqualFold(strings.TrimSuffix(fields[i], "."), name) || fields[0] == continuityAddress(j).String() {
							return nil, errContinuityHosts
						}
					}
				}
				out.Write(line)
			}
		}
		pos += n
	}
	if start >= 0 {
		return nil, errContinuityHosts
	}
	return out.Bytes(), nil
}

var errContinuityNoRelay = errors.New("continuity waiting for relay")

type continuityPilot struct {
	manual       bool
	closed       bool
	generation   uint64
	expiry       *time.Timer
	deadline     time.Time
	waitingRelay bool
	startFailed  bool
	mu           sync.Mutex
	names        []string
	start        func(context.Context, []string) (*continuitySession, error)
	publish      func([]string) error
	session      *continuitySession
	dirty        bool
	repair       *time.Timer
	repairDelay  time.Duration
}

// Even after the last listener has exited a temporary sharing violation
// can leave a stale mapping. Do not wait for another GUI action. A newer
// session supersedes any queued cleanup. Never edit a malformed block.
func (p *continuityPilot) scheduleLocked(ctx context.Context, attempt int) {
	if !p.dirty || p.session != nil || attempt >= 3 || ctx.Err() != nil {
		return
	}
	delay := p.repairDelay
	if delay <= 0 {
		delay = time.Second
	}
	var timer *time.Timer
	timer = time.AfterFunc(delay<<attempt, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.repair != timer {
			return
		}
		p.repair = nil
		if ctx.Err() != nil || p.session != nil || !p.dirty {
			return
		}
		err := p.publish(nil)
		p.dirty = err != nil
		if err != nil && !errors.Is(err, errContinuityHosts) {
			p.scheduleLocked(ctx, attempt+1)
		}
	})
	p.repair = timer
}

func (p *continuityPilot) stopLocked(ctx context.Context) error {
	if p.repair != nil {
		p.repair.Stop()
		p.repair = nil
	}
	var err error
	if p.dirty {
		err = p.publish(nil)
		p.dirty = err != nil
	}
	if p.session != nil {
		p.session.close()
		p.session = nil
	}
	if err != nil && !errors.Is(err, errContinuityHosts) {
		p.scheduleLocked(ctx, 0)
	}
	return err
}
func (p *continuityPilot) set(ctx context.Context, on bool) (result error) {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if on && p.manual {
		return nil
	}
	return p.setLocked(ctx, on)
}

// Called by the existing one-second maintenance loop. Only resume a requested
// start that had no relay. Never retry ownership, hosts or listener failures.
func (c *Controller) retryContinuityRelay() {
	p := c.continuity
	if p == nil || !p.mu.TryLock() {
		return
	}
	defer p.mu.Unlock()
	if !p.waitingRelay || p.session != nil || p.dirty || c.ctx.Err() != nil ||
		c.activation.stopAutomatic.Load() || !c.activationNetworkAllowed() {
		return
	}
	c.mu.Lock()
	enabled := c.enabled
	c.mu.Unlock()
	if !enabled {
		return
	}
	if err := p.setLocked(c.ctx, true); err != nil && !errors.Is(err, errContinuityNoRelay) {
		c.ObserveDiagnosticError("CONTINUITY_START", err)
	}
}

func (p *continuityPilot) setLocked(ctx context.Context, on bool) (result error) {
	p.waitingRelay = false
	if !on {
		p.cancelTrialLocked()
	}
	if on && p.manual && (p.expiry == nil || !time.Now().Before(p.deadline)) {
		return errContinuityScope
	}
	defer func() {
		p.startFailed = on && result != nil
		if p.startFailed && !p.waitingRelay {
			p.cancelTrialLocked()
		}
	}()
	if !on {
		return p.stopLocked(ctx)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.session != nil && p.session.ctx.Err() == nil {
		return nil
	}
	if err := p.stopLocked(ctx); err != nil {
		return err
	}
	if len(p.names) == 0 {
		return nil
	}
	if _, err := continuityBlock(p.names); err != nil {
		return err
	}
	s, err := p.start(ctx, p.names)
	if err != nil {
		p.waitingRelay = errors.Is(err, errContinuityNoRelay)
		return err
	}
	for i, host := range p.names {
		dst, e := s.destination(host, 443)
		if e != nil || dst != netip.AddrPortFrom(continuityAddress(i), 443) {
			s.close()
			return errContinuityScope
		}
	}
	p.session = s
	// The file may already have been replaced when flushing DNS fails.
	p.dirty = true
	if err = p.publish(p.names); err != nil {
		return errors.Join(err, p.stopLocked(ctx))
	}
	if err = s.ctx.Err(); err != nil {
		return errors.Join(err, p.stopLocked(ctx))
	}
	go func() {
		<-s.ctx.Done()
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.session == s {
			p.cancelTrialLocked()
			_ = p.stopLocked(ctx)
		}
	}()
	return nil
}

// An asynchronous cleanup belongs to one configuration. A valid block for
// another configuration may have been published while the file was locked.
func removeContinuitySession(data []byte, expected []string) ([]byte, error) {
	next, err := continuityHosts(data, nil)
	if err != nil || bytes.Equal(data, next) {
		return next, err
	}
	block, err := continuityBlock(expected)
	if err != nil || len(block) == 0 || !bytes.Contains(data, block) {
		return nil, errContinuityHosts
	}
	return next, nil
}
