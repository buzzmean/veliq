package clientservice

import (
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"
)

func trialFixture(t *testing.T) (*Controller, *continuityPilot) {
	c, _, _ := safeFixture(t, true)
	p := continuityPilotFixture(trialNames(), func([]string) error { return nil })
	p.manual = true
	c.continuity = p
	return c, p
}

func TestTrialCommands(t *testing.T) {
	c, p := trialFixture(t)
	original := []byte("# untouched\r\n")
	file := bytes.Clone(original)
	edits := 0
	p.publish = func(names []string) error {
		edits++
		next, err := continuityHosts(file, names)
		if err == nil {
			file = next
		}
		return err
	}
	send := func(cmd byte) byte {
		a, b := net.Pipe()
		defer a.Close()
		go c.serveTrialCommand(b)
		if _, err := a.Write([]byte{cmd}); err != nil {
			t.Fatal(err)
		}
		var result [1]byte
		if _, err := a.Read(result[:]); err != nil {
			t.Fatal(err)
		}
		return result[0]
	}
	if p.set(c.ctx, true) != nil || edits != 0 || send('?') != 0 {
		t.Fatal("unexpected startup")
	}
	if send('+') != 1 || edits != 1 || !bytes.Contains(file, []byte("api.openai.com")) {
		t.Fatal("not published")
	}
	before := p.evidence()
	if before.TrialUntil == 0 || before.State != "PUBLISH_SUCCEEDED" || send('+') != 1 || edits != 1 || p.evidence().TrialUntil != before.TrialUntil {
		t.Fatal("duplicate")
	}
	old := p.generation
	if send('-') != 1 || send('-') != 1 || !bytes.Equal(file, original) || edits != 2 {
		t.Fatal("cleanup")
	}
	if send('+') != 1 {
		t.Fatal("restart")
	}
	p.expireTrial(c.ctx, old)
	if p.evidence().State != "PUBLISH_SUCCEEDED" {
		t.Fatal("old timer")
	}
	if p.set(c.ctx, false) != nil || p.set(c.ctx, true) != nil || edits != 4 || !bytes.Equal(file, original) {
		t.Fatal("disable")
	}
	if p.shutdown(c.ctx) != nil || send('+') != 0 {
		t.Fatal("late start")
	}
}

func TestTrialTimeout(t *testing.T) {
	for _, wait := range []bool{false, true} {
		c, p := trialFixture(t)
		if wait {
			p.start = func(context.Context, []string) (*continuitySession, error) { return nil, errContinuityNoRelay }
		}
		if err := c.setTrial(true, 50*time.Millisecond); err != nil {
			t.Fatal(err)
		}
		limit := time.Now().Add(2 * time.Second)
		for p.evidence().State != "INACTIVE" {
			if time.Now().After(limit) {
				t.Fatal("expiry")
			}
			time.Sleep(time.Millisecond)
		}
		c.retryContinuityRelay()
		if p.evidence().State != "INACTIVE" {
			t.Fatal("late relay rearmed expired trial")
		}
	}
}

func TestTrialRefusal(t *testing.T) {
	for _, reason := range []string{"configured", "disabled", "expired", "emergency", "conflict", "too-long"} {
		t.Run(reason, func(t *testing.T) {
			c, p := trialFixture(t)
			duration := trialDuration
			switch reason {
			case "configured":
				p.manual = false
			case "disabled":
				c.enabled = false
			case "expired":
				c.subscription.suspended.Store(true)
			case "emergency":
				c.emergencyStopped.Store(true)
			case "conflict":
				p.publish = func(names []string) error {
					if names != nil {
						return errors.New("conflict")
					}
					return nil
				}
			case "too-long":
				duration += time.Second
			}
			if c.setTrial(true, duration) == nil || p.evidence().TrialUntil != 0 || p.session != nil {
				t.Fatal("unsafe start")
			}
		})
	}
}

func TestContinuityConfigurationLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config []string
		manual bool
		want   []string
	}{
		{"default", nil, false, trialNames()},
		{"explicit-empty", []string{}, true, trialNames()},
		{"configured", []string{"discord.com"}, false, []string{"discord.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			names, manual := continuityConfiguration(tc.config)
			if manual != tc.manual || !slices.Equal(names, tc.want) {
				t.Fatal(names, manual)
			}
			if len(tc.config) > 0 {
				tc.config[0] = "changed.invalid"
			}
			c, b, _ := safeFixture(t, true)
			c.settings.Automatic = false
			var edits int
			p := continuityPilotFixture(names, func(active []string) error {
				edits++
				if active != nil && !slices.Equal(active, tc.want) {
					t.Fatal(active)
				}
				return nil
			})
			p.manual = manual
			c.continuity = p
			if _, err := c.handleOptimize(c.ctx, []byte(`{"enabled":true}`)); err != nil {
				t.Fatal(err)
			}
			c.antiCheat.observe(c, time.Now(), []string{"bootstrapper.exe"}, nil)
			waitAntiCheatStop(t, c.antiCheat)
			if b.ready.Load() || p.evidence().TrialUntil != 0 || (!manual && (p.evidence().State != "PUBLISH_SUCCEEDED" || edits != 1)) || (manual && edits != 0) {
				t.Fatal(edits, p.evidence())
			}
			if _, err := c.handleOptimize(c.ctx, []byte(`{"enabled":false}`)); err != nil {
				t.Fatal(err)
			}
			if (!manual && edits != 2) || (manual && edits != 0) {
				t.Fatal(edits)
			}
		})
	}
}
