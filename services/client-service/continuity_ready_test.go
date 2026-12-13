package clientservice

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestContinuityLateRelayDuringPause(t *testing.T) {
	for _, host := range []string{"chatgpt.com", "api.openai.com", "discord.com"} {
		t.Run(host, func(t *testing.T) {
			c, b, _ := safeFixture(t, true)
			c.settings.Automatic = false
			ready := false
			published := 0
			p := continuityPilotFixture([]string{host}, func(names []string) error {
				if names != nil {
					published++
				} else {
					published--
				}
				return nil
			})
			c.continuity = p
			start := p.start
			p.start = func(ctx context.Context, names []string) (*continuitySession, error) {
				if !ready {
					return nil, errContinuityNoRelay
				}
				return start(ctx, names)
			}
			if _, err := c.handleOptimize(c.ctx, []byte(`{"enabled":true}`)); err != nil {
				t.Fatal(err)
			}
			if published != 0 {
				t.Fatal("published before relay")
			}
			c.antiCheat.observe(c, time.Now(), []string{"bootstrapper.exe"}, nil)
			waitAntiCheatStop(t, c.antiCheat)
			ready = true
			c.RetrySilentBrowserPolicies()
			c.RetrySilentBrowserPolicies()
			if published != 1 || b.ready.Load() {
				t.Fatal("missing independent channel during capture pause", published)
			}
			if _, err := c.handleOptimize(c.ctx, []byte(`{"enabled":false}`)); err != nil || published != 0 {
				t.Fatal("cleanup", err)
			}
			c.RetrySilentBrowserPolicies()
			if published != 0 {
				t.Fatal("reappeared after disable")
			}
		})
	}
}
func TestContinuityLateRelayGuards(t *testing.T) {
	for _, kind := range []string{"off", "activation", "other-error", "shutdown", "emergency"} {
		t.Run(kind, func(t *testing.T) {
			c, _, _ := safeFixture(t, true)
			calls := 0
			p := continuityPilotFixture([]string{"chatgpt.com"}, func([]string) error { t.Fatal("unexpected publish"); return nil })
			c.continuity = p
			p.start = func(context.Context, []string) (*continuitySession, error) {
				calls++
				if kind == "other-error" {
					return nil, errors.New("bind failed")
				}
				return nil, errContinuityNoRelay
			}
			if p.set(c.ctx, true) == nil {
				t.Fatal("expected start failure")
			}
			switch kind {
			case "off":
				_ = p.set(c.ctx, false)
			case "activation":
				c.activation.networkBlocked.Store(true)
			case "shutdown":
				c.activation.stopAutomatic.Store(true)
			case "emergency":
				c.emergencyStopped.Store(true)
			}
			c.RetrySilentBrowserPolicies()
			if calls != 1 {
				t.Fatal("unexpected retry", calls)
			}
		})
	}
}
