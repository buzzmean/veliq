package clientservice

import (
	"context"
	"encoding/json"
	"errors"
	wp "github.com/buzzmean/veliq/platform/windows"
	"testing"
	"time"
)

func TestGameGuardStopsOwnCaptureAndGatesNewPlans(t *testing.T) {
	for _, trigger := range []string{"ggsvc.exe", "gameguard-scm", "GameMon64.des"} {
		t.Run(trigger, func(t *testing.T) {
			c, backend, unloads := safeFixture(t, true)
			c.antiCheat.observe(c, time.Now(), []string{trigger}, nil)
			waitAntiCheatStop(t, c.antiCheat)
			s := c.antiCheat.view.Load()
			if !s.GameGuard || !s.Unloaded || !s.Suspended || backend.ready.Load() || unloads.Load() != 1 {
				t.Fatal(s)
			}
			for _, name := range []string{`C:\Games\cs2.exe`, `C:\GameGuard\ggsvc.exe`} {
				d := c.Classify(wp.ProcessIdentity{PID: 7, CreationTime: 1, Path: name}, policyTuple("udp", 27015))
				if d.Policy.Source != "gameguard_compatibility" || !d.Route.Direct() || d.GameUDP != nil || d.Local != nil || d.Deferred || d.Block {
					t.Fatal(d)
				}
			}
			for _, name := range []string{"discord.exe", "chrome.exe", "notcs2.exe"} {
				if _, ok := c.gameGuardDecision(wp.ProcessIdentity{Path: name}); ok {
					t.Fatal("unrelated proxy policy overridden", name)
				}
			}
			if err := c.startCapture(c.Classify, false); err == nil {
				t.Fatal("capture restarted during GameGuard")
			}
		})
	}
}

func TestGameGuardUnloadFailureNeverClaimsNoCapture(t *testing.T) {
	c, _, _ := safeFixture(t, true)
	c.antiCheat.unload = func(context.Context) error { return errors.New("fixture") }
	c.antiCheat.observe(c, time.Now(), []string{"ggsvc.exe"}, nil)
	waitAntiCheatStop(t, c.antiCheat)
	s := c.antiCheat.view.Load()
	if !s.GameGuard || s.Unloaded || s.Error != "DRIVER_STOP_UNCONFIRMED" {
		t.Fatal(s)
	}
}

func TestGameGuardBlocksGameUDPEnableAndPublishesProfileStatus(t *testing.T) {
	c, id, p := cs2GameFixture(t)
	c.antiCheat = newAntiCheat(Manifest{AntiCheatSafeModeV1: true})
	c.antiCheat.publish(AntiCheatStatus{Active: true, GameGuard: true, Suspended: true, Unloaded: true})
	c.Backend.(*gameGuardFixture).guard.GameGuardServiceRunning = true
	_, err := c.handleGameUDP(context.Background(), "gameudp.set", json.RawMessage(`{"profile_id":"cs2","enabled":true}`))
	if err == nil || err.Error() != gameGuardCompatibilityReason {
		t.Fatal(err)
	}
	if gameAntiCheatReason(id.Path, c.gameGuard()) != gameGuardCompatibilityReason {
		t.Fatal("missing gate")
	}
	c.updateGamesGate()
	found := false
	for _, s := range c.gameStatus().Profiles {
		if s.ProfileID == p.ID {
			found = true
			if !s.GameGuardCompatibility || s.Ready || s.State != "COMPATIBILITY_DIRECT" {
				t.Fatal(s)
			}
		}
	}
	if !found {
		t.Fatal("missing profile")
	}
	if gameAntiCheatReason(`C:\Games\TslGame.exe`, c.gameGuard()) != "" {
		t.Fatal("unrelated game inherited specific reason")
	}
}
