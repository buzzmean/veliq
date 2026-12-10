package windowsplatform

import "testing"

func TestGameGuardPresenceRequiresActiveEvidence(t *testing.T) {
	for _, name := range []string{"ggsvc", "acdrv"} {
		var s GameUDPGuardStatus
		observeGameAntiCheatService(&s, name, false)
		if s.GameGuardActive() {
			t.Fatal("stopped service considered active", name)
		}
		observeGameAntiCheatService(&s, name, true)
		if !s.GameGuardActive() || s.DriverAntiCheat != "GAMEGUARD" {
			t.Fatal(name, s)
		}
	}
	for _, name := range []string{"GGSVC.EXE", "GameGuard.exe", "GameMon.des", "GameMon64.des"} {
		var s GameUDPGuardStatus
		observeGameAntiCheatProcess(&s, name)
		if !s.GameGuardActive() {
			t.Fatal(name)
		}
	}
	for _, name := range []string{"cs2.exe", "notggsvc.exe", "ggsvc.exe.backup", "discord.exe"} {
		var s GameUDPGuardStatus
		observeGameAntiCheatProcess(&s, name)
		if s.GameGuardActive() {
			t.Fatal("false positive", name)
		}
	}
}
