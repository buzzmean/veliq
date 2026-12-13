package clientconfig

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLegacyActivationManifestDefaultsAreSharedAndSideEffectFree(t *testing.T) {
	root := t.TempDir()
	input := Manifest{StateDirectory: filepath.Join(root, "state"), TokenFile: filepath.Join(root, "ipc.token"), DeviceIdentityFile: filepath.Join(root, "identity.json"), ControlPlaneURL: "https://192.0.2.10:8443", OwnerSID: "test-owner"}
	path := filepath.Join(root, "service.json")
	raw, _ := json.Marshal(input)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.ProbeTokenFile != filepath.Join(root, "probe.token") || got.ProbeTarget != "192.0.2.10:40000" {
		t.Fatal("missing runtime echo defaults")
	}
	if !reflect.DeepEqual(Normalize(got), got) || got.OwnerSID != input.OwnerSID {
		t.Fatal("non-idempotent or identity changed")
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(raw) {
		t.Fatal("manifest modified")
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 1 {
		t.Fatal("normalization created runtime files")
	}
}
func TestExplicitProbeSettingsAndUnconfiguredManifestArePreserved(t *testing.T) {
	m := Manifest{ProbeTokenFile: "explicit-probe", ProbeTarget: "192.0.2.20:40001", TCPProbeTarget: "192.0.2.30:40002", ControlPlaneURL: "https://192.0.2.10:8443"}
	if !reflect.DeepEqual(m, Normalize(m)) {
		t.Fatal("explicit probe settings changed")
	}
	if !reflect.DeepEqual(Manifest{}, Normalize(Manifest{})) {
		t.Fatal("empty manifest got invented credentials")
	}
	for _, u := range []string{"https://192.0.2.10:8443", "https://[2001:db8::1]:8443"} {
		if Normalize(Manifest{ControlPlaneURL: u}).ProbeTarget == "" {
			t.Fatal("CP host default absent")
		}
	}
}
func TestManifestReadRejectsUnknownAndRelativePaths(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "service.json")
	for _, raw := range []string{`{"token_file":"relative","state_directory":"relative"}`, `{"unexpected_secret":true}`} {
		os.WriteFile(path, []byte(raw), 0600)
		if _, err := Load(path); err == nil {
			t.Fatal("invalid manifest accepted")
		}
	}
}

func TestSmartTelemetryManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "service.json")
	m := Manifest{SmartTelemetryV1: false, StateDirectory: dir, TokenFile: filepath.Join(dir, "token")}
	load := func() (Manifest, error) {
		t.Helper()
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	if loaded, err := load(); err != nil || loaded.SmartTelemetryV1 {
		t.Fatal(loaded.SmartTelemetryV1, err)
	}
	m.SmartTelemetryV1, m.SmartCPUPercent, m.SmartCPUSeconds, m.SmartRAMMiB = true, 8, 90, 200
	if loaded, err := load(); err != nil || loaded.SmartCPUPercent != 8 || loaded.SmartCPUSeconds != 90 || loaded.SmartRAMMiB != 200 {
		t.Fatal(loaded, err)
	}
	m.SmartCPUPercent = 101
	if _, err := load(); err == nil {
		t.Fatal("принят порог CPU выше 100%")
	}
}

func TestReleaseDefaultsAndIndividualKillSwitches(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "service.json")
	fields := map[string]any{"token_file": filepath.Join(dir, "token"), "state_directory": dir}
	load := func() map[string]any {
		t.Helper()
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		m, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		raw, err = json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		var stored map[string]any
		if err = json.Unmarshal(raw, &stored); err != nil {
			t.Fatal(err)
		}
		return stored
	}
	keys := []string{
		"enable_smart_telemetry_v1",
		"enable_silent_auto_updater_v1",
		"enable_universal_game_autopilot_v1",
		"enable_anticheat_safe_mode_v1",
		"enable_relay_udp_session_resumption_v1",
		"enable_instant_failover_v1",
		"enable_local_game_qos_v1",
		"enable_adaptive_anti_packet_loss_v1",
		"enable_voice_anti_roboting_v1",
		"enable_relay_throughput_jitter_scoring_v1",
		"enable_game_ping_optimizer_v1",
		"enable_universal_browser_autopilot_v1",
	}
	defaults := load()
	for _, key := range keys {
		if defaults[key] != true {
			t.Fatal(key, defaults[key])
		}
		fields[key] = false
		stored := load()
		for _, other := range keys {
			if stored[other] != (other != key) {
				t.Fatal(key, other, stored[other])
			}
		}
		delete(fields, key)
	}
	for old, current := range map[string]string{
		"enable_browser_autopilot_v1":      "enable_universal_browser_autopilot_v1",
		"enable_relay_quality_scoring_v1":  "enable_relay_throughput_jitter_scoring_v1",
		"enable_udp_session_resumption_v1": "enable_relay_udp_session_resumption_v1",
	} {
		fields[old] = false
		fields[current] = true
		if load()[current] != false {
			t.Fatal(old)
		}
		fields[old] = true
		fields[current] = false
		if load()[current] != false {
			t.Fatal(current)
		}
		delete(fields, old)
		delete(fields, current)
	}
}

func TestContinuityManualOverrideRoundTrip(t *testing.T) {
	for _, names := range [][]string{nil, {}, {"discord.com"}} {
		data, err := json.Marshal(Manifest{ContinuityHTTPSNames: names})
		if err != nil {
			t.Fatal(err)
		}
		var got Manifest
		if err := json.Unmarshal(data, &got); err != nil || !reflect.DeepEqual(got.ContinuityHTTPSNames, names) {
			t.Fatal("continuity selection changed during round trip", err)
		}
	}
}
