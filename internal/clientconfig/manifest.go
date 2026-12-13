// Package clientconfig holds the installed wire manifest and its side-effect-free
// runtime defaults. Service and owner tools must not maintain divergent copies.
package clientconfig

import (
	"errors"
	"github.com/buzzmean/veliq/core/security"
	windowsplatform "github.com/buzzmean/veliq/platform/windows"
	"net"
	"net/url"
	"os"
	"path/filepath"
)

type Manifest struct {
	SmartTelemetryV1         bool                        `json:"enable_smart_telemetry_v1"`
	SmartCPUPercent          float64                     `json:"smart_telemetry_cpu_percent,omitempty"`
	SmartCPUSeconds          int                         `json:"smart_telemetry_cpu_seconds,omitempty"`
	SmartRAMMiB              int                         `json:"smart_telemetry_ram_mib,omitempty"`
	SilentAutoUpdaterV1      bool                        `json:"enable_silent_auto_updater_v1"`
	SilentUpdateReleaseURL   string                      `json:"silent_update_release_url,omitempty"`
	UniversalGameAutopilotV1 bool                        `json:"enable_universal_game_autopilot_v1"`
	GameAutopilotMaxRTTMS    int                         `json:"game_autopilot_max_rtt_ms,omitempty"`
	GameAutopilotMaxLoss     *float64                    `json:"game_autopilot_max_loss,omitempty"`
	AntiCheatSafeModeV1      bool                        `json:"enable_anticheat_safe_mode_v1"`
	ContinuityHTTPSNames     []string                    `json:"continuity_https_names,omitempty"`
	AntiCheatUnloadProcesses []string                    `json:"anticheat_unload_processes,omitempty"`
	AntiCheatStrictProcesses []string                    `json:"anticheat_strict_processes,omitempty"`
	UDPSessionResumptionV1   bool                        `json:"enable_relay_udp_session_resumption_v1"`
	InstantFailoverV1        bool                        `json:"enable_instant_failover_v1"`
	InstantFailoverSilenceMS int                         `json:"instant_failover_silence_ms,omitempty"`
	LocalGameQoSV1           bool                        `json:"enable_local_game_qos_v1"`
	LocalGameQoSMbps         int                         `json:"local_game_qos_bulk_mbps,omitempty"`
	AdaptiveAntiPacketLossV1 bool                        `json:"enable_adaptive_anti_packet_loss_v1"`
	VoiceAntiRobotingV1      bool                        `json:"enable_voice_anti_roboting_v1"`
	RelayQualityScoringV1    bool                        `json:"enable_relay_throughput_jitter_scoring_v1"`
	GamePingRegions          map[string]string           `json:"game_ping_regions,omitempty"`
	GamePingOptimizerV1      bool                        `json:"enable_game_ping_optimizer_v1"`
	BrowserAutopilotV1       bool                        `json:"enable_universal_browser_autopilot_v1"`
	AdaptiveSplitV1          bool                        `json:"enable_adaptive_split_v1,omitempty"`
	ClubDampingV1            bool                        `json:"enable_club_damping_v1,omitempty"`
	ClubImage                bool                        `json:"club_image,omitempty"`
	ClubBrowserPaths         []string                    `json:"club_browser_paths,omitempty"`
	ActivationCodeFile       string                      `json:"activation_code_file,omitempty"`
	ActivationCAFingerprint  string                      `json:"activation_ca_sha256,omitempty"`
	ProbeTokenFile           string                      `json:"probe_token_file,omitempty"`
	ControlPlaneCAFile       string                      `json:"control_plane_ca_file,omitempty"`
	OwnerSID                 string                      `json:"owner_sid"`
	TokenFile                string                      `json:"token_file"`
	StateDirectory           string                      `json:"state_directory"`
	ControlPlaneURL          string                      `json:"control_plane_url"`
	ControlPlaneFallbackAddr string                      `json:"control_plane_fallback_addr,omitempty"`
	TrustFile                string                      `json:"trust_file"`
	DeviceIdentityFile       string                      `json:"device_identity_file"`
	DeviceCertificate        string                      `json:"device_certificate"`
	CAFile                   string                      `json:"ca_file"`
	ProbeTarget              string                      `json:"probe_target"`
	TCPProbeTarget           string                      `json:"tcp_probe_target"`
	Driver                   windowsplatform.DriverFiles `json:"driver"`
}

func Normalize(m Manifest) Manifest {
	if m.ProbeTokenFile == "" && m.DeviceIdentityFile != "" {
		m.ProbeTokenFile = filepath.Join(filepath.Dir(m.DeviceIdentityFile), "probe.token")
	}
	// Legacy activation manifests omitted echo settings. Keep an explicit target;
	// otherwise use the same control-plane host's authenticated echo service.
	if m.ProbeTarget == "" {
		if u, err := url.Parse(m.ControlPlaneURL); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" && u.User == nil {
			m.ProbeTarget = net.JoinHostPort(u.Hostname(), "40000")
		}
	}
	return m
}
func Load(path string) (Manifest, error) {
	var m Manifest
	raw, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	// Сначала устанавливаем релизные значения, затем применяем явные поля файла.
	m = Manifest{
		SmartTelemetryV1:         true,
		SilentAutoUpdaterV1:      true,
		UniversalGameAutopilotV1: true,
		AntiCheatSafeModeV1:      true,
		UDPSessionResumptionV1:   true,
		InstantFailoverV1:        true,
		LocalGameQoSV1:           true,
		AdaptiveAntiPacketLossV1: true,
		VoiceAntiRobotingV1:      true,
		RelayQualityScoringV1:    true,
		GamePingOptimizerV1:      true,
		BrowserAutopilotV1:       true,
	}
	input := struct {
		*Manifest
		BrowserLegacy *bool `json:"enable_browser_autopilot_v1"`
		QualityLegacy *bool `json:"enable_relay_quality_scoring_v1"`
		ResumeLegacy  *bool `json:"enable_udp_session_resumption_v1"`
	}{Manifest: &m}
	if err = security.Parse(raw, &input); err != nil {
		return m, err
	}
	// При наличии двух вариантов имени явное отключение имеет приоритет.
	if input.BrowserLegacy != nil {
		m.BrowserAutopilotV1 = m.BrowserAutopilotV1 && *input.BrowserLegacy
	}
	if input.QualityLegacy != nil {
		m.RelayQualityScoringV1 = m.RelayQualityScoringV1 && *input.QualityLegacy
	}
	if input.ResumeLegacy != nil {
		m.UDPSessionResumptionV1 = m.UDPSessionResumptionV1 && *input.ResumeLegacy
	}
	if !filepath.IsAbs(m.TokenFile) || !filepath.IsAbs(m.StateDirectory) {
		return m, errors.New("absolute token and state paths required")
	}
	if m.SmartTelemetryV1 && (m.SmartCPUPercent < 0 || m.SmartCPUPercent > 100 || m.SmartCPUSeconds < 0 || m.SmartCPUSeconds > 86400 || m.SmartRAMMiB < 0 || m.SmartRAMMiB > 1<<20) {
		return m, errors.New("недопустимый порог ресурсного мониторинга")
	}
	if m.SilentAutoUpdaterV1 && m.SilentUpdateReleaseURL != "" {
		source, err := url.Parse(m.SilentUpdateReleaseURL)
		if err != nil || source.Scheme != "https" || source.Hostname() == "" || source.User != nil || source.Fragment != "" {
			return m, errors.New("требуется HTTPS URL метаданных релиза")
		}
	}
	if m.UniversalGameAutopilotV1 && (m.GameAutopilotMaxRTTMS < 0 || m.GameAutopilotMaxRTTMS > 60000 || m.GameAutopilotMaxLoss != nil && (*m.GameAutopilotMaxLoss < 0 || *m.GameAutopilotMaxLoss > 1)) {
		return m, errors.New("недопустимые пороги качества игрового релея")
	}
	return Normalize(m), nil
}
