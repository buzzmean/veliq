package clientservice

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/gameudp"
	"github.com/buzzmean/veliq/core/optimizer"
	"github.com/buzzmean/veliq/core/profiles"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestPC04CombinedManifestAndOff(t *testing.T) {
	for _, tc := range []struct {
		name         string
		set, enabled bool
	}{{"поля отсутствуют", false, false}, {"оба выключены", true, false}, {"оба включены", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			idFile := filepath.Join(dir, "identity.json")
			if err := os.WriteFile(idFile, []byte(`{"id":"pc04-fixture"}`), 0600); err != nil {
				t.Fatal(err)
			}
			fields := map[string]any{"device_identity_file": idFile, "token_file": filepath.Join(dir, "ipc.token"), "state_directory": dir}
			// Этот тест изолирует два ранних пилотных режима.
			off, err := json.Marshal(Manifest{})
			if err != nil {
				t.Fatal(err)
			}
			var defaults map[string]any
			if err = json.Unmarshal(off, &defaults); err != nil {
				t.Fatal(err)
			}
			for key := range defaults {
				if strings.HasPrefix(key, "enable_") {
					fields[key] = false
				}
			}
			if tc.set {
				fields["enable_adaptive_split_v1"] = tc.enabled
				fields["enable_club_damping_v1"] = tc.enabled
			}
			raw, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "service.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			m, err := LoadManifest(path)
			if err != nil {
				t.Fatal(err)
			}
			c := NewForManifest(context.Background(), m)
			defer c.Close()
			b := &hotBackendFixture{id: wp.ProcessIdentity{PID: 7, CreationTime: 1, Path: "C:/Games/cs2.exe"}, tuple: policyTuple("tcp", 443)}
			c.Backend = b
			if _, err = c.Handle(context.Background(), "optimize", []byte(`{"enabled":true}`)); err != nil || !b.ready {
				t.Fatal("ON", err)
			}
			now := time.Now()
			network := strings.Repeat("a", 64)
			c.network.Store(&wp.NetworkContext{Fingerprint: network, ObservedAt: now, ConflictsObservedAt: now})
			q := browserproxy.Request{Owner: browserproxy.Owner{Exe: "C:/Browser/chrome.exe", Profile: "chrome"}, Host: "media.sndcdn.com", Port: 443, Secure: true, Ingress: "PAC_CONNECT"}
			plan := browserproxy.Plan{Destination: netip.MustParseAddrPort("192.0.2.18:443"), Enabled: true}
			cur := profilesResult{enabled: true, network: network, profile: profiles.Profile{ID: "chrome", Mode: profiles.Auto}}
			_, engine := c.youtubeEngine(cur, q, plan, adaptiveSplit)
			if (engine != nil) != tc.enabled {
				t.Fatal("неверная доступность стратегии")
			}
			q.Host = "web.telegram.org"
			if _, outside := c.youtubeEngine(cur, q, plan, adaptiveSplit); outside != nil {
				t.Fatal("адаптивная стратегия вышла за область пилота")
			}

			for i := 0; i < 9; i++ {
				at := now.Add(time.Duration(i) * 5 * time.Second)
				for _, sample := range []struct {
					id   string
					rtt  time.Duration
					load float64
				}{{optimizer.Direct, 95, 0}, {"busy", 20, .9}, {"free-a", 35, .1}, {"free-b", 36, .1}} {
					c.Selector.Observe(optimizer.RouteMeasurement{RouteID: sample.id, RTT: sample.rtt * time.Millisecond, Load: sample.load, Stability: 1, Available: true, ObservedAt: at, Samples: 100})
				}
				selected := c.Selector.Select(at).Primary
				if i == 8 && ((!tc.enabled && selected != "busy") || (tc.enabled && selected != "free-a" && selected != "free-b")) {
					t.Fatal("распределение релеев", selected)
				}
			}
			cache := c.browser.directTimeouts
			for i := 0; i < 8; i++ {
				cache.RecordOriginStall(flowpolicy.DirectTimeoutKey{Network: network, Application: "chrome", Host: fmt.Sprintf("s%d.example", i), Port: 443}, now)
			}
			stats := cache.Stats()
			if len(stats.Top) != 8 {
				t.Fatal("неполный снимок тайм-аутов", len(stats.Top))
			}
			varied := false
			for _, row := range stats.Top {
				ttl := row.NextProbe.Sub(now)
				if ttl < flowpolicy.DirectTimeoutTTL*4/5 || ttl > flowpolicy.DirectTimeoutTTL*6/5 {
					t.Fatal("TTL вне диапазона", ttl)
				}
				varied = varied || ttl != flowpolicy.DirectTimeoutTTL
			}
			if varied != tc.enabled {
				t.Fatal("неверный режим джиттера")
			}
			key := flowpolicy.DirectTimeoutKey{Network: network, Application: "chrome", Host: "wan.example", Port: 443, Address: "192.0.2.3"}
			c.SetConfirmedWANOffline(true)
			cache.RecordTimeout(key, now)
			if cache.AddressFailed(key, now) == tc.enabled {
				t.Fatal("неверное состояние OfflineHold")
			}
			c.SetConfirmedWANOffline(false)
			app := "C:/Games/cs2.exe"
			game := c.newGameLadder(app)
			game.Configure(app, true)
			rows := make([]gameudp.Learning, 17)
			for i := range rows {
				rows[i] = gameudp.Learning{Application: app, Network: network, Endpoint: fmt.Sprintf("18.157.46.1:%d", 7000+i), Stage: gameudp.Direct, Confirmed: true, Expires: now.Add(time.Hour)}
			}
			if err := game.Restore(rows, now); (err == nil) != tc.enabled {
				t.Fatal("неверный предел обучения", err)
			}
			if tc.enabled && len(game.Snapshot().Learning) != len(rows) {
				t.Fatal("утрачены эндпоинты")
			}
			if _, err = c.Handle(context.Background(), "optimize", []byte(`{"enabled":false}`)); err != nil {
				t.Fatal(err)
			}
			if b.ready || c.Measurements.Active.Load() || !c.Classify(b.id, b.tuple).Route.Direct() {
				t.Fatal("OFF оставил сетевую обработку")
			}
			if _, err = c.Handle(context.Background(), "status", []byte("{}")); err != nil {
				t.Fatal("IPC после OFF", err)
			}
		})
	}
}
