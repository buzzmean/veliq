package clientservice

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/gameudp"
	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestClubDampingDeviceSeed(t *testing.T) {
	a := net.Interface{HardwareAddr: net.HardwareAddr{0x10, 0, 0, 0, 0, 1}}
	b := net.Interface{HardwareAddr: net.HardwareAddr{0x10, 0, 0, 0, 0, 2}}
	seed := func(id, host string, adapters ...net.Interface) uint64 {
		t.Helper()
		value, ok := clubSpreadSeed(id, host, adapters)
		if !ok {
			t.Fatal("нет seed для тестового устройства")
		}
		return value
	}
	base := seed("id-a", "PC-A", a, b)
	if base != seed("id-a", "pc-a", b, a) || base == seed("id-b", "PC-A", a, b) ||
		base == seed("id-a", "PC-B", a, b) || seed("clone", "same", a) == seed("clone", "same", b) ||
		seed("", "PC-A", a) == seed("", "PC-B", a) {
		t.Fatal("нарушена стабильность или различимость устройств")
	}
	if _, ok := clubSpreadSeed("", "", nil); ok {
		t.Fatal("универсальный seed для неизвестного устройства")
	}
	path := filepath.Join(t.TempDir(), "identity.json")
	if err := os.WriteFile(path, []byte(`{"id":"device-01","seed":"ignored"}`), 0600); err != nil {
		t.Fatal(err)
	}
	first, ok := installedSpreadSeed(path)
	restart, again := installedSpreadSeed(path)
	if !ok || !again || first != restart || installedDeviceID(path) != "device-01" {
		t.Fatal("смена привязки при повторной инициализации")
	}
}

func TestClubDampingNetworkAndWANHold(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		c := NewForManifest(context.Background(), Manifest{ClubDampingV1: enabled})
		defer c.Close()
		var observation wp.NetworkContext
		c.networkInspector = func(context.Context, []netip.Addr) wp.NetworkContext { return observation }
		refresh := func(network, issue string) {
			observation = wp.NetworkContext{Fingerprint: network, Error: issue, ObservedAt: time.Now()}
			c.refreshNetworkContext(context.Background())
		}
		refresh("rtk", "")
		cur := profilesResult{network: "rtk"}
		q := browserproxy.Request{Host: "one.example", Port: 443}
		p := browserproxy.Plan{Policy: flowpolicy.Result{Action: flowpolicy.Direct}, Destination: netip.MustParseAddrPort("192.0.2.1:443")}
		now := time.Now()
		cache := c.browser.directTimeouts
		c.observeDirectOpen(cur, q, p, context.DeadlineExceeded, now)
		key := c.directTimeoutKey(cur, q, p)
		other := key
		other.Host = "two.example"
		cache.RecordTimeout(other, now)
		if !cache.AddressFailed(key, now) || !cache.AddressFailed(other, now) {
			t.Fatal("сбой сайта ошибочно включил общий hold")
		}
		refresh("", "inspection timeout")
		if !cache.AddressFailed(key, now) {
			t.Fatal("неполное наблюдение очистило кэш")
		}
		refresh("mts", "")
		if cache.AddressFailed(key, now) == enabled {
			t.Fatal("неверная инвалидация при смене сети", enabled)
		}
		key.Network = "mts"
		c.SetConfirmedWANOffline(true)
		cache.RecordStall(key, now)
		if cache.AddressFailed(key, now) == enabled {
			t.Fatal("неверное состояние hold", enabled)
		}
		c.SetConfirmedWANOffline(false)
		cache.RecordTimeout(key, now)
		if !cache.AddressFailed(key, now) {
			t.Fatal("не возобновился учёт отказов")
		}
	}
}

func TestClubDampingRollback128To16(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "profiles.json")
	now := time.Now().UTC().Truncate(time.Second)
	// Длинный допустимый путь проверяет также чтение файла больше 64 КиБ.
	app := "C:/Games/" + strings.Repeat("games/", 85) + "cs2.exe"
	network := strings.Repeat("a", 64)
	enabled := NewForManifest(context.Background(), Manifest{ClubDampingV1: true})
	if err := enabled.SetCustomPath(path); err != nil {
		t.Fatal(err)
	}
	engine := enabled.newGameLadder(app)
	engine.Configure(app, true)
	var rows []gameudp.Learning
	for i := 0; i < 128; i++ {
		rows = append(rows, gameudp.Learning{Application: app, Network: network, Endpoint: fmt.Sprintf("18.157.46.1:%d", 7000+i), Stage: gameudp.Direct, Confirmed: true, Expires: now.Add(time.Hour + time.Duration(i)*time.Second)})
	}
	if err := engine.Restore(rows, now); err != nil {
		t.Fatal(err)
	}
	enabled.games.items["test"] = &gameEntry{ProfileID: "test", Path: app, Enabled: true, Engine: engine}
	if err := enabled.saveGamesLocked(); err != nil {
		t.Fatal(err)
	}
	enabled.Close()
	raw, err := os.ReadFile(filepath.Join(root, "game-udp.json"))
	var disk gameDisk
	if err != nil || len(raw) <= 65536 || json.Unmarshal(raw, &disk) != nil || len(disk.Games) != 1 || len(disk.Games[0].Learning) != 128 {
		t.Fatal("сохранён неполный снимок", len(raw), err)
	}
	for _, keep := range []int{128, 16} {
		c := NewForManifest(context.Background(), Manifest{ClubDampingV1: keep == 128})
		defer c.Close()
		if err := c.SetCustomPath(path); err != nil || c.games.error != "" {
			t.Fatal("ошибка восстановления", err, c.games.error)
		}
		got := c.games.items["test"].Engine.Snapshot().Learning
		if len(got) != keep {
			t.Fatal("неверное число восстановленных записей", keep, len(got))
		}
		for _, row := range got {
			if row.Expires.Before(rows[128-keep].Expires) {
				t.Fatal("вытеснена более свежая запись")
			}
		}
	}
}
