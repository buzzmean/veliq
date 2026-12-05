package clientservice

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"sort"
	"strings"
)

// Читаем только публичное поле id существующей привязки, не создавая ключи.
func installedDeviceID(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() >= 64*1024 {
		return ""
	}
	var identity struct {
		ID string `json:"id"`
	}
	if json.NewDecoder(io.LimitReader(file, 64*1024)).Decode(&identity) != nil {
		return ""
	}
	return identity.ID
}

func installedSpreadSeed(path string) (uint64, bool) {
	hostname, _ := os.Hostname()
	adapters, _ := net.Interfaces()
	return clubSpreadSeed(installedDeviceID(path), hostname, adapters)
}

func clubSpreadSeed(deviceID, hostname string, adapters []net.Interface) (uint64, bool) {
	// Не учитываем состояние Up, IP и порядок интерфейсов. Предпочитаем
	// аппаратные MAC локально назначенным адресам виртуальных адаптеров.
	var universal, local []string
	for _, adapter := range adapters {
		addr := adapter.HardwareAddr
		if adapter.Flags&net.FlagLoopback != 0 || len(addr) != 6 || addr[0]&1 != 0 || addr.String() == "00:00:00:00:00:00" {
			continue
		}
		if addr[0]&2 == 0 {
			universal = append(universal, addr.String())
		} else {
			local = append(local, addr.String())
		}
	}
	macs := universal
	if len(macs) == 0 {
		macs = local
	}
	sort.Strings(macs)
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	if deviceID == "" && (len(macs) == 0 || hostname == "") {
		return 0, false
	}
	// В образ мог попасть одинаковый id. Привязываем выбор также к хосту.
	data, _ := json.Marshal([]any{"veliq-club-spread-v1", deviceID, hostname, macs})
	digest := sha256.Sum256(data)
	return binary.BigEndian.Uint64(digest[:8]), true
}

// SetConfirmedWANOffline принимает только подтверждённое общее состояние WAN.
// Ошибки отдельных HTTPS-проб, игровых серверов и инспекции сюда не поступают.
func (c *Controller) SetConfirmedWANOffline(offline bool) {
	if a := c.gameAuto; a != nil {
		a.offline.Store(offline)
		if offline {
			a.mu.Lock()
			clear(a.rows)
			a.mu.Unlock()
		}
	}
	if f := c.failover; f != nil {
		f.offline.Store(offline)
	}
	if c.Engine != nil && c.Engine.GameQoS != nil {
		c.Engine.GameQoS.Hold(offline)
	}
	if c.Selector != nil && c.Selector.Passive != nil {
		c.Selector.Passive.Hold(offline)
	}
	if c.games.ping != nil {
		c.games.ping.Hold(offline)
	}
	if c.autopilot != nil {
		c.autopilot.setOffline(offline)
	}
	if c.clubDampingV1 || c.autopilot != nil {
		c.browser.directTimeouts.SetOfflineHold(offline)
	}
}
