//go:build windows

package windowsplatform

import (
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/gameudp"
	"github.com/buzzmean/veliq/core/routing"
)

func TestAntiCheatBypassExistingNativeFlows(t *testing.T) {
	b, _ := captureFixture(t)
	b.dll = &divertDLL{}
	b.tcp = &tcpRedirect{b: b, state: newTCPState(8)}
	game := ProcessIdentity{Path: "game.exe", PID: 10, CreationTime: 1}
	voice := ProcessIdentity{Path: "discord.exe", PID: 11, CreationTime: 2}
	local := Decision{Route: routing.Route{Kind: routing.DirectPlusRoute}}
	tcp := b.tcp.state.add(Tuple{Protocol: "tcp"}, game, local, "direct", time.Now())
	other := b.tcp.state.add(Tuple{Protocol: "browser"}, voice, local, "direct", time.Now())
	udp := Tuple{Protocol: "udp"}
	old := &captureFlow{identity: game, game: &gameudp.Flow{}, decision: Decision{CS2Auto: true}, done: make(chan struct{})}
	b.flows[udp] = old
	b.BypassNativeFlows(func(id ProcessIdentity) bool { return id == game })
	if tcp.decision.Route.Local() || !other.decision.Route.Local() || !old.retired || b.flows[udp] != nil || b.dll == nil {
		t.Fatal("изоляция нативных потоков")
	}
}
