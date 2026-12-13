package windowsplatform

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
)

func TestShutdownInventory(t *testing.T) {
	for mask := 0; mask < 256; mask++ {
		var current CaptureStatus
		current.LastStop = ShutdownInventory{Sequence: 1, UDPTracked: 7}
		var want [3]int
		for i := 0; i < 8; i += 2 {
			x, y := (mask>>i)&1, (mask>>(i+1))&1
			want[x+y]++
			current.LastStop.countTCP(x == 1, y == 1)
		}
		prev := current
		data, err := json.Marshal(current)
		if err != nil {
			t.Fatal(err)
		}
		var again CaptureStatus
		if err = json.Unmarshal(data, &again); err != nil {
			t.Fatal(err)
		}
		a := again.LastStop
		if a != prev.LastStop || a.TCPTracked != 4 || a.UDPTracked != 7 || a.Sequence != 1 || [3]int{a.TCPNoLegs, a.TCPOneLeg, a.TCPBothLegs} != want {
			t.Fatal(mask)
		}
		current.LastStop = ShutdownInventory{Sequence: 2}
		if prev.LastStop.TCPTracked != 4 || current.LastStop.TCPTracked != 0 {
			t.Fatal("snapshot lifetime")
		}
	}
}

func TestStopInventoryRoleIsolation(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var inv ShutdownInventory
	for _, name := range []string{"ChatGPT.exe", "CODEX.EXE", "Discord.exe", "firefox.exe", "other-private.exe"} {
		e := &tcpEntry{identity: ProcessIdentity{Path: "C:/private/" + name}, local: a, upstream: b}
		inv.countEntry(e)
		e.local = nil
		inv.countEntry(e)
	}
	if inv.BothByRole != (StopRoles{1, 1, 1, 1, 1}) || inv.TCPBothLegs != 5 || inv.TCPOneLeg != 5 {
		t.Fatal(inv)
	}
	data, err := json.Marshal(inv)
	if err != nil || strings.Contains(string(data), "private") {
		t.Fatal(err)
	}
}
