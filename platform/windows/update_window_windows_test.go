//go:build windows

package windowsplatform

import (
	"encoding/binary"
	"testing"
)

func TestSilentUpdaterSessionSockets(t *testing.T) {
	for _, spec := range []struct {
		width, offset int
		tcp, ipv6     bool
	}{{12, 0, false, false}, {28, 0, false, true}, {24, 0, true, false}, {56, 48, true, true}} {
		table := make([]byte, 4+spec.width)
		binary.LittleEndian.PutUint32(table, 1)
		row := table[4:]
		binary.LittleEndian.PutUint32(row[spec.offset:], 5)
		binary.LittleEndian.PutUint32(row[spec.width-4:], 42)
		owners := map[uint32]bool{}
		if !collectUpdateOwners(table, spec.ipv6, spec.tcp, owners) || !owners[42] {
			t.Fatal(spec)
		}
		if collectUpdateOwners(table[:len(table)-1], spec.ipv6, spec.tcp, owners) {
			t.Fatal("неполная таблица")
		}
		if spec.tcp {
			clear(owners)
			binary.LittleEndian.PutUint32(row[spec.offset:], 11)
			if !collectUpdateOwners(table, spec.ipv6, true, owners) || len(owners) > 0 {
				t.Fatal("TIME_WAIT")
			}
		}
	}
}
