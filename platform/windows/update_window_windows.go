//go:build windows

package windowsplatform

import (
	"encoding/binary"

	"golang.org/x/sys/windows"
)

// UserNetworkIdle проверяет также прямые звонки и игры за пределами перехвата.
// Проверка выполняется только перед установкой. Даже простаивающий пользовательский
// UDP-сокет или TCP-соединение откладывает обновление до следующей проверки.
func UserNetworkIdle() bool {
	owners := map[uint32]bool{}
	for _, family := range []uintptr{windows.AF_INET, windows.AF_INET6} {
		udp, err := queryUDPTable(family)
		if err != nil || !collectUpdateOwners(udp, family == windows.AF_INET6, false, owners) {
			return false
		}
		tcp, err := queryTCPOwnerTable(family)
		if err != nil || !collectUpdateOwners(tcp, family == windows.AF_INET6, true, owners) {
			return false
		}
	}
	for pid := range owners {
		var session uint32
		if windows.ProcessIdToSessionId(pid, &session) != nil || session != 0 {
			return false
		}
	}
	return true
}

func collectUpdateOwners(table []byte, ipv6, tcp bool, owners map[uint32]bool) bool {
	width, state := 12, 0
	if ipv6 {
		width = 28
	}
	if tcp {
		width = 24
		if ipv6 {
			width, state = 56, 48
		}
	}
	if len(table) < 4 {
		return false
	}
	rows := uint64(binary.LittleEndian.Uint32(table))
	if rows > uint64((len(table)-4)/width) {
		return false
	}
	for i := 0; i < int(rows); i++ {
		row := table[4+i*width : 4+(i+1)*width]
		if tcp {
			switch binary.LittleEndian.Uint32(row[state:]) {
			case 1, 2, 11, 12:
				continue // CLOSED, LISTEN, TIME_WAIT, DELETE_TCB
			}
		}
		pid := binary.LittleEndian.Uint32(row[width-4:])
		if pid == 0 {
			return false
		}
		owners[pid] = true
	}
	return true
}
