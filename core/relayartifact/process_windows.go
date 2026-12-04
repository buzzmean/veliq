package relayartifact

import (
	"encoding/binary"
	"golang.org/x/sys/windows"
	"net/netip"
	"strconv"
	"unsafe"
)

var queryImage = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryFullProcessImageNameW")

func processImage(pid uint32) (string, string, error) {
	h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if e != nil {
		return "", "", ErrProof
	}
	defer windows.CloseHandle(h)
	var birth, exit, k, u windows.Filetime
	if windows.GetProcessTimes(h, &birth, &exit, &k, &u) != nil || exit.HighDateTime != 0 || exit.LowDateTime != 0 {
		return "", "", ErrProof
	}
	b := make([]uint16, 32768)
	n := uint32(len(b))
	ok, _, _ := queryImage.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)))
	if ok == 0 {
		return "", "", ErrProof
	}
	return windows.UTF16ToString(b[:n]), strconv.FormatUint(uint64(birth.HighDateTime)<<32|uint64(birth.LowDateTime), 10), nil
}

var udpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedUdpTable")

func processOwnsEndpoint(pid uint32, address string) bool {
	want, ok := ownedAddress(address)
	if !ok {
		return false
	}
	owners := map[uint32]bool{}
	for _, family := range []uintptr{2, 23} {
		var size uint32
		result, _, _ := udpTable.Call(0, uintptr(unsafe.Pointer(&size)), 1, family, 1, 0)
		if family == 23 && uint32(result) == uint32(windows.ERROR_NOT_SUPPORTED) {
			continue
		}
		if uint32(result) != uint32(windows.ERROR_INSUFFICIENT_BUFFER) || size < 4 || size > 8*1024*1024 {
			return false
		}
		b := make([]byte, size)
		result, _, _ = udpTable.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 1, family, 1, 0)
		if result != 0 {
			return false
		}
		width, port := 12, 4
		if family == 23 {
			width, port = 28, 20
		}
		n := int(binary.LittleEndian.Uint32(b))
		if n > (len(b)-4)/width {
			return false
		}
		for i := 0; i < n; i++ {
			r := b[4+i*width : 4+(i+1)*width]
			var a netip.Addr
			if family == 2 {
				a = netip.AddrFrom4([4]byte(r[:4]))
			} else {
				a = netip.AddrFrom16([16]byte(r[:16])).Unmap()
			}
			if binary.BigEndian.Uint16(r[port:port+2]) == want.Port() && (a.IsUnspecified() || a == want.Addr()) {
				owners[binary.LittleEndian.Uint32(r[port+4:port+8])] = true
			}
		}
	}
	return len(owners) == 1 && owners[pid]
}
