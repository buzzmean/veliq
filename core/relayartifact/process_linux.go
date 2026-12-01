package relayartifact

import (
	"encoding/hex"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

func processImage(pid uint32) (string, string, error) {
	root := "/proc/" + strconv.FormatUint(uint64(pid), 10)
	b, e := os.ReadFile(root + "/stat")
	if e != nil {
		return "", "", ErrProof
	}
	end := strings.LastIndex(string(b), ") ")
	if end < 0 {
		return "", "", ErrProof
	}
	fields := strings.Fields(string(b)[end+2:])
	if len(fields) < 20 || fields[0] == "Z" || fields[0] == "X" {
		return "", "", ErrProof
	}
	return root + "/exe", fields[19], nil
}

func processOwnsEndpoint(pid uint32, address string) bool {
	want, ok := ownedAddress(address)
	if !ok {
		return false
	}
	root := "/proc/" + strconv.FormatUint(uint64(pid), 10)
	entries, e := os.ReadDir(root + "/fd")
	if e != nil {
		return false
	}
	inodes := map[string]bool{}
	for _, fd := range entries {
		v, e := os.Readlink(root + "/fd/" + fd.Name())
		if e == nil && strings.HasPrefix(v, "socket:[") && strings.HasSuffix(v, "]") {
			inodes[v[8:len(v)-1]] = true
		}
	}
	for _, name := range []string{"udp", "udp6"} {
		b, e := os.ReadFile(root + "/net/" + name)
		if e != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) < 10 || !inodes[fields[9]] {
				continue
			}
			parts := strings.Split(fields[1], ":")
			if len(parts) != 2 {
				continue
			}
			port, e := strconv.ParseUint(parts[1], 16, 16)
			if e != nil || uint16(port) != want.Port() {
				continue
			}
			raw, e := hex.DecodeString(parts[0])
			if e != nil || (len(raw) != 4 && len(raw) != 16) {
				continue
			}
			for i := 0; i < len(raw); i += 4 {
				raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
			}
			var addr netip.Addr
			if len(raw) == 4 {
				addr = netip.AddrFrom4([4]byte(raw))
			} else {
				addr = netip.AddrFrom16([16]byte(raw)).Unmap()
			}
			if addr.IsUnspecified() || addr == want.Addr() {
				return true
			}
		}
	}
	return false
}
