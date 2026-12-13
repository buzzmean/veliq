package browserproxy

import (
	"net"
	"time"
)

// Per-listener totals for ordinary HTTP CONNECT, independent of record eviction.
// A local refusal is counted before writing; delivery to the client is unknown.
// The proxy cannot read a WebSocket response inside the encrypted tunnel.
type ConnectCounts struct {
	Forbidden       uint64                    `json:"local_403_attempts"`
	LastForbiddenMS int64                     `json:"last_local_403_ms,omitempty"`
	Established     map[string]ConnectSuccess `json:"connect_200_by_role,omitempty"`
}
type ConnectSuccess struct {
	Written uint64 `json:"written"`
	Bound   uint64 `json:"relay_bound"`
	LastMS  int64  `json:"last_ms"`
}

func (s *Server) forbid(c net.Conn, connect bool) {
	if connect {
		s.mu.Lock()
		s.connect.Forbidden++
		s.connect.LastForbiddenMS = time.Now().UnixMilli()
		s.mu.Unlock()
	}
	writeError(c, 403)
}

func (v *ConnectCounts) established(role string, bound bool) {
	switch role {
	case "chat", "codex", "voice", "browser", "other":
	default:
		role = "unknown"
	}
	if v.Established == nil {
		v.Established = make(map[string]ConnectSuccess)
	}
	r := v.Established[role]
	r.Written++
	if bound {
		r.Bound++
	}
	r.LastMS = time.Now().UnixMilli()
	v.Established[role] = r
}
