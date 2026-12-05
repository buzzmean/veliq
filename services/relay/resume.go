package relay

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/buzzmean/veliq/core/protocol"
)

// Реестр принадлежит одному процессу релея. Ключ поиска не раскрывает секрет токена.
type udpRegistry struct {
	mu            sync.Mutex
	entries       map[[32]byte]*udpAssociation
	parked, limit int
	grace         time.Duration
	readers       sync.WaitGroup
}
type udpBinding struct {
	x  *session
	f  *flow
	id uint32
}
type udpAssociation struct {
	socket *net.UDPConn
	device string
	key    [32]byte
	dst    netip.AddrPort
	token  protocol.ResumeToken
	// Владелец меняется под mu; чтение сокета всегда выполняет одна горутина.
	mu       sync.Mutex
	owner    udpBinding
	until    time.Time
	timer    *time.Timer
	registry *udpRegistry
}

func newRegistry(grace time.Duration, limit int) *udpRegistry {
	return &udpRegistry{entries: make(map[[32]byte]*udpAssociation), grace: grace, limit: limit}
}
func (r *udpRegistry) find(t protocol.ResumeToken) *udpAssociation {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.entries[sha256.Sum256(t[:])]
}

// Текущий поток допускает передачу по токену и до QUIC idle timeout старого NAT.
func (r *udpRegistry) bind(a *udpAssociation, conn *net.UDPConn, b udpBinding, dst netip.AddrPort, t protocol.ResumeToken) (protocol.ResumeToken, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fresh := a == nil
	if fresh {
		a = &udpAssociation{socket: conn, registry: r, device: b.x.deviceID, key: sha256.Sum256(b.x.peerKey), dst: dst}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !fresh {
		if r.entries[sha256.Sum256(t[:])] != a || subtle.ConstantTimeCompare(t[:], a.token[:]) != 1 || a.device != b.x.deviceID || a.key != sha256.Sum256(b.x.peerKey) || a.dst != dst || a.owner.x == b.x || !a.until.IsZero() && !time.Now().Before(a.until) {
			return protocol.ResumeToken{}, false
		}
		delete(r.entries, sha256.Sum256(t[:]))
		if a.timer != nil {
			a.timer.Stop()
			a.timer = nil
			r.parked--
		}
		if old := a.owner.f; old != nil {
			old.stream.CancelRead(0)
		}
	}
	var next protocol.ResumeToken
	rand.Read(next[:])
	a.token = next
	a.owner = b
	a.until = time.Time{}
	b.f.association = a
	r.entries[sha256.Sum256(next[:])] = a
	if fresh {
		r.readers.Add(1)
		go a.read()
	}
	return next, true
}

// Очередь принадлежит привязке. Забитая очередь старого QUIC не задерживает чтение
// сокета игры и смену владельца. В PARKED нет очереди для входящих пакетов.
type gameReply struct {
	data [protocol.MaxPayload + 1]byte
	n    int
}

func (x *session) sendReplies(id uint32, f *flow) {
	for {
		select {
		case <-f.stopReplies:
			return
		default:
		}
		select {
		case <-f.stopReplies:
			return
		case reply := <-f.replies:
			x.forwardUDP(id, f, reply.data[:reply.n])
		}
	}
}
func (a *udpAssociation) read() {
	defer a.registry.readers.Done()
	var reply gameReply
	for {
		n, err := a.socket.Read(reply.data[:])
		a.mu.Lock()
		b := a.owner
		if err == nil && b.f != nil {
			reply.n = n
			select {
			case b.f.replies <- reply:
			default:
				b.x.server.Metrics.Drops.Add(1)
			}
		}
		a.mu.Unlock()
		if err != nil {
			a.readFailed()
			return
		}
	}
}

// Ошибка чтения делает сокет непригодным и для повторной привязки.
func (a *udpAssociation) readFailed() {
	r := a.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	key := sha256.Sum256(a.token[:])
	if r.entries[key] != a {
		return
	}
	delete(r.entries, key)
	if a.timer != nil {
		a.timer.Stop()
		r.parked--
	}
	if a.owner.f != nil {
		a.owner.f.stream.CancelRead(0)
	}
	a.owner = udpBinding{}
	a.socket.Close()
}
func (a *udpAssociation) detach(f *flow, park bool) {
	r := a.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.owner.f != f {
		return
	}
	a.owner = udpBinding{}
	if park && r.parked < r.limit {
		r.parked++
		a.until = time.Now().Add(r.grace)
		key := sha256.Sum256(a.token[:])
		a.timer = time.AfterFunc(r.grace, func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.entries[key] == a {
				delete(r.entries, key)
				r.parked--
				a.socket.Close()
			}
		})
		return
	}
	delete(r.entries, sha256.Sum256(a.token[:]))
	a.socket.Close()
}

// Вызывается после завершения всех QUIC-сессий; новые привязки уже невозможны.
func (r *udpRegistry) close() {
	r.mu.Lock()
	for key, a := range r.entries {
		if a.timer != nil {
			a.timer.Stop()
		}
		delete(r.entries, key)
		a.socket.Close()
	}
	r.parked = 0
	r.mu.Unlock()
	r.readers.Wait()
}
