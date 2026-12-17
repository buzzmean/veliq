// Package transport multiplexes flow handles over a persistent secure QUIC connection.
package transport

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/buzzmean/veliq/core/protocol"
	"github.com/buzzmean/veliq/core/telemetry"
	"github.com/quic-go/quic-go"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

var ErrClosed = errors.New("flow or session closed")
var ErrRelayRejected = errors.New("relay rejected flow")

type sessionEnd struct{ reason, pathFailure string }

type Client struct {
	pathQueries        chan struct{}
	peerIP             atomic.Pointer[netip.Addr]
	pathClock          time.Time
	pathReplyElapsed   atomic.Int64
	observesPath       bool
	handshakeMS        float64
	endReason          atomic.Pointer[sessionEnd]
	controlReplies     chan []byte
	controlSend        chan struct{}
	leaseChanged       chan struct{}
	conn               *quic.Conn
	localAddr          net.Addr
	relayAddr          net.Addr
	pathMu             sync.Mutex
	pathTransports     []*quic.Transport // Non-nil only for a migration-capable session.
	leaseMu            sync.Mutex
	renewalOnce        sync.Once
	lease              LeaseSnapshot
	next               atomic.Uint32
	packetSequence     atomic.Uint32
	reassembly         protocol.Reassembly
	mu                 sync.Mutex
	reportGameRecovery func(uint64)
	RecoveredPackets   atomic.Uint64
	flows              map[uint32]*UDPFlow
	done               chan struct{}
	drops              atomic.Uint64
	LocalDrops         telemetry.Counters
	onFailure          func(string)
}
type UDPFlow struct {
	voiceReports bool
	token        protocol.ResumeToken
	control      chan struct{}
	burst        *protocol.BurstSender
	receiver     protocol.FlowDelivery
	client       *Client
	id           uint32
	stream       *quic.Stream
	queue        chan []byte
	done         chan struct{}
	once         sync.Once
}

func Dial(ctx context.Context, addr string, t *tls.Config) (*Client, error) {
	start := time.Now()
	c, e := quic.DialAddr(ctx, addr, t, ClientQUICConfig())
	if e != nil {
		return nil, e
	}
	if !c.ConnectionState().SupportsDatagrams {
		c.CloseWithError(1, "datagrams required")
		return nil, errors.New("relay lacks QUIC DATAGRAM")
	}
	x := newClient(c, float64(time.Since(start))/float64(time.Millisecond))
	go x.receive()
	return x, nil
}

func newClient(conn *quic.Conn, handshakeMS float64) *Client {
	c := &Client{observesPath: protocol.FailoverNegotiated(conn.ConnectionState().TLS.NegotiatedProtocol), handshakeMS: handshakeMS, conn: conn, localAddr: conn.LocalAddr(), relayAddr: conn.RemoteAddr(), flows: make(map[uint32]*UDPFlow), done: make(chan struct{})}
	if c.observesPath {
		c.pathClock = time.Now()
	}
	if c.observesPath && c.resumeCapable() {
		c.pathQueries = make(chan struct{}, 1)
		go func() {
			for {
				select {
				case <-conn.Context().Done():
					return
				case <-c.pathQueries:
					_ = conn.SendDatagram([]byte{protocol.PathQuery})
				}
			}
		}()
	}
	return c
}

func (c *Client) Close() error          { return c.conn.CloseWithError(0, "shutdown") }
func (c *Client) Done() <-chan struct{} { return c.done }
func (c *Client) Dropped() uint64       { return c.drops.Load() }

// SetFailureHandler observes real relay I/O failures without retrying game packets.
func (c *Client) SetFailureHandler(handler func(string)) {
	c.mu.Lock()
	c.onFailure = handler
	c.mu.Unlock()
}
func (c *Client) reportFailure(reason string) {
	if end := c.SessionEndReason(); end == "authorization_lease_expired" || end == "device_revoked" {
		return
	}
	c.mu.Lock()
	handler := c.onFailure
	c.mu.Unlock()
	if handler != nil {
		handler(reason)
	}
}
func (c *Client) open(ctx context.Context, kind byte, dst netip.AddrPort) (*quic.Stream, uint32, error) {
	return c.openOptions(ctx, kind, dst, nil, nil, false)
}
func (c *Client) openOptions(ctx context.Context, kind byte, dst netip.AddrPort, burst *bool, token *protocol.ResumeToken, voice bool) (*quic.Stream, uint32, error) {
	id := c.next.Add(1)
	if id == 0 {
		c.Close()
		return nil, 0, errors.New("flow IDs exhausted")
	}
	s, e := c.conn.OpenStream()
	if e != nil {
		e = streamCapacity(e)
		return nil, 0, &OpenError{Reason: openIOReason(e, c.SessionEndReason()), Cause: e}
	}
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	s.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { s.CancelRead(1); s.CancelWrite(1) })
	defer stop()
	phase := "request_write"
	open := protocol.Open{Kind: kind, ID: id, Destination: dst}
	if voice && burst != nil {
		e = open.WriteVoiceOpen(s)
	} else {
		e = open.WriteGameOpen(s, burst != nil, token)
	}
	if e == nil {
		phase = "ack_read"
		var ack [1]byte
		_, e = io.ReadFull(s, ack[:])
		if e == nil && burst != nil && ack[0] == protocol.ProtectedAck {
			*burst = true
			ack[0] = 0
		}
		if e == nil && token != nil && ack[0] == 0 {
			_, e = io.ReadFull(s, token[:])
		}
		if e == nil && token != nil && ack[0] == protocol.ResumeDenied {
			e = errResumeDenied
		}
		if e == nil && ack[0] != 0 {
			cause := error(ErrRelayRejected)
			if ack[0] == 3 {
				cause = errors.Join(ErrCapacity, ErrRelayRejected)
			}
			e = &OpenError{Reason: protocol.OpenRejection(ack[0]), Cause: cause}
		}
	}
	if e != nil {
		// The caller's cancellation hook resets the stream. Preserve its budget
		// cause so a local deadline race is not mislabeled as a peer stream reset.
		if ctx.Err() != nil && !errors.Is(e, ErrRelayRejected) {
			e = errors.Join(ctx.Err(), e)
		}
		s.CancelRead(1)
		s.CancelWrite(1)
		reason := openIOReason(e, c.SessionEndReason())
		if phase == "request_write" && reason == "open_ack_timeout" {
			reason = "open_request_write_timeout"
		}
		return nil, 0, &OpenError{Reason: reason, Cause: fmt.Errorf("OPEN %s: %w", phase, e)}
	}
	s.SetDeadline(time.Time{})
	return s, id, nil
}
func (c *Client) OpenUDP(ctx context.Context, dst netip.AddrPort) (*UDPFlow, error) {
	return c.openUDP(ctx, dst, nil)
}
func (c *Client) openUDP(ctx context.Context, dst netip.AddrPort, allowed func() bool) (*UDPFlow, error) {
	return c.openGameUDP(ctx, dst, allowed, nil)
}
func (c *Client) openGameUDP(ctx context.Context, dst netip.AddrPort, allowed func() bool, token *protocol.ResumeToken) (*UDPFlow, error) {
	return c.openMediaUDP(ctx, dst, allowed, token, nil)
}
func (c *Client) openMediaUDP(ctx context.Context, dst netip.AddrPort, allowed func() bool, token *protocol.ResumeToken, voice *atomic.Uint64) (*UDPFlow, error) {
	var negotiated bool
	var option *bool
	if allowed != nil && allowed() && protocol.BurstNegotiated(c.conn.ConnectionState().TLS.NegotiatedProtocol) {
		option = &negotiated
	}
	s, id, e := c.openOptions(ctx, protocol.UDP, dst, option, token, voice != nil)
	if e != nil {
		if c.conn.Context().Err() != nil && !errors.Is(ctx.Err(), context.Canceled) && !telemetry.IsLocal(e) {
			if reason := c.SessionEndReason(); reason != "authorization_lease_expired" && reason != "device_revoked" {
				c.reportFailure(FailureReason(e))
			}
		}
		return nil, e
	}
	f := &UDPFlow{client: c, id: id, stream: s, queue: make(chan []byte, 32), done: make(chan struct{})}
	if token != nil {
		f.token = *token
	}
	if negotiated {
		f.receiver.Recovered = &c.RecoveredPackets
		f.control = make(chan struct{}, 1)
		sender := protocol.NewBurstSender
		if voice != nil {
			sender = protocol.NewVoiceBurstSender
			f.receiver.Recovered = voice
			f.voiceReports = true
		} else {
			f.receiver.ReportRecovered = c.reportGameRecovery
		}
		f.burst = sender(func() (uint64, uint64) { s := c.conn.ConnectionStats(); return s.PacketsLost, s.PacketsSent }, allowed, c.conn.SendDatagram)
	}
	c.mu.Lock()
	select {
	case <-c.done:
		c.mu.Unlock()
		s.CancelRead(1)
		s.CancelWrite(1)
		return nil, ErrClosed
	default:
	}
	c.flows[id] = f
	c.mu.Unlock()
	if negotiated {
		go func() {
			last := true
			for {
				next := allowed()
				if next != last {
					v := byte(0)
					if next {
						v = 1
					}
					_, err := s.Write([]byte{v})
					if err != nil {
						return
					}
					last = next
				}
				select {
				case <-f.done:
					return
				case <-f.control:
				}
			}
		}()
	}
	go func() {
		if f.voiceReports {
			var frame [8]byte
			var previous uint64
			for {
				if _, err := io.ReadFull(s, frame[:]); err != nil {
					break
				}
				total := binary.BigEndian.Uint64(frame[:])
				if total < previous {
					break
				}
				voice.Add(total - previous)
				previous = total
			}
			s.CancelRead(0)
			f.Close()
			return
		}
		var b [1]byte
		_, err := s.Read(b[:])
		if token != nil && errors.Is(err, net.ErrClosed) {
			<-c.conn.Context().Done()
		}
		f.Close()
	}()
	return f, nil
}
func (c *Client) OpenTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	s, _, e := c.open(ctx, protocol.TCP, dst)
	if e != nil {
		return nil, e
	}
	return &streamConn{Stream: s, local: c.localAddr, remote: c.relayAddr}, nil
}
func (c *Client) receive() {
	var candidate netip.Addr
	defer func() {
		if reason := c.SessionEndReason(); reason != "" {
			c.leaseMu.Lock()
			c.lease.State = reason
			c.leaseMu.Unlock()
		}
		close(c.done)
		c.mu.Lock()
		all := make([]*UDPFlow, 0, len(c.flows))
		for _, f := range c.flows {
			all = append(all, f)
		}
		c.mu.Unlock()
		for _, f := range all {
			f.Close()
		}
		c.closePathTransports()
	}()
	for {
		b, e := c.conn.ReceiveDatagram(context.Background())
		if e != nil {
			if c.resumeCapable() && errors.Is(e, net.ErrClosed) {
				<-c.conn.Context().Done()
			}
			if reason := AuthorizationEndReason(e); reason != "" {
				c.rememberEndReason(reason)
			} else {
				// The datagram reader can finish before context.Cause is
				// visible. Publish only a fixed category, never the error text.
				c.endReason.CompareAndSwap(nil, &sessionEnd{reason: "session_transport_closed", pathFailure: pathFailureCategory(e)})
			}
			return
		}
		if c.observesPath && len(b) > 0 && b[0] == protocol.PathAddress {
			if ip, ok := netip.AddrFromSlice(b[1:]); ok {
				ip = ip.Unmap()
				c.pathReplyElapsed.Store(int64(time.Since(c.pathClock)))
				if prev := c.peerIP.Load(); prev == nil || candidate == ip && *prev != ip {
					c.peerIP.Store(&ip)
				}
				candidate = ip
			}
			continue
		}
		if c.controlReplies != nil && len(b) > 0 && b[0] == protocol.LeaseAckDatagram {
			if _, err := protocol.ParseLeaseAckFrame(b); err == nil {
				select {
				case c.controlReplies <- b:
				default:
				}
			}
			continue
		}
		c.LocalDrops.Attempt(telemetry.Decode)
		c.LocalDrops.Attempt(telemetry.UnknownFlow)
		id, seq, dup, protected := protocol.ProtectedFrame(b)
		var p []byte
		if protected {
			p = b[protocol.BurstHeader:]
		} else {
			id, p, e = c.reassembly.Decode(b, time.Now())
		}
		if e != nil {
			c.drops.Add(1)
			c.LocalDrops.Drop(telemetry.Decode)
			continue
		}
		if p == nil {
			continue
		}
		c.mu.Lock()
		f := c.flows[id]
		c.mu.Unlock()
		if f == nil {
			c.drops.Add(1)
			c.LocalDrops.Drop(telemetry.UnknownFlow)
			continue
		}
		deliver := func() bool {
			if !c.LocalDrops.TryEnqueue(f.queue, p, telemetry.TransportQueue) {
				c.drops.Add(1)
				return false
			}
			return true
		}
		if protected {
			if f.burst != nil {
				f.receiver.Deliver(seq, dup, deliver)
			}
		} else {
			deliver()
		}
	}
}
func (f *UDPFlow) Send(p []byte) error {
	select {
	case <-f.done:
		return ErrClosed
	case <-f.client.done:
		return ErrClosed
	default:
	}
	if f.burst != nil {
		if handled, err := f.burst.Try(f.id, p); handled {
			return err
		}
	}
	parts, e := protocol.EncodeDatagrams(f.id, f.client.packetSequence.Add(1), p)
	if e != nil {
		return &telemetry.LocalError{Category: telemetry.CaptureProcessing, Cause: e}
	}
	f.client.LocalDrops.Attempt(telemetry.SocketSend)
	var err error
	for _, b := range parts {
		if err = f.client.conn.SendDatagram(b); err != nil {
			break
		}
	}
	if err != nil {
		f.client.LocalDrops.Drop(telemetry.SocketSend)
		var tooLarge *quic.DatagramTooLargeError
		if errors.As(err, &tooLarge) {
			return &telemetry.LocalError{Category: telemetry.SocketSend, Cause: err}
		}
		f.client.reportFailure("transport_send_failed")
	}
	return err
}
func (f *UDPFlow) Receive(ctx context.Context) ([]byte, error) {
	select {
	case <-f.done:
		return nil, ErrClosed
	case <-f.client.done:
		return nil, ErrClosed
	default:
	}
	select {
	case b := <-f.queue:
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-f.done:
		return nil, ErrClosed
	case <-f.client.done:
		return nil, ErrClosed
	}
}
func (f *UDPFlow) Close() error {
	f.once.Do(func() {
		if f.burst != nil {
			f.burst.Close()
			f.receiver.Close()
		}
		close(f.done)
		f.client.mu.Lock()
		delete(f.client.flows, f.id)
		f.client.mu.Unlock()
		if f.voiceReports {
			f.stream.SetReadDeadline(time.Now().Add(time.Second))
		} else {
			f.stream.CancelRead(0)
		}
		f.stream.Close()
	})
	return nil
}

type streamConn struct {
	*quic.Stream
	local, remote net.Addr
}

// The tunneled stream retains its logical endpoints across a QUIC path change.
func (s *streamConn) LocalAddr() net.Addr  { return s.local }
func (s *streamConn) RemoteAddr() net.Addr { return s.remote }
func (s *streamConn) Close() error         { s.CancelRead(0); return s.Stream.Close() }
func (s *streamConn) CloseWrite() error    { return s.Stream.Close() }

// FlowID/StreamID identify the established mapping; renewal never changes them.
func (f *UDPFlow) FlowID() uint32     { return f.id }
func (f *UDPFlow) StreamID() int64    { return int64(f.stream.StreamID()) }
func (c *streamConn) StreamID() int64 { return int64(c.Stream.StreamID()) }
