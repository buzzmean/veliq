package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"

	"github.com/quic-go/quic-go"
)

// The outer OpenError and TicketNetworkFailure still own retry policy. This
// wrapper only records which operation failed after a ticket was obtained.
type sessionStartError struct {
	stage sessionStartStage
	cause error
}

func (e *sessionStartError) Error() string { return e.cause.Error() }
func (e *sessionStartError) Unwrap() error { return e.cause }

type sessionStartStage uint8

const (
	startResolve sessionStartStage = iota
	startBind
	startQUIC
	startDatagrams
	startStream
	startWrite
	startRead
	startRejected
	startInvalidLease
)

// Never serialize errors, peer-supplied strings, addresses, or ticket bytes.
// A successful dial followed by an unreadable reply is not a rejection.
func sessionStartDetails(err error) (string, string) {
	var failure *sessionStartError
	if !errors.As(err, &failure) || failure == nil {
		return "", ""
	}
	switch failure.stage {
	case startResolve:
		return "resolve", sessionStartKind(failure.cause)
	case startBind:
		return "udp_bind", sessionStartKind(failure.cause)
	case startQUIC:
		return "quic_dial", sessionStartKind(failure.cause)
	case startDatagrams:
		return "quic_datagrams", "unsupported"
	case startStream:
		return "auth_stream", sessionStartKind(failure.cause)
	case startWrite:
		return "ticket_write", sessionStartKind(failure.cause)
	case startRead:
		return "ticket_ack", sessionStartKind(failure.cause)
	case startRejected:
		return "ticket_ack", "rejected"
	case startInvalidLease:
		return "ticket_ack", "invalid_lease"
	default:
		return "", ""
	}
}

func sessionStartKind(err error) string {
	var cert *tls.CertificateVerificationError
	var dns *net.DNSError
	var handshake *quic.HandshakeTimeoutError
	var idle *quic.IdleTimeoutError
	var reset *quic.StatelessResetError
	var application *quic.ApplicationError
	var stream *quic.StreamError
	var transport *quic.TransportError
	var timeout net.Error
	var op *net.OpError
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.As(err, &cert):
		return "certificate"
	case errors.As(err, &dns):
		return "dns"
	case errors.As(err, &handshake):
		return "handshake_timeout"
	case errors.As(err, &idle):
		return "idle_timeout"
	case errors.As(err, &reset):
		return "stateless_reset"
	case errors.As(err, &application):
		return "application_close"
	case errors.As(err, &stream):
		return "stream_reset"
	case errors.As(err, &transport):
		// RFC 9000 section 20.1. A generic TLS alert does not itself
		// establish that the server certificate was invalid.
		if transport.ErrorCode >= 0x100 && transport.ErrorCode <= 0x1ff {
			return "tls_alert"
		}
		return "quic_transport"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &op):
		return "socket"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "short_read"
	case errors.Is(err, net.ErrClosed):
		return "closed"
	default:
		return "other"
	}
}
