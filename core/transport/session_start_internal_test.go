package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestSessionStartKindDoesNotChangeRetryPolicy(t *testing.T) {
	const private = "private data"
	for _, tc := range []struct {
		cause   error
		kind    string
		network bool
	}{
		{context.DeadlineExceeded, "deadline", true},
		{context.Canceled, "cancelled", false},
		{&net.DNSError{Name: private}, "dns", true},
		{&net.OpError{Op: private, Err: errors.New(private)}, "socket", false},
		{&quic.HandshakeTimeoutError{}, "handshake_timeout", true},
		{&quic.IdleTimeoutError{}, "idle_timeout", true},
		{&quic.TransportError{ErrorCode: 0x100, ErrorMessage: private}, "tls_alert", false},
		{&quic.TransportError{ErrorCode: 0x200, ErrorMessage: private}, "quic_transport", false},
		{&quic.ApplicationError{ErrorMessage: private}, "application_close", false},
		{&quic.StreamError{}, "stream_reset", false},
		{&quic.StatelessResetError{}, "stateless_reset", false},
		{net.ErrClosed, "closed", false},
		{errors.New(private), "other", false},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			_, err := dialWithTicket(context.Background(), "", &tls.Config{}, nil, func(context.Context, *tls.Config) (*quic.Conn, error) {
				return nil, tc.cause
			})
			if !errors.Is(err, tc.cause) || err.Error() != tc.cause.Error() || TicketNetworkFailure(err) != tc.network {
				t.Fatal("retry classification or original error changed")
			}
			var events creationTelemetry
			now := time.Now()
			events.begin(now, "initial_bootstrap")
			events.finish(now, now, "initial_bootstrap", nil, &OpenError{"session_auth_or_dial_failed", err})
			e := events.snapshot(now).Recent[0]
			data, marshalErr := json.Marshal(e)
			if marshalErr != nil || e.FailureStage != "quic_dial" || e.FailureKind != tc.kind || bytes.Contains(data, []byte(private)) {
				t.Fatalf("unexpected details: %s", data)
			}
		})
	}
}

func TestSessionStartDetailsOmitted(t *testing.T) {
	now := time.Now()
	var events creationTelemetry
	for _, err := range []error{&OpenError{"ticket_request_failed", context.DeadlineExceeded}, &sessionStartError{255, errors.New("unknown")}, nil} {
		events.begin(now, "initial_bootstrap")
		events.finish(now, now, "initial_bootstrap", &Client{}, err)
	}
	data, err := json.Marshal(events.snapshot(now))
	if err != nil || bytes.Contains(data, []byte("failure_stage")) || bytes.Contains(data, []byte("failure_kind")) {
		t.Fatal("unrelated attempts must not publish session details")
	}
}
