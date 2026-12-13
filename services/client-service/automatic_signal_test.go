package clientservice

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/buzzmean/veliq/core/browserproxy"
)

func TestSignalFromObservedOpenError(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{&net.OpError{Op: "dial", Err: &net.DNSError{Name: "private.example"}}, "DNS_ERROR"},
		{browserproxy.ErrOriginDNS, "DNS_ERROR"},
		{&tls.CertificateVerificationError{Err: fmt.Errorf("private")}, "CERTIFICATE_ERROR"},
		{tls.RecordHeaderError{Msg: "private"}, "TLS_HEADER_ERROR"},
		{&net.OpError{Op: "dial", Err: fmt.Errorf("private")}, "DIAL_ERROR"},
		{context.Canceled, "CANCELED"},
		{fmt.Errorf("private DNS TLS 403"), "OPEN_FAILED"},
	} {
		c, conn, _ := evidenceConnection(t)
		c.browser.applications.opened(conn.record, browserproxy.Plan{}, fmt.Errorf("private: %w", tc.err))
		got := evidenceRow(t, c)
		raw, _ := json.Marshal(got.Evidence)
		if got.Evidence.Signal != tc.want || strings.Contains(string(raw), "private") || got.Evidence.Cause != "UNKNOWN" {
			t.Fatal(tc.want, string(raw))
		}
	}
}

func TestGeminiExchangeCannotProveCompletedAnswer(t *testing.T) {
	for _, tc := range []struct {
		active        bool
		rx            uint64
		outcome, want string
	}{
		{true, 0, "IO_TIMEOUT", "AWAITING_BYTES"},
		{false, 0, "PEER_EOF", "CLOSED_NO_REPLY"},
		{true, 64, "", "EXCHANGE_ONLY"},
		{false, 64, "IO_ERROR", "IO_ERROR_AFTER_EXCHANGE"},
		{false, 0, "IO_ERROR", "IO_ERROR"},
	} {
		r := nativeBrowserRecord{Domain: "gemini.google.com", Sent: 32, Received: tc.rx, Active: tc.active, LastIO: &connectionIO{Outcome: tc.outcome}}
		e := snapshotConnectionEvidence(r).Evidence
		if e.Signal != tc.want || e.Application != "NOT_VERIFIED" || e.Cause != "UNKNOWN" {
			t.Fatal(e)
		}
	}
}
