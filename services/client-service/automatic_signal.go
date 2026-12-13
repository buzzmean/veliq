package clientservice

import (
	"context"
	"crypto/tls"
	"errors"
	"net"

	"github.com/buzzmean/veliq/core/browserproxy"
)

// Classify the original error before it is collapsed into a transport code.
// Never store exception text, URLs, certificates or request data.
func observedOpenStage(err error) string {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var header tls.RecordHeaderError
	var dial *net.OpError
	switch {
	case errors.Is(err, context.Canceled):
		return "CANCELED"
	case errors.As(err, &dns), errors.Is(err, browserproxy.ErrOriginDNS):
		return "DNS_ERROR"
	case errors.As(err, &cert):
		return "CERTIFICATE_ERROR"
	case errors.As(err, &header):
		return "TLS_HEADER_ERROR"
	case errors.As(err, &dial) && dial.Op == "dial":
		return "DIAL_ERROR"
	}
	return ""
}

// Snapshot only. These observations cannot award success or select a route.
func observedSignal(r nativeBrowserRecord, e *connectionEvidence) string {
	if r.openStage != "" {
		return r.openStage
	}
	switch e.Failure {
	case "TLS_ALERT", "FIRST_FLIGHT_TIMEOUT", "RETRY_NOT_SAFE":
		return e.Failure
	case "CONNECTION_FAILURE":
		return "OPEN_FAILED"
	case "IO_ERROR":
		if r.Received > 0 && r.Sent > 0 {
			return "IO_ERROR_AFTER_EXCHANGE"
		}
		return "IO_ERROR"
	}
	if e.Connection == "PLANNING" {
		return ""
	}
	if r.Sent > 0 && r.Received == 0 {
		if r.Active {
			return "AWAITING_BYTES"
		}
		return "CLOSED_NO_REPLY"
	}
	if r.Sent > 0 && r.Received > 0 {
		return "EXCHANGE_ONLY"
	}
	return ""
}
