package controlclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"runtime"
	"syscall"
	"time"

	"github.com/buzzmean/veliq/core/deviceinfo"
	"github.com/buzzmean/veliq/core/security"
)

// Only the metadata capability probe supplies a callback. Existing errors and
// decisions do not depend on these observations.
type requestObservation struct {
	failure func(string)
	header  string
}

func (o requestObservation) note(class string) {
	if o.failure != nil {
		o.failure(class)
	}
}

func transportFailure(err error) string {
	var dns *net.DNSError
	var timeout net.Error
	var cert *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	var x509Unknown x509.UnknownAuthorityError
	var x509Invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	var op *net.OpError
	switch {
	case errors.As(err, &dns):
		return "dns"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED), runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10061)):
		// Winsock returns WSAECONNREFUSED (10061).
		return "refused"
	case errors.As(err, &cert), errors.As(err, &record), errors.As(err, &alert),
		errors.As(err, &x509Unknown), errors.As(err, &x509Invalid), errors.As(err, &hostname):
		return "tls"
	case errors.As(err, &op) && (op.Net == "tcp" || op.Net == "tcp4" || op.Net == "tcp6"):
		return "tcp"
	default:
		return "unknown"
	}
}

func httpFailure(status int) string {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "auth"
	case status == http.StatusNotFound || status == http.StatusMethodNotAllowed:
		return "unsupported"
	case status >= 500 && status <= 599:
		return "5xx"
	default:
		return "unknown"
	}
}

func (c *Client) ProbeDeviceMetadata(ctx context.Context) (supported, observations bool, class string, err error) {
	out, err := c.probeDeviceMetadata(ctx, requestObservation{failure: func(reason string) { class = reason }})
	if !out.Supported && class == "" {
		if err == nil {
			class = "unsupported"
		} else {
			class = "unknown"
		}
	}
	return out.Supported, out.Observability, class, err
}

func (c *Client) SendObservedDeviceMetadata(ctx context.Context, details deviceinfo.Details, o deviceinfo.Observation) (available, failureRecorded bool, err error) {
	raw, err := c.postDeviceMetadata(ctx, details, func(proof security.Proof) string {
		header, _ := o.Header(proof, c.DeviceKey, time.Now())
		return header
	})
	if err != nil {
		return false, false, err
	}
	var reply struct {
		Observability   bool `json:"observability_v1"`
		FailureRecorded bool `json:"observation_recorded"`
	}
	// A legacy or noncanonical 2xx reply still means metadata succeeded.
	if json.Unmarshal(raw, &reply) != nil {
		return false, false, nil
	}
	return reply.Observability, reply.FailureRecorded, nil
}
