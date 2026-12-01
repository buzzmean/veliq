package controlclient

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/buzzmean/veliq/core/security"
	"github.com/buzzmean/veliq/core/transport"
)

type PilotReport struct {
	Stage      string `json:"stage"`
	Code       string `json:"code"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Bytes      int64  `json:"bytes,omitempty"`
	ElapsedMS  int64  `json:"elapsed_ms"`
}

// ProbePilot uses ordinary CP, QUIC transport and end-to-end TLS. No resolver,
// proxy, packet interception, redirect, route change or DIRECT fallback exists.
func (c *Client) ProbePilot(ctx context.Context, enabled bool, id string, expected security.PilotScope, keys map[string]ed25519.PublicKey, relayTLS, originTLS *tls.Config, budget *transport.FleetBudget, progress func(PilotReport)) PilotReport {
	start := time.Now()
	result := PilotReport{}
	emit := func(stage, code string) {
		result.Stage = stage
		result.Code = code
		result.ElapsedMS = time.Since(start).Milliseconds()
		if progress != nil {
			progress(result)
		}
	}
	if !enabled {
		emit("client", "disabled")
		return result
	}
	if originTLS == nil || originTLS.InsecureSkipVerify || originTLS.ServerName == "" {
		emit("origin_tls", "trust_required")
		return result
	}
	emit("issuer", "requesting")
	raw, e := c.PilotTicket(ctx, true, id)
	if e != nil {
		emit("issuer", "denied_or_unavailable")
		return result
	}
	emit("relay_tls", "connecting")
	p, e := transport.DialPilot(ctx, true, raw, keys, expected, relayTLS, budget)
	if e != nil {
		if diagnostic, ok := e.(*security.PilotError); ok {
			emit(diagnostic.Stage, diagnostic.Code)
		} else {
			emit("authentication", "failed")
		}
		return result
	}
	defer p.Close()
	emit("open", "requesting")
	stream, e := p.OpenTCP(ctx, expected.Target)
	if e != nil {
		if diagnostic, ok := e.(*security.PilotError); ok {
			emit(diagnostic.Stage, diagnostic.Code)
		} else {
			emit("open", "denied_or_unavailable")
		}
		return result
	}
	defer stream.Close()
	deadline := time.Now().Add(time.Duration(expected.FlowMilliseconds) * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	stream.SetDeadline(deadline)
	emit("origin_tls", "handshaking")
	cfg := originTLS.Clone()
	if cfg.MinVersion < tls.VersionTLS13 {
		cfg.MinVersion = tls.VersionTLS13
	}
	secure := tls.Client(stream, cfg)
	defer secure.Close()
	if secure.HandshakeContext(ctx) != nil {
		emit("origin_tls", "verification_or_transport_failed")
		return result
	}
	emit("https", "requesting")
	req := &http.Request{Method: "GET", URL: &url.URL{Scheme: "https", Host: cfg.ServerName, Path: "/cdn-cgi/trace"}, Host: cfg.ServerName, Header: make(http.Header), Close: true}
	if req.Write(secure) != nil {
		emit("https", "write_failed")
		return result
	}
	response, e := http.ReadResponse(bufio.NewReader(secure), req)
	if e != nil {
		emit("https", "response_failed")
		return result
	}
	defer response.Body.Close()
	n, e := io.Copy(io.Discard, io.LimitReader(response.Body, int64(expected.MaxBytes)+1))
	result.Bytes = n
	result.HTTPStatus = response.StatusCode
	if e != nil || n > int64(expected.MaxBytes) {
		emit("https", "body_or_budget_failed")
		return result
	}
	if response.StatusCode != 200 {
		emit("https", "unexpected_status")
		return result
	}
	emit("complete", "http_200")
	return result
}
