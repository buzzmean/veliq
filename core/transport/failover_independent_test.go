package transport

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestFailoverIndependentLossGate(t *testing.T) {
	var a, b, c pathWaiter
	for _, tc := range []struct {
		name       string
		sequence   []*pathWaiter
		caller     *pathWaiter
		age, after time.Duration
		retries    int
		want       bool
	}{
		{"confirmed", []*pathWaiter{&a, &a}, &b, 2 * time.Second, 3 * time.Second, 0, true},
		{"long_pause", []*pathWaiter{&a, &a, &a, &a}, &b, 2 * time.Second, 8 * time.Second, 0, true},
		{"same_pool", []*pathWaiter{&a, &a}, &a, time.Second, 2 * time.Second, 0, false},
		{"another_error", []*pathWaiter{&a, nil}, &b, time.Second, 2 * time.Second, 0, false},
		{"first_error", []*pathWaiter{nil, &a, &a}, &b, time.Second, 2 * time.Second, 0, false},
		{"mixed_pools", []*pathWaiter{&a, &c, &a}, &b, time.Second, 2 * time.Second, 0, false},
		{"outage_before_timeout", []*pathWaiter{&a, &a}, &b, 3 * time.Second, 2 * time.Second, 0, false},
		{"simultaneous", []*pathWaiter{&a, &a}, &b, 2 * time.Second, 2 * time.Second, 0, false},
		{"stale", []*pathWaiter{&a, &a}, &b, 5*time.Second + 1, 6 * time.Second, 0, false},
		{"future", []*pathWaiter{&a, &a}, &b, -1, 2 * time.Second, 0, false},
		{"minimum_spacing", []*pathWaiter{&a, &a}, &b, time.Millisecond, time.Second - 1, 0, false},
		{"flapping", []*pathWaiter{&a, &a}, &b, time.Second, 2 * time.Second, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &FailoverConfig{Offline: func() bool { return false }}
			for _, w := range tc.sequence {
				f.finish(false, w)
			}
			now := f.failedAt.Add(tc.after)
			o := pathOutage{port: 1234, lastReply: now.Add(-tc.age), failures: tc.retries}
			if !now.Before(f.retry) || f.start(now, tc.caller, o) != tc.want {
				t.Fatalf("unexpected admission during %s backoff", f.retry.Sub(f.failedAt))
			}
		})
	}
}

func TestFailoverIndependentLossBudget(t *testing.T) {
	var a, b, c pathWaiter
	offline := true
	f := &FailoverConfig{Offline: func() bool { return offline }}
	f.finish(false, &a)
	f.finish(false, &a)
	now := f.failedAt.Add(3 * time.Second)
	proof := pathOutage{port: 1234, lastReply: now.Add(-2 * time.Second)}
	if f.start(now, &b, proof) || len(f.waiting) != 0 {
		t.Fatal("offline")
	}
	offline = false
	if f.start(now, &b, pathOutage{port: 1234}) || f.start(now, &c, proof) {
		t.Fatal("missing proof or queue jump")
	}
	if !f.start(now, &b, proof) || f.start(now, &c, proof) {
		t.Fatal("single creation limit")
	}
	f.finish(false, &b)
	now = f.failedAt.Add(3 * time.Second)
	proof.lastReply = now.Add(-time.Second)
	if f.start(now, &c, proof) || !f.start(f.retry, &c, pathOutage{}) {
		t.Fatal("second early retry or permanent block")
	}
	f.finish(true, nil)
	if f.failures != 0 || f.isolated != nil || !f.failedAt.IsZero() || !f.retry.IsZero() {
		t.Fatal("stale failure history")
	}
}

func TestFailoverIndependentLossCause(t *testing.T) {
	timeout := &ticketNetworkError{context.DeadlineExceeded}
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"quic", &OpenError{Reason: "session_auth_or_dial_failed", Cause: &sessionStartError{startQUIC, timeout}}, true},
		{"handshake", &sessionStartError{startQUIC, &ticketNetworkError{&quic.HandshakeTimeoutError{}}}, true},
		{"control", &OpenError{Reason: "ticket_request_failed", Cause: context.DeadlineExceeded}, false},
		{"no_marker", &sessionStartError{startQUIC, context.DeadlineExceeded}, false},
		{"dns", &sessionStartError{startQUIC, &ticketNetworkError{&net.DNSError{IsTimeout: true}}}, false},
		{"cancel", &sessionStartError{startQUIC, &ticketNetworkError{errors.Join(context.Canceled, context.DeadlineExceeded)}}, false},
		{"tls", &sessionStartError{startQUIC, &quic.TransportError{ErrorCode: 0x12a}}, false},
		{"write", &sessionStartError{startWrite, timeout}, false},
		{"ack", &sessionStartError{startRead, timeout}, false},
		{"rejection", &sessionStartError{startRejected, ErrRelayRejected}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if pathDialTimeout(tc.err) != tc.want {
				t.Fatal("wrong timeout class")
			}
		})
	}
}
