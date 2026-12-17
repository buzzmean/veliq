package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestCreationMetricsWindowFailuresAndSnapshot(t *testing.T) {
	var m creationTelemetry
	n := time.Unix(1000, 0)
	m.begin(n, "initial_bootstrap")
	m.finish(n.Add(time.Millisecond), n, "initial_bootstrap", &Client{handshakeMS: 3}, nil)
	m.begin(n.Add(time.Second), "session_replacement")
	m.finish(n.Add(time.Second), n, "session_replacement", nil, errors.New("ticket secret must not be retained"))
	s := m.snapshot(n.Add(time.Second))
	if s.Attempts60s != 2 || s.NewSessions60s != 1 || s.MaxConcurrent != 1 || s.Concurrent != 0 || len(s.Recent) != 2 || s.Recent[1].QUICHandshakeMS != -1 {
		t.Fatal(s)
	}
	s.Recent[0].Reason = "changed"
	if m.metrics.Recent[0].Reason != "initial_bootstrap" {
		t.Fatal("alias")
	}
	s = m.snapshot(n.Add(61 * time.Second))
	if s.Attempts60s != 0 || s.NewSessions60s != 0 || s.MaxAttempts60s != 2 || s.MaxNewSessions60s != 1 {
		t.Fatal(s)
	}
}

func TestCreationMetricsFailureCategory(t *testing.T) {
	const private = "unsafe text"
	for _, tc := range []struct {
		failure error
		want    string
	}{
		{&OpenError{"ticket_request_failed", context.DeadlineExceeded}, "ticket_request_failed"},
		{&OpenError{"session_auth_or_dial_failed", errors.New(private)}, "session_auth_or_dial_failed"},
		{errors.Join(errors.New(private), &OpenError{"session_network_unavailable", nil}), "session_network_unavailable"},
		{&OpenError{private, errors.New(private)}, "unknown"},
		{errors.New(private), "unknown"},
		{context.Canceled, "cancelled"},
		{context.DeadlineExceeded, "timeout"},
		{nil, "unknown"},
	} {
		var m creationTelemetry
		now := time.Now()
		m.begin(now, "path_failover")
		m.finish(now, now, "path_failover", nil, tc.failure)
		m.begin(now, "path_failover")
		m.finish(now, now, "path_failover", &Client{}, nil)
		events := m.snapshot(now).Recent
		if events[0].FailureCategory != tc.want || events[1].FailureCategory != "" {
			t.Fatal("неверная категория", tc.want)
		}
		raw, err := json.Marshal(events)
		if err != nil || bytes.Contains(raw, []byte(private)) || bytes.Count(raw, []byte("failure_category")) != 1 {
			t.Fatal("небезопасный ответ IPC")
		}
	}
}
