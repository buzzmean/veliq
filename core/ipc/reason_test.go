package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestReasonSurvivesHandlerResponse(t *testing.T) {
	s, _ := New("0123456789abcdef0123456789abcdef", func(context.Context, string, json.RawMessage) (any, error) {
		return nil, WithReason("PROFILE_SAVE_FAILED", errors.New("private filesystem detail"))
	})
	r := s.Execute(context.Background(), Request{Version: Version, ID: "correlation", Token: s.Token, SentAt: time.Now()}, time.Now())
	if r.OK || r.Code != "request_failed" || r.ReasonCode != "PROFILE_SAVE_FAILED" || r.ID != "correlation" {
		t.Fatal(r)
	}
	if Reason(errors.New("arbitrary sensitive data")) != "REQUEST_FAILED" {
		t.Fatal("error text leaked as reason")
	}
}
