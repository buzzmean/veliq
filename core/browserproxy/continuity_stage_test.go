package browserproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// All requests target a local fixture. No external connection is made.
func TestContinuityStageStatus(t *testing.T) {
	for _, tc := range []struct {
		name             string
		auth, plan, open error
		forwarded        bool
		code             int
		counter          string
	}{
		{"lookup", ErrOwnerLookup, nil, nil, false, 403, "TCP_OWNER_LOOKUP_FAILED"},
		{"token", ErrOwnerToken, nil, nil, false, 403, "OWNER_TOKEN_QUERY_FAILED"},
		{"profile", ErrOwnerProfile, nil, nil, false, 403, "OWNER_PROFILE_MISMATCH"},
		{"generic", errors.New("fixture"), nil, nil, false, 403, "PROXY_AUTHORIZATION_FAILED"},
		{"forwarded", nil, nil, nil, true, 403, "FORWARDED_OWNER_REJECTED"},
		{"sid", ErrOwnerSID, nil, nil, false, 403, "OWNER_SID_MISMATCH"},
		{"plan_sid", nil, ErrOwnerSID, nil, false, 502, "ORIGIN_PLAN_FAILED"},
		{"plan_dns", nil, ErrOriginDNS, nil, false, 502, "ORIGIN_DNS_FAILED"},
		{"open", nil, nil, errors.New("fixture"), false, 502, "UPSTREAM_OPEN_FAILED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := Listen(context.Background(), Config{
				Authorize: func(context.Context, netip.AddrPort, netip.AddrPort) (Owner, error) {
					return Owner{Profile: "example"}, tc.auth
				},
				Plan: func(context.Context, Request) (Plan, error) { return Plan{}, tc.plan },
				Open: func(context.Context, Request, Plan) (net.Conn, error) { return nil, tc.open },
			})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			c, err := net.DialTimeout("tcp", s.Address(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			extra := ""
			if tc.forwarded {
				extra = "Neexitlag-Source: invalid\r\n"
			}
			fmt.Fprintf(c, "CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n%s\r\n", extra)
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			got := s.Snapshot().Failures
			if resp.StatusCode != tc.code || got[tc.counter] != 1 {
				t.Fatalf("status=%d counters=%v", resp.StatusCode, got)
			}
		})
	}
}
