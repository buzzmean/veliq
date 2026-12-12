package browserproxy

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/flowpolicy"
)

func TestBlockedPlanFailureKey(t *testing.T) {
	for _, tc := range []struct {
		probe string
		err   error
		want  string
	}{
		{"", nil, "ORIGIN_POLICY_BLOCK"},
		{"EXPLICIT_DENIAL", nil, "EXPLICIT_DENIAL"},
		{"", context.DeadlineExceeded, "NETWORK_TIMEOUT"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			s, err := Listen(context.Background(), Config{
				Authorize: func(context.Context, netip.AddrPort, netip.AddrPort) (Owner, error) { return Owner{PID: 1}, nil },
				Plan: func(context.Context, Request) (Plan, error) {
					return Plan{Policy: flowpolicy.Result{Action: flowpolicy.Block}, Probe: tc.probe}, tc.err
				},
				Open: func(context.Context, Request, Plan) (net.Conn, error) {
					t.Error("blocked request opened")
					return nil, fmt.Errorf("unexpected open")
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			for i := 0; i < 2; i++ {
				c, err := net.DialTimeout("tcp", s.Address(), 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Second))
				fmt.Fprint(c, "CONNECT unknown.example:443 HTTP/1.1\r\nHost: unknown.example:443\r\n\r\n")
				res, err := http.ReadResponse(bufio.NewReader(c), nil)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if res.StatusCode != 502 {
					t.Fatal(res.StatusCode)
				}
			}
			snap := s.Snapshot()
			if _, bad := snap.Failures[""]; bad || snap.Failures[tc.want] != 2 || len(snap.Records) != 2 {
				t.Fatalf("failures=%q records=%d", fmt.Sprint(snap.Failures), len(snap.Records))
			}
			for _, r := range snap.Records {
				if r.Plan.Probe != tc.want || r.Active || r.Result != "ORIGIN_PLAN_FAILED" {
					t.Fatal(r)
				}
			}
		})
	}
}
