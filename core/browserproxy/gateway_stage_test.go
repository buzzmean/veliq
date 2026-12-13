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

func TestLocalGatewayStage(t *testing.T) {
	for _, stage := range []string{"dns", "plan", "policy", "open"} {
		t.Run(stage, func(t *testing.T) {
			s, err := Listen(context.Background(), Config{
				Authorize: func(context.Context, netip.AddrPort, netip.AddrPort) (Owner, error) { return Owner{PID: 1}, nil },
				Plan: func(context.Context, Request) (Plan, error) {
					switch stage {
					case "dns":
						return Plan{}, ErrOriginDNS
					case "plan":
						return Plan{}, fmt.Errorf("private text")
					case "policy":
						return Plan{Policy: flowpolicy.Result{Action: flowpolicy.Block}}, nil
					}
					return Plan{Policy: flowpolicy.Result{Action: flowpolicy.Direct}}, nil
				},
				Open: func(context.Context, Request, Plan) (net.Conn, error) {
					if stage != "open" {
						t.Error("unexpected open")
					}
					return nil, fmt.Errorf("private text")
				},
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
			c.SetDeadline(time.Now().Add(3 * time.Second))
			fmt.Fprint(c, "CONNECT ordinary.example:443 HTTP/1.1\r\nHost: ordinary.example:443\r\n\r\n")
			r, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Body.Close()
			if r.StatusCode != 502 || r.Header.Get("Veliq-Proxy-Stage") != stage {
				t.Fatalf("status %d stage %q", r.StatusCode, r.Header.Get("Veliq-Proxy-Stage"))
			}
		})
	}
}
