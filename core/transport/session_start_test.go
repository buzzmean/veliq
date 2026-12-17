package transport_test

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/protocol"
	"github.com/buzzmean/veliq/core/transport"
	"github.com/buzzmean/veliq/tools/labcert"
	"github.com/quic-go/quic-go"
)

// Exercise real loopback QUIC with mutual certificate checks. None of the
// server failures below are eligible for a network-only retry.
func TestPoolSessionStartStages(t *testing.T) {
	for _, tc := range []struct {
		name, alpn, stage, kind string
	}{
		{"wrong_name", protocol.LeaseALPN, "quic_dial", "certificate"},
		{"datagrams_off", protocol.LeaseALPN, "quic_datagrams", "unsupported"},
		{"empty_ticket", protocol.LeaseALPN, "ticket_write", "other"},
		{"truncated_lease", protocol.LeaseALPN, "ticket_ack", "short_read"},
		{"rejected_lease", protocol.LeaseALPN, "ticket_ack", "rejected"},
		{"invalid_lease", protocol.LeaseALPN, "ticket_ack", "invalid_lease"},
		{"truncated_legacy", protocol.TicketALPN, "ticket_ack", "short_read"},
		{"rejected_legacy", protocol.TicketALPN, "ticket_ack", "rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, client, err := labcert.Pair()
			if err != nil {
				t.Fatal(err)
			}
			server.NextProtos = []string{tc.alpn}
			if tc.name == "wrong_name" {
				client.ServerName = "sensitive.invalid"
			}
			cfg := transport.QUICConfig()
			cfg.EnableDatagrams = tc.name != "datagrams_off"
			listener, err := quic.ListenAddr("127.0.0.1:0", server, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ticket := []byte("sensitive-ticket")
			if tc.name == "empty_ticket" {
				ticket = nil
			}
			served := make(chan error, 1)
			if tc.stage == "ticket_ack" {
				go func() {
					conn, err := listener.Accept(ctx)
					if err != nil {
						served <- err
						return
					}
					stream, err := conn.AcceptStream(ctx)
					if err != nil {
						served <- err
						return
					}
					if _, err = protocol.ReadTicket(stream); err == nil {
						switch tc.name {
						case "truncated_lease":
							_, err = stream.Write([]byte{1})
						case "rejected_lease":
							err = protocol.WriteLeaseAck(stream, protocol.LeaseAck{Status: 1})
						case "invalid_lease":
							err = protocol.WriteLeaseAck(stream, protocol.LeaseAck{Sequence: 1, Duration: time.Minute})
						case "rejected_legacy":
							_, err = stream.Write([]byte{1})
						}
					}
					if e := stream.Close(); err == nil {
						err = e
					}
					served <- err
				}()
			}
			const category = "session_auth_or_dial_failed"
			pool, err := transport.NewPool(ctx, transport.DefaultPoolConfig(), func(dial context.Context) (*transport.Client, error) {
				c, err := transport.DialWithTicket(dial, listener.Addr().String(), client, ticket)
				if err != nil {
					return nil, &transport.OpenError{Reason: category, Cause: err}
				}
				return c, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			err = pool.Warm(ctx)
			if err == nil || transport.TicketNetworkFailure(err) || transport.FailureReason(err) != category {
				t.Fatalf("unexpected open result: %v", err)
			}
			if tc.stage == "ticket_ack" {
				select {
				case err := <-served:
					if err != nil {
						t.Fatal(err)
					}
				case <-ctx.Done():
					t.Fatal("server did not finish")
				}
			}
			recent := pool.Snapshot().SessionCreationMetrics.Recent
			if len(recent) != 1 || recent[0].Success || recent[0].FailureCategory != category || recent[0].FailureStage != tc.stage || recent[0].FailureKind != tc.kind {
				t.Fatalf("recent=%+v", recent)
			}
			data, err := json.Marshal(recent)
			if err != nil || bytes.Contains(data, []byte("sensitive")) || bytes.Contains(data, []byte("127.0.0.1")) {
				t.Fatal("unsafe event")
			}
		})
	}
}
