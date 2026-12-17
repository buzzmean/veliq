package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/protocol"
	"github.com/buzzmean/veliq/core/security"
)

func TestLeaseRejectMustBeExplicitAndStale(t *testing.T) {
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	ticket, e := security.Sign("ticket", "lab", key, security.Ticket{ID: "test", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)})
	if e != nil {
		t.Fatal(e)
	}
	later := now.Add(2 * time.Minute)
	refused := protocol.LeaseAck{Sequence: 1, Status: 1}
	if !staleRejectedTicket(ticket, 1, refused, later) {
		t.Fatal("не учтено истечение")
	}
	for _, tc := range []struct {
		name string
		raw  []byte
		ack  protocol.LeaseAck
		at   time.Time
	}{
		{"fresh", ticket, refused, now},
		{"unreadable", []byte("expired"), refused, later},
		{"no_ack", ticket, protocol.LeaseAck{}, later},
		{"accepted", ticket, protocol.LeaseAck{Sequence: 1}, later},
		{"unrecognized", ticket, protocol.LeaseAck{Sequence: 1, Status: 2}, later},
		{"different", ticket, protocol.LeaseAck{Sequence: 2, Status: 1}, later},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if staleRejectedTicket(tc.raw, 1, tc.ack, tc.at) {
				t.Fatal("преждевременная замена билета")
			}
		})
	}
}
