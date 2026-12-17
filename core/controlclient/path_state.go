package controlclient

import (
	"net/http"
	"sync"
	"time"
)

// TLS counters describe verified handshakes. Ticket exchange failures are
// recorded separately. Neither counter measures game latency.
type TLSPathView struct {
	LastWinner            string `json:"last_winner"`
	Primary               uint64 `json:"primary_wins"`
	Backup                uint64 `json:"backup_wins"`
	Switches              uint64 `json:"switches"`
	Failed                uint64 `json:"both_failed"`
	TicketConnectFailures uint64 `json:"ticket_connect_failures,omitempty"`
	TicketFailures        uint64 `json:"ticket_path_failures,omitempty"`
	TicketLastPath        string `json:"last_ticket_path,omitempty"`
	TicketLastFailure     string `json:"last_ticket_failure,omitempty"`
	TicketFailedPath      string `json:"failed_ticket_path,omitempty"`
	TicketFailedAtMS      int64  `json:"ticket_failed_at_ms,omitempty"`
}

// One instance per configured transport. Never share health between origins.
type TLSPaths struct {
	mu            sync.Mutex
	view          TLSPathView
	parallelUntil time.Time
	tickets       ticketRouting
}

func (p *TLSPaths) Snapshot() *TLSPathView {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.view
	return &v
}

// A backup win removes the head start on subsequent dials. A verified
// primary win restores it immediately. Never suppress the primary probe.
func (p *TLSPaths) delay(now time.Time) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if now.Before(p.parallelUntil) {
		return 0
	}
	return 200 * time.Millisecond
}

func (p *TLSPaths) finish(now time.Time, winner string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch winner {
	case "backup":
		p.view.Backup++
		p.parallelUntil = now.Add(30 * time.Second)
	case "primary":
		p.view.Primary++
		p.parallelUntil = time.Time{}
	default:
		p.view.Failed++
		return
	}
	if p.view.LastWinner != "" && p.view.LastWinner != winner {
		p.view.Switches++
	}
	p.view.LastWinner = winner
}

// TrackedHTTPSClient returns nil diagnostics when no fallback is configured.
func TrackedHTTPSClient(caPath, primaryURL, fallbackAddr string) (*http.Client, *TLSPaths, error) {
	var p *TLSPaths
	if fallbackAddr != "" {
		p = &TLSPaths{}
	}
	client, err := httpsClientWithPaths(caPath, primaryURL, fallbackAddr, p)
	if err != nil {
		return nil, nil, err
	}
	return client, p, nil
}
