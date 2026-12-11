package clientservice

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	wp "github.com/buzzmean/veliq/platform/windows"
)

func TestWarzoneSilentOriginReleasesOnlyItsFlow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	up, origin := net.Pipe()
	defer origin.Close()
	w := warzoneForwarder{responseWait: 500 * time.Millisecond, open: func(context.Context, net.Conn, string) (net.Conn, error) { return up, nil }}
	down, game := net.Pipe()
	defer game.Close()
	done := make(chan struct{})
	go func() { defer close(done); w.forward(ctx, down, cancel) }()
	go tls.Client(game, &tls.Config{ServerName: warzoneDomains[1]}).Handshake()
	if _, _, reason := wp.ReadDeferredHello(origin); reason != "REASSEMBLY_COMPLETE" {
		t.Fatal(reason)
	}
	select {
	case <-done:
		if ctx.Err() != nil || w.status().Active != 0 || w.status().Opened != 1 || w.status().ResponseTimeouts != 1 || w.status().Retries != 0 {
			t.Fatal(w.status())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("origin accepted ClientHello but silent flow still occupies a slot")
	}
}

func TestWarzoneFirstReplyDisarmsTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	up, origin := net.Pipe()
	defer origin.Close()
	w := warzoneForwarder{responseWait: 500 * time.Millisecond, open: func(context.Context, net.Conn, string) (net.Conn, error) { return up, nil }}
	down, game := net.Pipe()
	defer game.Close()
	done := make(chan struct{})
	go func() { defer close(done); w.forward(ctx, down, cancel) }()
	// Capture a synthetic TLS hello locally and use a raw reader for the reply.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go tls.Client(a, &tls.Config{ServerName: warzoneDomains[1]}).Handshake()
	hello, _, reason := wp.ReadDeferredHello(b)
	if reason != "REASSEMBLY_COMPLETE" {
		t.Fatal(reason)
	}
	go game.Write(hello)
	if _, _, reason := wp.ReadDeferredHello(origin); reason != "REASSEMBLY_COMPLETE" {
		t.Fatal(reason)
	}
	if _, err := origin.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(650 * time.Millisecond)
	go origin.Write([]byte{2})
	for i := 1; i <= 2; i++ {
		var data [1]byte
		if n, err := game.Read(data[:]); err != nil || n != 1 || data[0] != byte(i) {
			t.Fatal(n, err, data)
		}
	}
	cancel()
	<-done
	if w.status().ResponseTimeouts != 0 || w.status().Received != 2 {
		t.Fatal(w.status())
	}
}
