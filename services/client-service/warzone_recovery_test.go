package clientservice

import (
	"context"
	"crypto/tls"
	"errors"
	"github.com/buzzmean/veliq/core/routing"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestWarzoneRetryBeforeFirstWrite(t *testing.T) {
	var calls atomic.Int32
	delivered := make(chan bool, 1)
	w := warzoneForwarder{open: func(ctx context.Context, c net.Conn, h string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			return nil, context.DeadlineExceeded
		}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			b.SetReadDeadline(time.Now().Add(time.Second))
			var x [1]byte
			_, err := b.Read(x[:])
			delivered <- err == nil && x[0] == 22
		}()
		return a, nil
	}}
	a, b := net.Pipe()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go w.forward(ctx, a, cancel)
	b.SetDeadline(time.Now().Add(2 * time.Second))
	_ = tls.Client(b, &tls.Config{ServerName: warzoneDomains[0]}).Handshake()
	select {
	case ok := <-delivered:
		if !ok || calls.Load() != 2 {
			t.Fatal("missing TLS hello")
		}
	case <-ctx.Done():
		t.Fatal("transient failure stopped Warzone", calls.Load())
	}
}

func TestWarzoneFailureKeepsConcurrentTransfer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	started := make(chan struct{})
	upstream, peer := net.Pipe()
	defer peer.Close()
	w := warzoneForwarder{open: func(ctx context.Context, c net.Conn, h string) (net.Conn, error) {
		if h == warzoneDomains[0] {
			return upstream, nil
		}
		return nil, io.ErrUnexpectedEOF
	}}
	go func() { defer close(started); var b [1]byte; peer.Read(b[:]) }()
	first, client := net.Pipe()
	defer client.Close()
	firstDone := make(chan struct{})
	go func() { defer close(firstDone); w.forward(ctx, first, cancel) }()
	go tls.Client(client, &tls.Config{ServerName: warzoneDomains[0]}).Handshake()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("first transfer did not start")
	}
	next, other := net.Pipe()
	defer other.Close()
	go tls.Client(other, &tls.Config{ServerName: warzoneDomains[1]}).Handshake()
	w.forward(ctx, next, cancel)
	if ctx.Err() != nil || w.status().Active != 1 || w.status().OpenFailures != 1 {
		t.Fatal("sibling failure cancelled live transfer", w.status())
	}
	cancel()
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("OFF did not drain transfer")
	}
}
func TestWarzoneNoRetryForOwnerOrQuota(t *testing.T) {
	for _, err := range []error{errWarzoneOwner, routing.ErrLimit, routing.ErrFlowExists, context.Canceled} {
		calls := 0
		w := warzoneForwarder{open: func(context.Context, net.Conn, string) (net.Conn, error) {
			calls++
			return nil, errors.Join(context.DeadlineExceeded, err)
		}}
		if _, got := w.openBeforeHello(context.Background(), nil, warzoneDomains[0]); !errors.Is(got, err) || calls != 1 {
			t.Fatalf("unexpected retry for %v", err)
		}
	}
}
