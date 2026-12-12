package clientservice

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/routing"
)

func TestWarzoneDoHDeadlineRetry(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		attempts := 0
		w := warzoneForwarder{open: func(ctx context.Context, _ net.Conn, host string) (net.Conn, error) {
			attempts++
			if attempts == 2 {
				a, b := net.Pipe()
				b.Close()
				return a, nil
			}
			var count atomic.Int32
			_, err := browserproxy.NewDoHResolver().LookupForUpdate(ctx, host, func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
				n := count.Add(1)
				if mixed && n == 1 {
					return nil, routing.ErrLimit
				}
				a, b := net.Pipe()
				go func() { defer b.Close(); io.Copy(io.Discard, b) }()
				return a, nil
			})
			return nil, err
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		conn, err := w.openBeforeHello(ctx, nil, warzoneDomains[0])
		cancel()
		if conn != nil {
			conn.Close()
		}
		if mixed {
			if attempts != 1 || err == nil {
				t.Error("retried mixed failure")
			}
		} else if attempts != 2 || err != nil || w.retries.Load() != 1 {
			t.Error("lost provider deadlines", attempts, err)
		}
	}
}

func TestWarzoneDoHOpenBounded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := browserproxy.NewDoHResolver().LookupForUpdate(ctx, warzoneDomains[0], func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("unbounded relay open")
		}
		return nil, errors.New("fixture")
	})
	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("unexpected success or retryable failure")
	}
}
