package browserproxy

import (
	"context"
	"errors"
	"net"
	"time"
)

// RetryAccept keeps a transient socket error from tearing down unrelated
// connections. A persistent failure returns ownership to the listener manager.
func RetryAccept(ctx context.Context, err error, retries int) bool {
	var e net.Error
	if retries < 0 || retries >= 5 || ctx.Err() != nil || errors.Is(err, net.ErrClosed) || !errors.As(err, &e) || !e.Temporary() {
		return false
	}
	timer := time.NewTimer((10 * time.Millisecond) << retries)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}
