package browserproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
)

type firstFlightErrorConn struct {
	net.Conn
	readError error
}

func (c firstFlightErrorConn) Read([]byte) (int, error) { return 0, c.readError }

func TestAdaptiveSplitDistinguishesResetFromEOF(t *testing.T) {
	for _, test := range []struct {
		readError error
		optIn     bool
		want      string
	}{
		{syscall.ECONNRESET, true, "ORIGIN_RESET"},
		{io.EOF, true, "ORIGIN_EOF_NO_BYTES"},
		{syscall.ECONNRESET, false, "ORIGIN_EOF_NO_BYTES"},
	} {
		client, peer := net.Pipe()
		go func() {
			defer peer.Close()
			_, _ = io.Copy(io.Discard, peer)
		}()
		var got string
		conn := WatchRelayOrigin(firstFlightErrorConn{client, test.readError}, OriginConfig{
			Context: context.Background(), Health: NewOriginHealth(), ReportReset: test.optIn,
			NextFlow: func(ctx context.Context, reason string) (net.Conn, error) {
				got = reason
				return nil, errors.New("fixture end")
			},
		})
		if _, err := conn.Write(retryHello); err != nil {
			t.Fatal(err)
		}
		_, _ = conn.Read(make([]byte, 128))
		conn.Close()
		if got != test.want {
			t.Fatalf("got %q, want %q", got, test.want)
		}
	}
}
