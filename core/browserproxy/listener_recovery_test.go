package browserproxy

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

type faultListener struct {
	net.Listener
	failure error
	second  chan struct{}
}

func (l *faultListener) Accept() (net.Conn, error) {
	if l.failure != nil {
		err := l.failure
		l.failure = nil
		return nil, err
	}
	if l.second != nil {
		close(l.second)
		l.second = nil
	}
	return l.Listener.Accept()
}
func TestProxyAcceptFailureIsolation(t *testing.T) {
	for _, temporary := range []bool{true, false} {
		t.Run(map[bool]string{true: "temporary", false: "fatal"}[temporary], func(t *testing.T) {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			ctx, cancel := context.WithCancel(context.Background())
			second := make(chan struct{})
			var fault error = errors.New("listener failed")
			if temporary {
				fault = context.DeadlineExceeded
			}
			left, right := net.Pipe()
			defer right.Close()
			defer left.Close()
			s := &Server{ctx: ctx, cancel: cancel, l: &faultListener{l, fault, second}, conns: map[net.Conn]bool{left: true}, failures: map[string]uint64{}}
			s.wg.Add(1)
			go s.serve()
			defer s.Close()
			if temporary {
				select {
				case <-second:
				case <-ctx.Done():
					t.Fatal("temporary accept error cancelled proxy")
				case <-time.After(time.Second):
					t.Fatal("no retry")
				}
				right.SetDeadline(time.Now().Add(time.Second))
				go left.Write([]byte{7})
				var b [1]byte
				if _, err := right.Read(b[:]); err != nil || b[0] != 7 {
					t.Fatal("live flow lost", err)
				}
			} else {
				select {
				case <-ctx.Done():
				case <-time.After(time.Second):
					t.Fatal("no shutdown")
				}
				s.wg.Wait()
				next, err := net.Listen("tcp4", l.Addr().String())
				if err != nil {
					t.Fatal("failed listener still owns port", err)
				}
				next.Close()
			}
		})
	}
}
