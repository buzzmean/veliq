package routing

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
)

// Completion of a successful read may be scheduled after Close and tuple reuse.
type delayedBytes struct {
	net.Conn
	entered, release chan struct{}
}

func (d *delayedBytes) Close() error { return nil }
func (d *delayedBytes) Read(p []byte) (int, error) {
	close(d.entered)
	<-d.release
	return copy(p, "late"), io.EOF
}
func (d *delayedBytes) Receive(context.Context) ([]byte, error) {
	close(d.entered)
	<-d.release
	return []byte("late"), nil
}
func (d *delayedBytes) Send([]byte) error                                              { return nil }
func (d *delayedBytes) OpenTCP(context.Context, netip.AddrPort) (net.Conn, error)      { return d, nil }
func (d *delayedBytes) OpenDatagram(context.Context, netip.AddrPort) (Datagram, error) { return d, nil }

func TestLateRelayBytesStayWithOriginalFlow(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		for _, reuse := range []bool{false, true} {
			name := proto + "/closed"
			if reuse {
				name = proto + "/reused"
			}
			t.Run(name, func(t *testing.T) {
				d := &delayedBytes{entered: make(chan struct{}), release: make(chan struct{})}
				e := New(1)
				for _, id := range []string{"one", "two"} {
					e.SetRelay(id, d)
					e.SetPolicy(id, Policy{Route: Route{RelayID: id}, BlockOnFailure: true})
				}
				var bytes uint64
				e.SetTrafficObserver(func(f Flow, tx, rx uint64) {
					_ = e.Snapshot()
					if f.ApplicationID != "one" || f.Route.RelayID != "one" || tx != 0 {
						t.Errorf("wrong attribution %v", f)
					}
					bytes += rx
				})
				ctx := context.Background()
				open := func(app string) (io.Closer, func()) {
					f := Flow{PID: 7, ProcessPath: "client.exe", ApplicationID: app, Source: netip.MustParseAddrPort("127.0.0.1:1024"), Destination: netip.MustParseAddrPort("192.0.2.1:443")}
					if proto == "tcp" {
						c, err := e.OpenTCP(ctx, f)
						if err != nil {
							t.Fatal(err)
						}
						return c, func() { _, _ = c.Read(make([]byte, 4)) }
					}
					c, err := e.OpenUDP(ctx, f)
					if err != nil {
						t.Fatal(err)
					}
					return c, func() { _, _ = c.Receive(ctx) }
				}
				old, read := open("one")
				done := make(chan struct{})
				go func() { defer close(done); read() }()
				<-d.entered
				old.Close()
				var newer Flow
				if reuse {
					other, _ := open("two")
					defer other.Close()
					newer = e.Snapshot()[0]
				}
				close(d.release)
				<-done
				if bytes != 4 {
					t.Fatalf("got %d, want 4", bytes)
				}
				if reuse && !newer.LastActivity.Equal(e.Snapshot()[0].LastActivity) {
					t.Fatal("late IO touched replacement")
				}
			})
		}
	}
}
