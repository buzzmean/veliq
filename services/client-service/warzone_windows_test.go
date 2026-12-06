//go:build windows

package clientservice

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"github.com/buzzmean/veliq/core/optimizer"
	wp "github.com/buzzmean/veliq/platform/windows"
	"golang.org/x/sys/windows"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
)

func TestWarzoneTLSUsesExactEngineRelay(t *testing.T) {
	for _, host := range warzoneDomains {
		t.Run(host, func(t *testing.T) {
			c := New(context.Background())
			defer c.Close()
			origin, roots := youtubeTLSHTTPFixture(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "update manifest") }))
			relaySocket, err := net.Dial("tcp", origin.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer relaySocket.Close()
			c.relayPrimary.primary = "fixture-primary"
			c.Engine.SetExactRelay(primaryRelayID, "fixture-primary", qosPipeRelay{stream: relaySocket})
			var calls atomic.Int32
			lookup := func(_ context.Context, sni string, _ browserproxy.DNSOpen) (browserproxy.DNSAnswer, error) {
				if sni != host {
					return browserproxy.DNSAnswer{}, errors.New("wrong SNI")
				}
				return browserproxy.DNSAnswer{Addresses: []netip.Addr{netip.MustParseAddr("93.184.215.14")}}, nil
			}
			w := warzoneForwarder{open: func(ctx context.Context, _ net.Conn, sni string) (net.Conn, error) {
				calls.Add(1)
				return c.openWarzoneOrigin(ctx, netip.MustParseAddrPort("127.0.0.1:56000"), browserproxy.Owner{PID: 7, Exe: "cod.exe"}, sni, lookup)
			}}
			inbound, client := net.Pipe()
			defer client.Close()
			client.SetDeadline(time.Now().Add(4 * time.Second))
			go w.forward(context.Background(), inbound, func() {})
			tlsClient := tls.Client(client, &tls.Config{ServerName: host, RootCAs: roots})
			if err := tlsClient.Handshake(); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(tlsClient, "GET / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(tlsClient)
			if err != nil || !bytes.Contains(got, []byte("update manifest")) || calls.Load() != 1 {
				t.Fatal(err, string(got), calls.Load())
			}
		})
	}
}

func TestWarzoneRejectsForeignOrNonTLS(t *testing.T) {
	for _, host := range []string{"lsg.7500.prod.demonware.net", "rex-gvs.prod.demonware.net.evil.example", "www.youtube.com", ""} {
		inbound, client := net.Pipe()
		var calls atomic.Int32
		w := warzoneForwarder{open: func(context.Context, net.Conn, string) (net.Conn, error) {
			calls.Add(1)
			return nil, errors.New("unexpected open")
		}}
		done := make(chan struct{})
		go func() { defer close(done); w.forward(context.Background(), inbound, func() {}) }()
		client.SetDeadline(time.Now().Add(3 * time.Second))
		if host == "" {
			io.WriteString(client, "GET / HTTP/1.1\r\nHost: "+warzoneDomains[0]+"\r\n\r\n")
		} else {
			err := tls.Client(client, &tls.Config{ServerName: host}).Handshake()
			if err == nil {
				t.Fatal("unexpected TLS success", host)
			}
		}
		client.Close()
		<-done
		if calls.Load() != 0 {
			t.Fatal(host, calls.Load())
		}
	}
}

func TestWarzoneWorkerPanicRestoresHosts(t *testing.T) {
	testWarzoneFailureRestoresHosts(t, func(context.Context, net.Conn, string) (net.Conn, error) { panic("fixture") })
}
func TestWarzonePrimaryFailureRestoresHosts(t *testing.T) {
	testWarzoneFailureRestoresHosts(t, func(context.Context, net.Conn, string) (net.Conn, error) { return nil, context.DeadlineExceeded })
}
func testWarzoneFailureRestoresHosts(t *testing.T, open func(context.Context, net.Conn, string) (net.Conn, error)) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "hosts")
	original := []byte("127.0.0.1 localhost\r\n")
	if err := os.WriteFile(file, original, 0600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := warzoneForwarder{
		listen: func() (net.Listener, error) { return ln, nil },
		hosts:  func(on bool) error { return updateWarzoneHosts(file, on, func() error { return nil }) },
		open:   open,
	}
	if err := w.set(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	defer w.set(context.Background(), false)
	raw, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	if err = tls.Client(raw, &tls.Config{ServerName: warzoneDomains[0]}).Handshake(); err == nil {
		t.Fatal("unexpected success")
	}
	select {
	case <-w.stopped:
	case <-time.After(4 * time.Second):
		t.Fatal("forwarder did not stop")
	}
	data, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(data, original) {
		t.Fatal(err, string(data))
	}
}

func TestWarzoneHostsLifecycle(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hosts")
	original := []byte("\xef\xbb\xbf# local settings\r\n127.0.0.1 localhost")
	if err := os.WriteFile(file, original, 0600); err != nil {
		t.Fatal(err)
	}
	var changes int
	hosts := func(on bool) error { return updateWarzoneHosts(file, on, func() error { changes++; return nil }) }
	read := func() []byte {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	w := warzoneForwarder{hosts: hosts, listen: func() (net.Listener, error) { return net.Listen("tcp4", "127.0.0.1:0") }}
	ctx := context.Background()
	if err := w.set(ctx, true); err != nil {
		t.Fatal(err)
	}
	defer w.set(ctx, false)
	if err := hosts(true); err != nil {
		t.Fatal(err)
	}
	raw := read()
	for _, host := range warzoneDomains {
		if bytes.Count(raw, []byte("127.0.0.2 "+host)) != 1 {
			t.Fatal(host, string(raw))
		}
	}
	if bytes.Contains(raw, []byte("lsg.")) || changes != 1 {
		t.Fatal(changes, string(raw))
	}
	if err := w.set(ctx, false); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read(), original) || changes != 2 {
		t.Fatal("OFF did not restore hosts")
	}
	// Simulate the file left behind by a dead process; no in-memory state exists.
	if err := hosts(true); err != nil {
		t.Fatal(err)
	}
	if err := hosts(false); err != nil {
		t.Fatal(err)
	}
	if err := hosts(false); err != nil || changes != 4 || !bytes.Equal(read(), original) {
		t.Fatal(err, changes)
	}
	for _, bad := range []string{warzoneEnd, warzoneBegin + "\nlocalhost", warzoneBegin + "\n10.0.0.1 foreign\n" + warzoneEnd, "10.0.0.1 " + warzoneDomains[0]} {
		if err := os.WriteFile(file, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if err := hosts(true); err == nil || string(read()) != bad {
			t.Fatal("unsafe edit", bad, err)
		}
	}
}

func TestWarzoneFailedPrimaryUsesHealthyRelayForDNSAndOrigin(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	network := strings.Repeat("a", 64)
	now := time.Now()
	c.network.Store(&wp.NetworkContext{Fingerprint: network, ObservedAt: now})
	c.relayPrimary.primary = "primary:443"
	bad := new(unwantedGameRelay)
	c.Engine.SetExactRelay(primaryRelayID, c.relayPrimary.primary, bad)
	origin, _ := youtubeTLSHTTPFixture(t, warzoneDomains[0], http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	relay := &priorityFixtureRelay{doh: netip.MustParseAddrPort("8.8.8.8:443"), origin: netip.MustParseAddrPort("1.1.1.1:443"), tlsOrigin: origin.Listener.Addr().String()}
	c.Engine.SetExactRelay("FI", "fi:443", relay)
	for i := 1; i <= 4; i++ {
		c.Selector.Observe(optimizer.RouteMeasurement{RouteID: "FI", RouteAddress: "fi:443", Network: network, Available: true, ObservedAt: now.Add(time.Duration(i-5) * time.Second), RTT: 25 * time.Millisecond, Samples: 5, Stability: 1})
	}
	lookup := func(ctx context.Context, host string, open browserproxy.DNSOpen) (browserproxy.DNSAnswer, error) {
		conn, err := open(ctx, relay.doh)
		if err != nil {
			return browserproxy.DNSAnswer{}, err
		}
		conn.Close()
		return browserproxy.DNSAnswer{Addresses: []netip.Addr{relay.origin.Addr()}}, nil
	}
	conn, err := c.openWarzoneOrigin(context.Background(), netip.MustParseAddrPort("127.0.0.1:56123"), browserproxy.Owner{PID: 7, Exe: "cod.exe"}, warzoneDomains[0], lookup)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if bad.calls.Load() != 1 || len(relay.targets) != 2 || relay.targets[0] != relay.doh || relay.targets[1] != relay.origin {
		t.Fatal(bad.calls.Load(), relay.targets)
	}
}

func TestWarzoneHostsRetriesSharingViolation(t *testing.T) {
	for _, transient := range []bool{true, false} {
		t.Run(map[bool]string{true: "temporary", false: "persistent"}[transient], func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "hosts")
			original := []byte("127.0.0.1 localhost\r\n")
			if err := os.WriteFile(file, original, 0600); err != nil {
				t.Fatal(err)
			}
			name, err := windows.UTF16PtrFromString(file)
			if err != nil {
				t.Fatal(err)
			}
			handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			closed := false
			defer func() {
				if !closed {
					windows.CloseHandle(handle)
				}
			}()
			done := make(chan error, 1)
			flushes := 0
			go func() { done <- updateWarzoneHosts(file, true, func() error { flushes++; return nil }) }()
			if transient {
				select {
				case err := <-done:
					t.Fatalf("повтор завершился до освобождения файла: %v", err)
				case <-time.After(250 * time.Millisecond):
				}
				windows.CloseHandle(handle)
				closed = true
			}
			err = <-done
			data, readErr := os.ReadFile(file)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if transient {
				if err != nil || flushes != 1 || !bytes.Contains(data, []byte(warzoneBegin)) {
					t.Fatal(err, flushes)
				}
				if err := updateWarzoneHosts(file, false, func() error { return nil }); err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || flushes != 0 || !bytes.Equal(data, original) {
				t.Fatal(err, flushes, string(data))
			}
			files, err := filepath.Glob(filepath.Join(filepath.Dir(file), ".veliq-warzone-*"))
			if err != nil || len(files) != 0 {
				t.Fatal("остатки временных файлов", files, err)
			}
		})
	}
}
