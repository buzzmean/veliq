package controlclient

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func unusedPrimaryPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_, p, err := net.SplitHostPort(l.Addr().String())
	if err != nil || port == 0 {
		t.Fatalf("primary port: %q, %v", p, err)
	}
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func fallbackTestCA(t *testing.T, s *httptest.Server) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: s.Certificate().Raw,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestFallbackTLSHostAndPostOnce(t *testing.T) {
	origin := net.JoinHostPort("127.0.0.1", unusedPrimaryPort(t))
	var calls atomic.Int32
	var redirected atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != origin {
			t.Errorf("Host was rewritten: %q", r.Host)
		}
		switch r.URL.Path {
		case "/ticket":
			calls.Add(1)
			body, err := io.ReadAll(r.Body)
			if err != nil || r.Method != http.MethodPost || string(body) != "test-ticket-payload" {
				t.Errorf("request changed: %q %q %v", r.Method, body, err)
			}
			w.WriteHeader(http.StatusCreated)
		case "/jump":
			http.Redirect(w, r, "/should-not-follow", http.StatusFound)
		default:
			redirected.Add(1)
		}
	}))
	defer s.Close()
	c, err := HTTPSClientWithFallback(fallbackTestCA(t, s), "https://"+origin, s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	res, err := c.Post("https://"+origin+"/ticket", "application/json", strings.NewReader("test-ticket-payload"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusCreated || calls.Load() != 1 {
		t.Fatalf("POST expected once: status %d, count %d", res.StatusCode, calls.Load())
	}
	if _, err := c.Get("https://" + origin + "/jump"); err == nil || redirected.Load() != 0 {
		t.Fatalf("redirect followed: %v, count %d", err, redirected.Load())
	}
}

func TestFallbackRejectsWrongTLSName(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		calls.Add(1)
	}))
	defer s.Close()
	// The fixture certificate covers 127.0.0.1, not 127.0.0.2.
	origin := "https://" + net.JoinHostPort("127.0.0.2", unusedPrimaryPort(t))
	c, err := HTTPSClientWithFallback(fallbackTestCA(t, s), origin, s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	if _, err := c.Get(origin); err == nil || !strings.Contains(err.Error(), "certificate") || calls.Load() != 0 {
		t.Fatalf("wrong TLS name was not rejected before HTTP: %v, calls %d", err, calls.Load())
	}
}

func TestFallbackDisabledAndInvalid(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		calls.Add(1)
	}))
	defer s.Close()
	ca := fallbackTestCA(t, s)
	origin := "https://" + net.JoinHostPort("127.0.0.1", unusedPrimaryPort(t))
	c, err := HTTPSClientWithFallback(ca, origin, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	if _, err := c.Get(origin); err == nil || calls.Load() != 0 {
		t.Fatalf("unexpected connection when disabled: %v, calls %d", err, calls.Load())
	}
	for _, addr := range []string{"https://127.0.0.1:443", "127.0.0.1:0", "224.0.0.1:443", strings.TrimPrefix(origin, "https://")} {
		if _, err := HTTPSClientWithFallback(ca, origin, addr); err == nil {
			t.Errorf("invalid alternate accepted: %q", addr)
		}
	}
}

func TestRaceUsesBackupForHungPrimaryAndClosesLoser(t *testing.T) {
	seen := make(chan struct{})
	loser, loserPeer := net.Pipe()
	defer loserPeer.Close()
	winner, winnerPeer := net.Pipe()
	defer winnerPeer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "primary" {
			close(seen)
			<-ctx.Done()
			// A dial can race cancellation and still hand back a socket.
			return loser, nil
		}
		<-seen
		return winner, nil
	}
	got, err := raceControlPlaneTLS(ctx, dial, "tcp", "primary", "backup", time.Millisecond)
	if err != nil || got != winner {
		t.Fatalf("wrong winner: %v %v", got, err)
	}
	defer got.Close()
	if err := loserPeer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := loserPeer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("losing socket not closed: %v", err)
	}
}

func TestRacePrimaryWinsWithoutStartingBackup(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	var backup atomic.Bool
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "backup" {
			backup.Store(true)
			return nil, errors.New("backup started")
		}
		return a, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := raceControlPlaneTLS(ctx, dial, "tcp", "primary", "backup", time.Second)
	if c != nil {
		c.Close()
	}
	if c != a || err != nil || backup.Load() {
		t.Fatalf("fast direct path changed: %v %v backup=%t", c, err, backup.Load())
	}
	cancel()
	if _, err := raceControlPlaneTLS(ctx, dial, "tcp", "primary", "backup", time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context: %v", err)
	}
}

func TestFallbackWhenPrimaryTCPAcceptsButTLSHangs(t *testing.T) {
	primary, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer primary.Close()
	accepted, closed := make(chan struct{}), make(chan struct{})
	go func() {
		conn, err := primary.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		close(accepted)
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		_, err = io.Copy(io.Discard, conn)
		if err == nil {
			close(closed)
		}
	}()
	var posts atomic.Int32
	backup := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != primary.Addr().String() {
			t.Errorf("wrong Host %q", r.Host)
		}
		if r.Method == http.MethodPost {
			posts.Add(1)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer backup.Close()
	origin := "https://" + primary.Addr().String()
	client, err := HTTPSClientWithFallback(fallbackTestCA(t, backup), origin, backup.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequest(http.MethodPost, origin+"/ticket", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res, err := client.Do(req.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusCreated || posts.Load() != 1 {
		t.Fatalf("want 201 once, got %d %d", res.StatusCode, posts.Load())
	}
	select {
	case <-accepted:
	default:
		t.Fatal("primary TCP never accepted")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("losing primary TLS socket was not closed")
	}
}
