package controlclient

import (
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Both endpoints are local and share the same disposable test identity.
func TestOneClientLinkCycle(t *testing.T) {
	var primaryOff, backupOff atomic.Bool
	var requests atomic.Int32
	endpoint := func(label string, off *atomic.Bool) *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := io.ReadAll(r.Body)
			if err != nil || r.Method != "POST" || string(b) != "probe" {
				t.Error("wrong request")
			}
			requests.Add(1)
			w.Header().Set("Connection", "close")
			io.WriteString(w, label)
		}))
		s.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			if off.Load() {
				return nil, errors.New("fixture link down")
			}
			return nil, nil
		}}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	p, b := endpoint("primary", &primaryOff), endpoint("backup", &backupOff)
	client, err := HTTPSClientWithFallback(fallbackTestCA(t, p), p.URL, b.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	client.Timeout = 4 * time.Second
	probe := func(want string) {
		t.Helper()
		before := requests.Load()
		r, e := client.Post(p.URL+"/probe", "text/plain", strings.NewReader("probe"))
		if e != nil {
			if want != "" || requests.Load() != before {
				t.Fatal("unexpected failed request")
			}
			return
		}
		defer r.Body.Close()
		got, e := io.ReadAll(r.Body)
		if e != nil || want == "" || string(got) != want || requests.Load() != before+1 || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			t.Fatal("unexpected route, duplicate or unverified TLS")
		}
	}
	backupOff.Store(true)
	probe("primary")
	primaryOff.Store(true)
	backupOff.Store(false)
	probe("backup")
	backupOff.Store(true)
	probe("")
	backupOff.Store(false)
	probe("backup")
	primaryOff.Store(false)
	backupOff.Store(true)
	probe("primary")
}
