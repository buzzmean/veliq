//go:build linux && veliq_isolated_auto_lab

package controlplane

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	clientservice "github.com/buzzmean/veliq/services/client-service"
)

func TestIsolatedOrdinaryAutoSelectsFIAndForwardsHTTPS(t *testing.T) {
	// The external-looking target passes the normal AUTO guard. A separate
	// fail-closed Go overlay maps only that exact relay dial to loopback.
	const labAddr = "93.184.216.34"
	const origin = "fi-test.example.org"
	const localDB = "postgresql://veliq_lab@127.0.0.1:35437/postgres?sslmode=disable"
	if os.Getenv("VELIQ_TEST_DATABASE_URL") != localDB {
		t.Fatal("expected isolated fixture database, refusing other DSNs")
	}
	if os.Getenv("VELIQ_LAB_OVERLAY") != "1" {
		t.Fatal("run the lab script, not a standard binary")
	}
	f := newPilotFixtureWithOrigin(t, origin, labAddr+":443")
	id := f.authorize(time.Minute)
	receipts := make(chan browserproxy.Record, 8)
	s, snapshot, cleanup, err := clientservice.NewIsolatedAutoLabProxy(context.Background(), f.clients[f.scope.Device], f.tls[f.scope.Device], f.keys, id, origin, f.scope, receipts)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	proxyURL, err := url.Parse("http://" + s.Address())
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: f.roots,
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("fixture no redirects")
	}}
	res, err := client.Get("https://" + origin + "/actual-auto-connect")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	tr.CloseIdleConnections()
	if err != nil || res.StatusCode != 200 || string(body) != "fixture-origin-https" || f.originHits.Load() != 1 {
		t.Fatalf("status=%d body=%q hits=%d error=%v", res.StatusCode, body, f.originHits.Load(), err)
	}
	select {
	case r := <-receipts:
		if r.Plan.Policy.Source != "isolated_pilot_auto" || r.Plan.Policy.RelayID != f.scope.Node || r.Sent == 0 || r.Received == 0 {
			t.Fatalf("AUTO proof missing: source=%s node=%s sent=%d received=%d", r.Plan.Policy.Source, r.Plan.Policy.RelayID, r.Sent, r.Received)
		}
		t.Logf("HTTP 200: source=%s node=%s proxy_sent=%d proxy_received=%d", r.Plan.Policy.Source, r.Plan.Policy.RelayID, r.Sent, r.Received)
	case <-time.After(4 * time.Second):
		t.Fatal("missing proxy receipt")
	}
	tcp, rx, tx := f.r.Metrics.TCPConnections.Load(), f.r.Metrics.RXBytes.Load(), f.r.Metrics.TXBytes.Load()
	if tcp != 1 || rx == 0 || tx == 0 {
		t.Fatalf("expected one actual FI flow and both byte directions: tcp=%d rx=%d tx=%d", tcp, rx, tx)
	}
	stop := time.Now().Add(2 * time.Second)
	for {
		direct, restored := snapshot()
		if direct == 1 && restored && f.r.Metrics.Flows.Load() == 0 && f.r.Metrics.Sessions.Load() == 0 {
			break
		}
		if time.Now().After(stop) {
			t.Fatalf("direct=%d budget_restored=%t flows=%d sessions=%d", direct, restored, f.r.Metrics.Flows.Load(), f.r.Metrics.Sessions.Load())
		}
		time.Sleep(time.Millisecond)
	}
	if f.unchanged() != f.before {
		t.Fatal("ordinary registry changed")
	}
	t.Logf("one FI TCP flow: rx=%d tx=%d, client permits and idle relay restored; registry unchanged", rx, tx)
}
