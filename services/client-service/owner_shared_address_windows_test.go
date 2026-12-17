//go:build windows

package clientservice

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	wp "github.com/buzzmean/veliq/platform/windows"
)

// Real TCP owner, creation time, SID and TLS. Use private test listeners for
// DNS, proxy and server. Never apply a system proxy or start the driver.
func TestSharedOwnerWindowsHTTPS(t *testing.T) {
	c, _, q := sharedOwnerFixture(t)
	self, err := wp.NewDiscovery().Lookup(uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	c.BrowserOwnerSID, err = wp.ProcessUserSID(self)
	if err != nil {
		t.Fatal(err)
	}
	c.selfExecutable = "C:/fixture/isolated-service.exe"
	origin, _ := youtubeTLSHTTPFixture(t, q.Host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.ServerName != q.Host || r.Host != q.Host {
			http.Error(w, "wrong TLS name", http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, "shared-ok")
	}))
	relay := &loopbackWSRelay{endpoint: origin.Listener.Addr().String()}
	c.Engine.SetRelay("VPS-01", relay)
	refuse := errors.New("outside fixture")
	s, err := browserproxy.Listen(c.ctx, browserproxy.Config{
		Authorize: c.authorityOwner, Plan: c.authorityPlan,
		Open: func(context.Context, browserproxy.Request, browserproxy.Plan) (net.Conn, error) { return nil, refuse },
		OpenPlan: func(ctx context.Context, r browserproxy.Request, p browserproxy.Plan) (net.Conn, browserproxy.Plan, error) {
			if r.Owner.PID != self.PID || r.Owner.Birth != self.CreationTime || p.Policy != sharedOwnerPolicy() ||
				p.SharedAddresses != 2 || p.Destination != netip.MustParseAddrPort("93.184.216.34:443") {
				return nil, p, refuse
			}
			return c.authorityOpenPlan(ctx, r, p)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u, err := url.Parse("http://" + s.Address())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	tr := &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 6 * time.Second}).Get("https://" + q.Host + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || string(b) != "shared-ok" || resp.StatusCode != http.StatusOK || relay.opens.Load() != 1 {
		t.Fatal("Windows CONNECT/TLS did not complete", resp.Status, err, relay.opens.Load())
	}
}
