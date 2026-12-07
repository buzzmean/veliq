package controlclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/deviceinfo"
	"github.com/buzzmean/veliq/core/security"
)

func TestProbeObservationsUseBoundedClassesAndPreserveErrors(t *testing.T) {
	scenarios := []struct {
		err        error
		status     int
		body, want string
	}{
		{&net.DNSError{Err: "private upstream", Name: "example.test"}, 0, "", "dns"},
		{&net.OpError{Net: "tcp", Op: "dial", Err: io.ErrUnexpectedEOF}, 0, "", "tcp"},
		{tls.RecordHeaderError{}, 0, "", "tls"},
		{context.DeadlineExceeded, 0, "", "timeout"},
		{syscall.ECONNREFUSED, 0, "", "refused"},
		{nil, 503, "{}", "5xx"},
		{nil, 401, "{}", "auth"},
		{nil, 404, "{}", "unsupported"},
		{nil, 200, `{"supported":false}`, "unsupported"},
		{nil, 200, `broken`, "unknown"},
	}
	for _, tc := range scenarios {
		t.Run(tc.want, func(t *testing.T) {
			c := &Client{BaseURL: "https://example.test", HTTP: &http.Client{Transport: observationTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method != "GET" || r.URL.Path != "/api/v1/device/details" || r.Header.Get(deviceinfo.ObservationHeader) != "" {
					t.Fatalf("probe changed: %v", r)
				}
				if tc.err != nil {
					return nil, tc.err
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header)}, nil
			})}}
			baseOK, baseErr := c.SupportsDeviceMetadata(context.Background())
			ok, obs, class, err := c.ProbeDeviceMetadata(context.Background())
			if ok != baseOK || obs || class != tc.want || errors.Is(err, ErrNotSupported) != errors.Is(baseErr, ErrNotSupported) ||
				(err == nil) != (baseErr == nil) || err != nil && err.Error() != baseErr.Error() {
				t.Fatalf("class=%q, legacy=%v, observed=%v", class, baseErr, err)
			}
		})
	}
}

func TestMetadataProbeIgnoresMalformedOptionalCapability(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"supported":true,"observability_v1":{"unexpected":true}}`)
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL}
	ok, available, class, err := c.ProbeDeviceMetadata(context.Background())
	if !ok || available || class != "" || err != nil {
		t.Fatalf("optional data changed metadata availability: %v %v %q %v", ok, available, class, err)
	}
}

type observationTransport func(*http.Request) (*http.Response, error)

func (f observationTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestObservedPostKeepsLegacyBody(t *testing.T) {
	now := time.Now()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	want := deviceinfo.Observation{StartedMS: now.Add(-time.Minute).UnixMilli(), Failure: "dns", FailureMS: now.UnixMilli()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		var q deviceinfo.Request
		if err != nil || security.Parse(body, &q) != nil || q.Proof.Verify(pub, time.Now()) != nil || q.Proof.RelayID != q.Details.Audience() {
			t.Error("legacy strict parser or signature rejected body")
		}
		if o, ok := deviceinfo.ParseObservation(r.Header.Get(deviceinfo.ObservationHeader), q.Proof, pub, time.Now()); !ok || o != want {
			t.Error("missing valid optional observation")
		}
		_, _ = io.WriteString(w, `{"recorded":true}`)
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, DeviceID: "device", DeviceKey: key}
	available, ack, err := c.SendObservedDeviceMetadata(context.Background(), deviceinfo.Details{ComputerName: "PC", Version: "0.3.875"}, want)
	if available || ack || err != nil {
		t.Fatalf("legacy response changed outcome: %v %v %v", available, ack, err)
	}
}
