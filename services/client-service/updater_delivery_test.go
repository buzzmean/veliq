package clientservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/release"
)

type updateTransport func(*http.Request) (*http.Response, error)

func (f updateTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func updateResponse(status int, content string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(content))}
}

func TestUpdaterRecoversDirectAfterDownloadFailure(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, launches := newTestUpdater(t, updateFixture(t, 887, key, []byte("setup")), pub, "715")
	u.managedPolicy = func() (bool, error) { return false, nil }
	original := u.http.Transport
	blocked := true
	u.http = &http.Client{Transport: updateTransport(func(r *http.Request) (*http.Response, error) {
		if blocked && r.URL.Path == "/s" {
			return updateResponse(503, ""), nil
		}
		return original.RoundTrip(r)
	})}
	relayCalls := 0
	u.relay = &http.Client{Transport: updateTransport(func(r *http.Request) (*http.Response, error) {
		relayCalls++
		return nil, errors.New("relay offline")
	})}
	u.check(context.Background())
	if s := u.snapshot(); s.State != "DOWNLOAD_FAILED" || s.Via != "direct" || relayCalls != 0 {
		t.Fatal(s, relayCalls)
	}
	blocked = false
	u.check(context.Background())
	if s := u.snapshot(); s.State != "READY" || s.Via != "direct" || relayCalls != 1 || len(*launches) != 0 {
		t.Fatal(s, relayCalls, len(*launches))
	}
}

func TestSilentUpdateMetadataRecovery(t *testing.T) {
	u, _ := silentReleaseFixture(t, release.SilentDomain, false)
	origin := u.http.Transport
	var routes []string
	failed := true
	route := func(name string) *http.Client {
		return &http.Client{Transport: updateTransport(func(r *http.Request) (*http.Response, error) {
			routes = append(routes, name+r.URL.Path)
			if failed && name == "D" && r.URL.Path == "/manifest" {
				return updateResponse(502, ""), nil
			}
			return origin.RoundTrip(r)
		})}
	}
	u.http, u.relay = route("D"), route("R")
	starts := 0
	u.launchManaged = func(string) error { starts++; return nil }
	u.check(context.Background())
	if s := u.snapshot(); s.State != "WAITING_SAFE_WINDOW" || s.Via != "relay" || starts != 0 ||
		claimedOrUnreadable(u.attemptPath(120)) || strings.Join(routes, " ") != "D/latest D/manifest R/manifest R/setup" {
		t.Fatal(s, routes, starts)
	}
	// A new scheduled check should try direct again and reuse the verified file.
	u.silent.lastCheck = time.Now().Add(-2 * time.Hour)
	failed, routes = false, nil
	u.silent.safe = func() bool { return true }
	u.check(context.Background())
	u.check(context.Background())
	if s := u.snapshot(); s.State != "INSTALLING" || s.Via != "direct" || starts != 1 ||
		strings.Join(routes, " ") != "D/latest D/manifest" {
		t.Fatal(s, routes, starts)
	}
}

func TestUpdaterBoundsMetadataRetry(t *testing.T) {
	for _, status := range []int{401, 403, 404, 429, 502, 503, 504} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			u := newUpdater(nil, t.TempDir(), nil)
			calls := 0
			client := &http.Client{Transport: updateTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if deadline, ok := r.Context().Deadline(); !ok || time.Until(deadline) > 30*time.Second {
					t.Fatal("metadata timeout")
				}
				return updateResponse(status, ""), nil
			})}
			u.http, u.relay = client, client
			_, err := u.get(context.Background(), "https://updates.invalid/latest", 1024)
			want := 1
			if status >= 500 {
				want = 2
			}
			if err == nil || err.Error() != fmt.Sprintf("UPDATE_SOURCE_HTTP_%d", status) || calls != want {
				t.Fatal(err, calls)
			}
		})
	}
	for _, kind := range []string{"cancelled", "certificate", "signature"} {
		t.Run(kind, func(t *testing.T) {
			u, _ := silentReleaseFixture(t, release.Domain, false)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			u.relay = &http.Client{Transport: updateTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("unexpected fallback")
				return nil, nil
			})}
			if kind != "signature" {
				u.http = &http.Client{Transport: updateTransport(func(*http.Request) (*http.Response, error) {
					if kind == "cancelled" {
						cancel()
						return nil, context.Canceled
					}
					return nil, &tls.CertificateVerificationError{Err: errors.New("untrusted")}
				})}
			}
			u.check(ctx)
			if s := u.snapshot(); s.State != "CHECK_FAILED" || (kind == "signature" && s.Error != "UPDATE_SIGNATURE_INVALID") {
				t.Fatal(s)
			}
		})
	}
}

func TestUpdaterRejectedRange(t *testing.T) {
	const payload = "verified setup"
	m := release.Manifest{Build: 887, SetupSize: int64(len(payload)), SetupSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))}
	for _, next := range []int{200, 206, 416, 503} {
		t.Run(fmt.Sprint(next), func(t *testing.T) {
			u := newUpdater(nil, t.TempDir(), nil)
			dir := filepath.Join(u.dir, "updates")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			part := filepath.Join(dir, "VELIQ-Setup-887.exe.part")
			if err := os.WriteFile(part, []byte(payload[:3]), 0600); err != nil {
				t.Fatal(err)
			}
			var ranges []string
			u.http = &http.Client{Transport: updateTransport(func(r *http.Request) (*http.Response, error) {
				ranges = append(ranges, r.Header.Get("Range"))
				if len(ranges) == 1 {
					return updateResponse(416, ""), nil
				}
				if len(ranges) > 2 {
					t.Fatal("unbounded retry")
				}
				return updateResponse(next, payload), nil
			})}
			got, err := u.download(context.Background(), "https://updates.invalid/setup", m, false)
			if len(ranges) != 2 || ranges[0] != "bytes=3-" || ranges[1] != "" {
				t.Fatal(ranges)
			}
			if next == 200 {
				if ok, checkErr := fileMatches(got, m); err != nil || checkErr != nil || !ok {
					t.Fatal(err, checkErr, ok)
				}
			} else if b, readErr := os.ReadFile(part); err == nil || readErr != nil || !bytes.Equal(b, []byte(payload[:3])) {
				t.Fatal("partial file not preserved", err, readErr)
			}
		})
	}
}
