package clientservice

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"
)

// ProxyFromEnvironment caches its first decision. Use fresh clients in separate
// processes, with no inherited proxy settings and no external network access.
func TestPauseChildProcess(t *testing.T) {
	for _, tc := range []struct{ exe, host string }{
		{"voice.exe", "example.com"}, {"Discord.exe", "discord.com"},
		{"chrome.exe", "gemini.google.com"}, {"codex.exe", "chatgpt.com"},
	} {
		t.Run(tc.exe, func(t *testing.T) {
			testContinuityWebSocketPause(t, tc.exe, tc.host, tc.host != "example.com", childProxy)
		})
	}
}

func runPauseChild(t *testing.T, mode, addr, host string, cert []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestPauseChildHelper$")
	cmd.Env = []string{"VELIQ_TEST_MODE=" + mode, "VELIQ_TEST_ADDR=" + addr, "VELIQ_TEST_HOST=" + host, "VELIQ_TEST_CERT=" + base64.StdEncoding.EncodeToString(cert), "GORACE=atexit_sleep_ms=0"}
	if mode != "unset" {
		cmd.Env = append(cmd.Env, "HTTPS_PROXY=http://"+addr)
	}
	if mode == "excluded" {
		cmd.Env = append(cmd.Env, "NO_PROXY="+host)
	}
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("%s: %v %s", mode, e, out)
	}
}

func TestPauseChildHelper(t *testing.T) {
	mode := os.Getenv("VELIQ_TEST_MODE")
	if mode == "" {
		t.Skip("subprocess only")
	}
	addr, host := os.Getenv("VELIQ_TEST_ADDR"), os.Getenv("VELIQ_TEST_HOST")
	ip, _, err := net.SplitHostPort(addr)
	if err != nil || !net.ParseIP(ip).IsLoopback() {
		t.Fatal("expected loopback")
	}
	raw, err := base64.StdEncoding.DecodeString(os.Getenv("VELIQ_TEST_CERT"))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	blocked := errors.New("fixture prevented non-proxy dial")
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, dest string) (net.Conn, error) {
			if dest != addr {
				return nil, blocked
			}
			return (&net.Dialer{}).DialContext(ctx, network, dest)
		}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	res, err := client.Get("https://" + host + "/child")
	if res != nil {
		defer res.Body.Close()
	}
	if mode != "proxy" {
		if !errors.Is(err, blocked) {
			t.Fatal("missing direct-dial control", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 64))
	if err != nil || res.StatusCode != 200 || string(data) != "fixture-reply" {
		t.Fatal("missing end-to-end response", err)
	}
}
