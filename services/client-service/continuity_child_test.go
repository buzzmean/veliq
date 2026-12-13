package clientservice

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/buzzmean/veliq/core/browserproxy"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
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

func childCommand(t *testing.T, mode string, listener *browserproxy.Server, host string, cert []byte) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	t.Cleanup(cancel)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestPauseChildHelper$")
	addr := listener.Address()
	cmd.Env = []string{"VELIQ_TEST_MODE=" + mode, "VELIQ_TEST_ADDR=" + addr, "VELIQ_TEST_HOST=" + host, "VELIQ_TEST_CERT=" + base64.StdEncoding.EncodeToString(cert), "GORACE=atexit_sleep_ms=0"}
	if mode != "unset" {
		cmd.Env, err = continuityEnvironment(listener, cmd.Env)
		if err != nil {
			t.Fatal(err)
		}
	}
	if mode == "excluded" {
		cmd.Env = append(cmd.Env, "NO_PROXY="+host)
	}
	return cmd
}

func runPauseChild(t *testing.T, mode string, listener *browserproxy.Server, host string, cert []byte) {
	cmd := childCommand(t, mode, listener, host, cert)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("%s: %v %s", mode, e, out)
	}
}

// The parent controls only the phase. The child sees one environment at
// startup and has no access to the capture state or service internals.
func persistentChild(t *testing.T, listener *browserproxy.Server, host string, cert []byte) (func(string), uint32) {
	t.Helper()
	cmd := childCommand(t, "persistent", listener, host, cert)
	return startPhaseChild(t, cmd)
}
func startPhaseChild(t *testing.T, cmd *exec.Cmd) (func(string), uint32) {
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewScanner(output)
	t.Cleanup(func() {
		input.Close()
		for reader.Scan() {
		}
		if err := cmd.Wait(); err != nil {
			t.Error("persistent child", err)
		}
	})
	return func(phase string) {
		t.Helper()
		if _, err := fmt.Fprintln(input, phase); err != nil {
			t.Fatal(err)
		}
		if !reader.Scan() || reader.Text() != "ok "+phase {
			t.Fatalf("missing child response at %s", phase)
		}
	}, uint32(cmd.Process.Pid)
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
	if mode == "private-dns" {
		tr.Proxy = nil
		if os.Getenv("HTTPS_PROXY") != "" {
			t.Fatal("unexpected proxy")
		}
		tr.DialContext = privateClientDial(addr, host)
		in := bufio.NewScanner(os.Stdin)
		checkMiss := func(phase string) {
			if !in.Scan() || in.Text() != phase {
				t.Fatal("missing boundary")
			}
			tr.CloseIdleConnections()
			res, e := client.Get("https://" + host + "/child")
			if res != nil {
				res.Body.Close()
			}
			if !errors.Is(e, errNoPrivateAnswer) {
				t.Fatal("expected unavailable address")
			}
			fmt.Println("ok", phase)
		}
		checkMiss("unpublished")
		exchangePhases(t, client, tr, host, in)
		checkMiss("withdrawn")
		return
	}
	if mode == "persistent" {
		input := bufio.NewScanner(os.Stdin)
		exchangePhases(t, client, tr, host, input)
		return
	}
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

func exchangePhases(t *testing.T, client *http.Client, tr *http.Transport, host string, input *bufio.Scanner) {
	var previous net.Conn
	for _, phase := range []string{"before", "during", "reconnect", "after"} {
		if !input.Scan() || input.Text() != phase {
			t.Fatal("phase mismatch")
		}
		if phase == "reconnect" {
			tr.CloseIdleConnections()
		}
		var got httptrace.GotConnInfo
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { got = info }})
		req, err := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/child", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, 64))
		res.Body.Close()
		reuse := phase == "during" || phase == "after"
		if err != nil || res.StatusCode != 200 || string(data) != "fixture-reply" || got.Conn == nil || got.Reused != reuse || (got.Conn == previous) != reuse {
			t.Fatal("unexpected response or connection", phase)
		}
		previous = got.Conn
		fmt.Println("ok", phase)
	}
}
