package clientservice

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/flowpolicy"
	"github.com/buzzmean/veliq/core/profiles"
	wp "github.com/buzzmean/veliq/platform/windows"
)

type safeModeBackend struct {
	ready         atomic.Bool
	starts, stops atomic.Int32
}

func (b *safeModeBackend) Start(context.Context, wp.Classifier) error {
	b.starts.Add(1)
	b.ready.Store(true)
	return nil
}
func (b *safeModeBackend) Stop() error              { b.stops.Add(1); b.ready.Store(false); return nil }
func (b *safeModeBackend) Status() wp.CaptureStatus { return wp.CaptureStatus{Ready: b.ready.Load()} }
func safeFixture(t *testing.T, on bool) (*Controller, *safeModeBackend, *atomic.Int32) {
	t.Helper()
	c := NewForManifest(context.Background(), Manifest{AntiCheatSafeModeV1: on, AntiCheatUnloadProcesses: []string{"custom.exe"}})
	b := new(safeModeBackend)
	b.ready.Store(true)
	c.Backend = b
	c.enabled = true
	calls := new(atomic.Int32)
	if on {
		c.antiCheat.unload = func(context.Context) error {
			if b.ready.Load() {
				t.Error("SCM до закрытия захвата")
			}
			calls.Add(1)
			return nil
		}
	}
	t.Cleanup(c.Close)
	return c, b, calls
}
func TestAntiCheatUnloadKeepsProxy(t *testing.T) {
	c, b, calls := safeFixture(t, true)
	proxy, err := browserproxy.Listen(c.ctx, browserproxy.Config{
		Authorize: func(context.Context, netip.AddrPort, netip.AddrPort) (browserproxy.Owner, error) {
			return browserproxy.Owner{PID: 7, Birth: 9, Profile: "voice"}, nil
		},
		Plan: func(context.Context, browserproxy.Request) (browserproxy.Plan, error) {
			return browserproxy.Plan{Enabled: true, Policy: flowpolicy.Result{Action: flowpolicy.Direct}}, nil
		},
		Open: func(context.Context, browserproxy.Request, browserproxy.Plan) (net.Conn, error) {
			left, right := net.Pipe()
			go func() { defer right.Close(); io.Copy(right, right) }()
			return left, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.browser.mu.Lock()
	c.browser.server = proxy
	c.browser.mu.Unlock()
	conn, err := net.Dial("tcp", proxy.Address())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	fmt.Fprint(conn, "CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n")
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatal(line, err)
	}
	reader.ReadString('\n')
	check := func() {
		t.Helper()
		if _, err := conn.Write([]byte("abcd")); err != nil {
			t.Fatal(err)
		}
		var buf [4]byte
		if _, err := io.ReadFull(reader, buf[:]); err != nil || string(buf[:]) != "abcd" {
			t.Fatal(buf, err)
		}
	}
	check()
	c.antiCheat.list = func() ([]string, error) { return []string{"easyanticheat_eos.exe", "COD.EXE"}, nil }
	c.StartAntiCheatMonitor()
	s := c.Snapshot()
	if !s.AntiCheat.Active || s.AntiCheat.Mode != "driver_unloaded" || !s.AntiCheat.Unloaded || s.AntiCheat.Trigger != "cod.exe" || b.ready.Load() || calls.Load() != 1 || s.CaptureBlockedReason != "SUSPENDED_BY_ANTICHEAT" {
		t.Fatal(s.AntiCheat)
	}
	check()
	now := time.Now()
	s.BrowserPolicy.LastCheck = now
	s.BrowserPolicy.ChromeReady = true
	s.BrowserPolicy.ChromeCheckedAt = now
	if browserPolicyCleanupMask(&s, now)[0] {
		t.Fatal("watchdog снял здоровую политику Chrome")
	}
	s.BrowserPolicy.ChromeReady = false
	if !browserPolicyCleanupMask(&s, now)[0] {
		t.Fatal("watchdog пропустил отказ прокси")
	}
}
func TestAntiCheatCooldown(t *testing.T) {
	c, b, _ := safeFixture(t, true)
	a := c.antiCheat
	now := time.Now()
	for _, p := range []struct {
		at    time.Duration
		names []string
	}{{0, []string{"custom.exe"}}, {1, nil}, {5, nil}, {5, []string{"cod.exe"}}, {6, nil}, {10, nil}, {11, nil}} {
		a.observe(c, now.Add(p.at*time.Second), p.names, nil)
		if b.ready.Load() != (p.at == 11) {
			t.Fatal(p)
		}
	}
	if a.view.Load().Active || b.starts.Load() != 1 {
		t.Fatal(a.view.Load())
	}
}

func TestAntiCheatRepeatedWarzonePoll(t *testing.T) {
	c, b, unloads := safeFixture(t, true)
	for range 3 {
		c.antiCheat.observe(c, time.Now(), []string{"cod.exe"}, nil)
	}
	if unloads.Load() != 1 || b.stops.Load() != 1 || !c.Snapshot().AntiCheat.Unloaded {
		t.Fatal("expected one capture teardown per suspension")
	}
}

func TestAntiCheatStopPanicIsReported(t *testing.T) {
	if err := stopForAntiCheat(func() error { panic("backend close failed") }); err == nil {
		t.Fatal("teardown panic reported as success")
	}
}
func TestAntiCheatStrict(t *testing.T) {
	c, b, calls := safeFixture(t, true)
	id := wp.ProcessIdentity{PID: 11, CreationTime: 8, Path: `C:\Games\sample.exe`}
	if err := c.Profiles.Upsert(profiles.Profile{ID: "custom", Name: "Custom", Mode: profiles.DirectPlus, Executables: []string{id.Path}, LocalStrategyID: "custom"}); err != nil {
		t.Fatal(err)
	}
	c.antiCheat.observe(c, time.Now(), []string{"EasyAntiCheat_EOS.exe"}, nil)
	for _, proto := range []string{"tcp", "udp"} {
		d := c.Classify(id, policyTuple(proto, 4444))
		if d.Local != nil || d.GameUDP != nil || d.Deferred || d.Flow.UDPFakePrelude != 0 || !d.Route.Direct() || d.Policy.Source != "anticheat_safe_mode" {
			t.Fatal(d)
		}
	}
	if c.Snapshot().AntiCheat.Mode != "strict_bypass" || calls.Load() != 0 || b.stops.Load() != 0 || !b.ready.Load() {
		t.Fatal(c.Snapshot().AntiCheat)
	}
}
func TestAntiCheatManualOffDuringPause(t *testing.T) {
	c, b, _ := safeFixture(t, true)
	a := c.antiCheat
	now := time.Now()
	a.observe(c, now, []string{"cod.exe"}, nil)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 8 {
			a.observe(c, now, []string{"cod.exe"}, nil)
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := c.handleOptimize(c.ctx, []byte(`{"enabled":false}`)); err != nil {
			t.Error(err)
		}
	}()
	wg.Wait()
	a.observe(c, now, nil, nil)
	a.observe(c, now.Add(6*time.Second), nil, nil)
	if b.ready.Load() || b.starts.Load() != 0 || c.Snapshot().Optimizing {
		t.Fatal("неожиданный возврат после OFF")
	}
}
func TestAntiCheatDisabled(t *testing.T) {
	c, b, _ := safeFixture(t, false)
	c.StartAntiCheatMonitor()
	if c.antiCheat != nil || c.Snapshot().AntiCheat != nil || b.stops.Load() != 0 {
		t.Fatal("монитор в исходном режиме")
	}
}
func TestAntiCheatUnconfirmed(t *testing.T) {
	c, b, _ := safeFixture(t, true)
	a := c.antiCheat
	a.unload = func(context.Context) error { return errors.New("busy") }
	now := time.Now()
	a.observe(c, now, []string{"cod.exe"}, nil)
	s := c.Snapshot().AntiCheat
	if s.Unloaded || s.Mode == "driver_unloaded" || s.Error == "" {
		t.Fatal(s)
	}
	a.observe(c, now, nil, nil)
	a.observe(c, now.Add(time.Minute), nil, errors.New("scan"))
	a.observe(c, now.Add(2*time.Minute), nil, nil)
	if b.ready.Load() {
		t.Fatal("неполный снимок засчитан в cooldown")
	}
}

func TestAntiCheatLatestCaptureIntent(t *testing.T) {
	c, b, _ := safeFixture(t, true)
	a := c.antiCheat
	now := time.Now()
	for _, enable := range []bool{false, true} {
		a.observe(c, now, []string{"cod.exe"}, nil)
		if err := c.stopCapture(); err != nil {
			t.Fatal(err)
		}
		if err := c.startCapture(c.Classify, false); err == nil {
			t.Fatal("нативная подготовка во время паузы")
		}
		if enable {
			if err := c.startCapture(c.Classify, true); err != nil {
				t.Fatal(err)
			}
		}
		if b.ready.Load() {
			t.Fatal("преждевременный старт")
		}
		a.observe(c, now, nil, nil)
		a.observe(c, now.Add(6*time.Second), nil, nil)
		if b.ready.Load() != enable {
			t.Fatal("устаревшее намерение захвата")
		}
		now = now.Add(10 * time.Second)
	}
}
