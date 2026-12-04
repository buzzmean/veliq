//go:build linux && amd64

package fireturnlab

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/relayartifact"
	"github.com/buzzmean/veliq/core/security"
)

const node = "fixture-fi"
const platform = "linux-amd64"
const role = "VELIQ_RETURN_LAB_ROLE"
const window = 3 * time.Second

var errBadBaseline = errors.New("retained signed baseline rejected")

type config struct {
	Endpoint  string
	PublicKey string
}
type record struct {
	Phase  string
	PID    uint32
	SHA256 string
	Birth  string
}
type worker struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
}

func durable(dir, basename string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".stage-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(dir, basename)); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func load(dir, basename string, out any) error {
	p, err := os.ReadFile(filepath.Join(dir, basename))
	if err != nil {
		return err
	}
	return security.Parse(p, out)
}

func launch(dir string, cfg config, which string, pub ed25519.PublicKey, step string) (*worker, relayartifact.Witness, error) {
	var zero relayartifact.Witness
	path := filepath.Join(dir, which+".elf")
	signed, err := os.ReadFile(filepath.Join(dir, which+".signed.json"))
	if err != nil {
		return nil, zero, err
	}
	keys := map[string]ed25519.PublicKey{"fixture-release": pub}
	m, err := relayartifact.VerifyManifest(keys, signed, node, platform)
	if err != nil {
		return nil, zero, err
	}
	if err = relayartifact.VerifyFile(path, m); err != nil {
		return nil, zero, err
	}
	cmd := exec.Command(path, "-test.run=^TestReturnLabHelper$")
	cmd.Env = append(os.Environ(), role+"=worker", "VELIQ_RETURN_LAB_DIR="+dir, "VELIQ_RETURN_LAB_VARIANT="+which)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	pipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, zero, err
	}
	if err = cmd.Start(); err != nil {
		pipe.Close()
		return nil, zero, err
	}
	child := &worker{cmd: cmd, stdin: pipe}
	challenge, err := security.NewID()
	if err != nil {
		child.stop()
		return nil, zero, err
	}
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) {
		w, err := relayartifact.Observe(uint32(cmd.Process.Pid), path, signed, keys, relayartifact.Witness{Node: node, Address: cfg.Endpoint, Step: step, Challenge: challenge, RegistryVersion: 1}, platform)
		if err == nil {
			return child, w, nil
		}
		time.Sleep(15 * time.Millisecond)
	}
	child.stop()
	return nil, zero, errors.New("signed running executable or UDP ownership not verified")
}
func (w *worker) stop() {
	if w == nil {
		return
	}
	_ = w.stdin.Close()
	_ = w.cmd.Process.Kill()
	_ = w.cmd.Wait()
}

func guarded(dir string, cfg config) error {
	pub, err := security.DecodePublicKey(cfg.PublicKey)
	if err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "watchdog.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	var active *worker
	defer func() { active.stop() }()
	mark := func(phase string, w relayartifact.Witness) error {
		return durable(dir, "state.json", record{Phase: phase, PID: w.PID, SHA256: w.SHA256, Birth: w.Birth})
	}
	var previous record
	stateErr := load(dir, "state.json", &previous)
	if stateErr != nil && !os.IsNotExist(stateErr) {
		return stateErr
	}
	// Restart burns the trial even if its old deadline has not expired.
	recovering := stateErr == nil
	firstPhase := "BASELINE"
	if recovering {
		firstPhase = "RETURNED"
	}
	restore := func(phase string) error {
		// Closed marker is durable before signalling the new process.
		hold := "HOLD"
		if active != nil {
			hold = "RETURNING_CLOSED"
		}
		if err := mark(hold, relayartifact.Witness{}); err != nil {
			active.stop()
			active = nil
			return err
		}
		// In the lab only, leave the new worker alive briefly so the test
		// can prove the gate is closed before the process is replaced.
		if active != nil {
			time.Sleep(350 * time.Millisecond)
		}
		active.stop()
		active = nil
		p, w, err := launch(dir, cfg, "old", pub, "restore")
		if err != nil {
			if e := mark("BLOCKED_BAD_BASELINE", relayartifact.Witness{}); e != nil {
				return e
			}
			return fmt.Errorf("%w: %v", errBadBaseline, err)
		}
		active = p
		return mark(phase, w)
	}
	if err = restore(firstPhase); err != nil {
		return err
	}
	if recovering {
		for {
			time.Sleep(time.Hour)
		}
	}
	for {
		var requested bool
		err = load(dir, "request.json", &requested)
		if err == nil && requested {
			break
		}
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		time.Sleep(15 * time.Millisecond)
	}
	// Start deadline before touching existing service. It belongs to the guard.
	deadline := time.Now().Add(window)
	if err = mark("ARMED_CLOSED", relayartifact.Witness{}); err != nil {
		return err
	}
	active.stop()
	active = nil
	p, w, err := launch(dir, cfg, "new", pub, "commit")
	if err != nil {
		_ = restore("RETURNED")
		return err
	}
	active = p
	if !time.Now().Before(deadline) {
		return restore("RETURNED")
	}
	if err = mark("OPEN_NEW", w); err != nil {
		return err
	}
	time.Sleep(time.Until(deadline))
	if err = restore("RETURNED"); err != nil {
		return err
	}
	for {
		time.Sleep(time.Hour)
	}
}

func fixtureWorker(dir string, cfg config) error {
	addr, e := netip.ParseAddrPort(cfg.Endpoint)
	if e != nil || addr.Addr().String() != "127.0.0.1" {
		return errors.New("loopback required")
	}
	c, e := net.ListenPacket("udp4", addr.String())
	if e != nil {
		return e
	}
	defer c.Close()
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); _ = c.Close() }()
	buf := make([]byte, 32)
	for {
		n, peer, e := c.ReadFrom(buf)
		if e != nil {
			return nil
		}
		if string(buf[:n]) != "fixture-payload" {
			continue
		}
		var r record
		which := os.Getenv("VELIQ_RETURN_LAB_VARIANT")
		if load(dir, "state.json", &r) == nil && r.Phase == "OPEN_NEW" && r.PID == uint32(os.Getpid()) && which == "new" {
			_, _ = c.WriteTo([]byte("new-admitted"), peer)
		}
	}
}

func TestReturnLabHelper(t *testing.T) {
	r := os.Getenv(role)
	if r == "" {
		return
	}
	dir := os.Getenv("VELIQ_RETURN_LAB_DIR")
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		t.Fatal("private lab directory required")
	}
	var cfg config
	if err = load(dir, "config.json", &cfg); err != nil {
		t.Fatal(err)
	}
	a, err := netip.ParseAddrPort(cfg.Endpoint)
	if err != nil || a.Addr().String() != "127.0.0.1" {
		t.Fatal("synthetic loopback only")
	}
	switch r {
	case "guard":
		err = guarded(dir, cfg)
	case "worker":
		err = fixtureWorker(dir, cfg)
	case "operator":
		err = durable(dir, "request.json", true)
		if err == nil {
			for {
				time.Sleep(time.Hour)
			}
		}
	default:
		err = errors.New("unknown fixture helper")
	}
	if errors.Is(err, errBadBaseline) {
		fmt.Println("BLOCKED: retained signed baseline rejected")
		return
	}
	if err != nil {
		t.Fatal(err)
	}
}

func child(t *testing.T, dir, which string) *exec.Cmd {
	t.Helper()
	bin, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(bin, "-test.run=^TestReturnLabHelper$")
	cmd.Env = append(os.Environ(), role+"="+which, "VELIQ_RETURN_LAB_DIR="+dir)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	return cmd
}
func reap(cmd *exec.Cmd) {
	if cmd != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
}

func await(t *testing.T, dir, phase string, timeout time.Duration) record {
	t.Helper()
	end := time.Now().Add(timeout)
	var last record
	for time.Now().Before(end) {
		if load(dir, "state.json", &last) == nil && last.Phase == phase {
			return last
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("want %s, got %+v", phase, last)
	return record{}
}

func canPass(addr string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	c, e := (&net.Dialer{}).DialContext(ctx, "udp", addr)
	if e != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(150 * time.Millisecond))
	if _, e = c.Write([]byte("fixture-payload")); e != nil {
		return false
	}
	buf := make([]byte, 32)
	n, e := c.Read(buf)
	return e == nil && string(buf[:n]) == "new-admitted"
}

func TestAutonomousReturnFI(t *testing.T) {
	if os.Getenv("VELIQ_RETURN_LAB_OVERLAY") != "1" {
		t.Skip("use the dedicated loopback lab runner")
	}
	for _, scenario := range []string{"operator-killed", "watchdog-killed-restart", "tampered-old-denies", "completed-restart-keeps-closed"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := sock.LocalAddr().String()
			sock.Close()
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			cfg := config{addr, base64.RawURLEncoding.EncodeToString(pub)}
			if err = durable(dir, "config.json", cfg); err != nil {
				t.Fatal(err)
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(exe)
			if err != nil {
				t.Fatal(err)
			}
			var old relayartifact.Identity
			for i, which := range []string{"old", "new"} {
				b := append(append([]byte(nil), raw...), []byte("loopback-fi-fixture-"+which)...)
				sum := sha256.Sum256(b)
				identity := relayartifact.Identity{SourceCommit: strings.Repeat(fmt.Sprint(i+1), 40), SHA256: hex.EncodeToString(sum[:]), Bytes: uint64(len(b))}
				if which == "old" {
					old = identity
				}
				m := relayartifact.Manifest{Schema: 1, Node: node, Platform: platform, Component: "relay", Identity: identity}
				sig, e := security.Sign(relayartifact.ManifestDomain, "fixture-release", key, m)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(filepath.Join(dir, which+".signed.json"), sig, 0400); e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(filepath.Join(dir, which+".elf"), b, 0500); e != nil {
					t.Fatal(e)
				}
			}
			guard := child(t, dir, "guard")
			defer func() { reap(guard) }()
			baseline := await(t, dir, "BASELINE", 3*time.Second)
			if baseline.SHA256 != old.SHA256 || canPass(addr) {
				t.Fatal("fixture baseline unsafe")
			}
			op := child(t, dir, "operator")
			defer func() { reap(op) }()
			live := await(t, dir, "OPEN_NEW", 3*time.Second)
			if live.SHA256 == old.SHA256 || !canPass(addr) {
				t.Fatal("window not genuinely live")
			}
			if err := op.Process.Kill(); err != nil {
				t.Fatal("operator not alive before the fault", err)
			}
			var killed *exec.ExitError
			if err := op.Wait(); !errors.As(err, &killed) || !killed.Sys().(syscall.WaitStatus).Signaled() {
				t.Fatal("operator did not die by signal", err)
			}
			op = nil
			t.Logf("operator gone; separate guard confirmed new PID %d and one admitted loopback packet", live.PID)
			switch scenario {
			case "watchdog-killed-restart":
				reap(guard)
				guard = nil
				until := time.Now().Add(time.Second)
				for canPass(addr) && time.Now().Before(until) {
					time.Sleep(10 * time.Millisecond)
				}
				if canPass(addr) {
					t.Fatal("child still admits after supervisor killed")
				}
				guard = child(t, dir, "guard")
			case "tampered-old-denies":
				path := filepath.Join(dir, "old.elf")
				if err = os.Chmod(path, 0700); err != nil {
					t.Fatal(err)
				}
				f, err := os.OpenFile(path, os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = f.WriteAt([]byte{0}, 0); err != nil {
					t.Fatal(err)
				}
				f.Close()
				await(t, dir, "BLOCKED_BAD_BASELINE", 5*time.Second)
				if canPass(addr) {
					t.Fatal("tampered baseline allowed traffic")
				}
				t.Log("damaged old image refused; admission closed")
				return
			}
			if scenario == "operator-killed" {
				await(t, dir, "RETURNING_CLOSED", 5*time.Second)
				if syscall.Kill(int(live.PID), 0) != nil || canPass(addr) || syscall.Kill(int(live.PID), 0) != nil {
					t.Fatal("admission was not proven closed while the new relay was still running")
				}
				t.Log("admission closed before replacement, while new PID still alive")
			}
			returned := await(t, dir, "RETURNED", 5*time.Second)
			if returned.SHA256 != old.SHA256 || returned.Birth == "" || returned.PID == live.PID || canPass(addr) {
				t.Fatal("wrong restored executable, missing ownership or admission reopened", returned)
			}
			t.Logf("old signature, PID %d and UDP ownership verified; admission remains closed", returned.PID)
			if scenario == "completed-restart-keeps-closed" {
				reap(guard)
				guard = child(t, dir, "guard")
				end := time.Now().Add(3 * time.Second)
				for time.Now().Before(end) {
					var next record
					if load(dir, "state.json", &next) == nil && next.Phase == "RETURNED" && next.Birth != returned.Birth && next.SHA256 == old.SHA256 {
						if canPass(addr) {
							t.Fatal("stale request reopened admission")
						}
						return
					}
					time.Sleep(15 * time.Millisecond)
				}
				t.Fatal("supervisor did not restore old after repeat start")
			}
		})
	}
}
