package clientservice

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestContinuityHostsRoundTrip(t *testing.T) {
	names := []string{"discord.com", "gemini.google.com"}
	for _, base := range [][]byte{nil, []byte("\xef\xbb\xbf# original\n127.0.0.1 localhost\r\n# end"), []byte("# no newline")} {
		original, err := warzoneHosts(base, true)
		if err != nil {
			t.Fatal(err)
		}
		on, err := continuityHosts(original, names)
		if err != nil || !bytes.Contains(on, []byte("127.0.88.2 gemini.google.com")) {
			t.Fatal("missing names")
		}
		twice, err := continuityHosts(on, names)
		if err != nil || !bytes.Equal(on, twice) {
			t.Fatal("not idempotent")
		}
		off, err := continuityHosts(on, nil)
		if err != nil || !bytes.Equal(off, original) {
			t.Fatal("changed original")
		}
		only, err := warzoneHosts(on, false)
		if err != nil {
			t.Fatal(err)
		}
		off, err = continuityHosts(only, nil)
		if err != nil || !bytes.Equal(off, base) {
			t.Fatal("cleanup order matters")
		}
	}
}

func TestContinuityHostsConflicts(t *testing.T) {
	names := []string{"discord.com"}
	for _, bad := range []string{"127.0.0.1 alias DISCORD.COM.", "127.0.88.1 unrelated", continuityBegin, continuityEnd, continuityBegin + "\r\nunrelated\r\n" + continuityEnd + "\r\n", "\x00"} {
		if out, e := continuityHosts([]byte(bad), names); e == nil || out != nil {
			t.Fatal("conflict accepted")
		}
	}
	b, _ := continuityBlock(names)
	for _, bad := range [][]byte{append(bytes.Clone(b), b...), bytes.ReplaceAll(b, []byte("discord.com"), []byte("unrelated.test")), bytes.ReplaceAll(b, []byte("127.0.88.1"), []byte("127.0.88.2"))} {
		if out, e := continuityHosts(bad, nil); e == nil || out != nil {
			t.Fatal("unowned contents removed")
		}
	}
	for _, invalid := range [][]string{{"discord.com", "discord.com"}, {"foo.test"}, {"*.discord.com"}, {"discord.com\nfoo"}, {"127.0.0.1"}, {"localhost"}} {
		if _, e := continuityBlock(invalid); e == nil {
			t.Fatal("invalid mapping")
		}
	}
}
func continuityPilotFixture(names []string, publish func([]string) error) *continuityPilot {
	return &continuityPilot{names: names, publish: publish, start: func(parent context.Context, hosts []string) (*continuitySession, error) {
		ctx, cancel := context.WithCancel(parent)
		s := &continuitySession{ctx: ctx, cancel: cancel, addresses: map[string]netip.AddrPort{}}
		for i, host := range hosts {
			s.addresses[host] = netip.AddrPortFrom(continuityAddress(i), 443)
		}
		return s, nil
	}}
}
func TestContinuityPilotLifecycle(t *testing.T) {
	ctx := context.Background()
	var disabled *continuityPilot
	if disabled.set(ctx, true) != nil || disabled.set(ctx, false) != nil {
		t.Fatal("disabled path failed")
	}
	var calls int
	p := continuityPilotFixture([]string{"discord.com"}, func(names []string) error { calls++; return nil })
	if p.set(ctx, true) != nil || p.set(ctx, true) != nil || calls != 1 {
		t.Fatal("duplicate start")
	}
	s := p.session
	if p.set(ctx, false) != nil || p.set(ctx, false) != nil || calls != 2 || s.ctx.Err() == nil {
		t.Fatal("bad stop")
	}
	if p.set(ctx, true) != nil {
		t.Fatal("restart")
	}
	p.session.cancel()
	deadline := time.Now().Add(time.Second)
	for {
		p.mu.Lock()
		clean := p.session == nil && !p.dirty && calls == 4
		p.mu.Unlock()
		if clean {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("orphaned mapping")
		}
		time.Sleep(time.Millisecond)
	}
}
func TestContinuityPilotRollback(t *testing.T) {
	ctx := context.Background()
	failure := errors.New("simulated flush failure")
	var file []byte
	var writes int
	p := continuityPilotFixture([]string{"discord.com"}, func(names []string) error {
		writes++
		if writes == 2 {
			return failure
		}
		var err error
		file, err = continuityHosts(file, names)
		if len(names) != 0 {
			return failure
		}
		return err
	})
	if !errors.Is(p.set(ctx, true), failure) || !p.dirty || p.session != nil || len(file) == 0 {
		t.Fatal("cleanup debt lost")
	}
	if p.set(ctx, false) != nil || p.dirty || len(file) != 0 {
		t.Fatal("cleanup retry")
	}
	p.start = func(context.Context, []string) (*continuitySession, error) { return nil, failure }
	if !errors.Is(p.set(ctx, true), failure) || writes != 3 {
		t.Fatal("published despite failed bind")
	}
}

func TestContinuityPilotServiceControls(t *testing.T) {
	c, b, _ := safeFixture(t, true)
	c.settings.Automatic = false
	var file []byte
	c.continuity = continuityPilotFixture([]string{"discord.com"}, func(names []string) error {
		next, err := continuityHosts(file, names)
		if err == nil {
			file = next
		}
		return err
	})
	if _, err := c.handleOptimize(c.ctx, []byte(`{"enabled":true}`)); err != nil || len(file) == 0 {
		t.Fatal("missing startup", err)
	}
	before := bytes.Clone(file)
	now := time.Now()
	c.antiCheat.observe(c, now, []string{"bootstrapper.exe"}, nil)
	waitAntiCheatStop(t, c.antiCheat)
	if b.ready.Load() || !bytes.Equal(file, before) {
		t.Fatal("capture pause changed mapping")
	}
	if _, err := c.handleOptimize(c.ctx, []byte(`{"enabled":false}`)); err != nil || len(file) != 0 {
		t.Fatal("disable left mapping", err)
	}
}

func TestContinuityCleanupWithoutGUI(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var attempts int
	busy := errors.New("temporary lock")
	p := continuityPilotFixture([]string{"discord.com"}, func(names []string) error {
		if names == nil {
			attempts++
			if attempts < 3 {
				return busy
			}
		}
		return nil
	})
	p.repairDelay = 5 * time.Millisecond
	if p.set(ctx, true) != nil || !errors.Is(p.set(ctx, false), busy) {
		t.Fatal("expected blocked cleanup")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		p.mu.Lock()
		done := attempts == 3 && !p.dirty && p.repair == nil && p.session == nil
		p.mu.Unlock()
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no autonomous cleanup")
		}
		time.Sleep(time.Millisecond)
	}
}
func TestContinuityOldCleanupCannotRemoveNewSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var attempts int
	busy := errors.New("temporary lock")
	p := continuityPilotFixture([]string{"discord.com"}, func(names []string) error {
		if names == nil {
			attempts++
			if attempts == 1 {
				return busy
			}
		}
		return nil
	})
	p.repairDelay = 20 * time.Millisecond
	if p.set(ctx, true) != nil || !errors.Is(p.set(ctx, false), busy) || p.set(ctx, true) != nil {
		t.Fatal("could not restart")
	}
	time.Sleep(50 * time.Millisecond)
	p.mu.Lock()
	ok := attempts == 2 && p.session != nil && p.repair == nil
	p.mu.Unlock()
	if !ok {
		t.Fatal("late cleanup")
	}
	if p.set(ctx, false) != nil {
		t.Fatal("shutdown")
	}
}

func TestContinuityCleanupOwnership(t *testing.T) {
	base := []byte("# original")
	names := []string{"discord.com"}
	file, e := continuityHosts(base, names)
	if e != nil {
		t.Fatal(e)
	}
	if next, err := removeContinuitySession(file, []string{"gemini.google.com"}); next != nil || !errors.Is(err, errContinuityHosts) {
		t.Fatal("foreign mapping removed")
	}
	if next, err := removeContinuitySession(file, names); err != nil || !bytes.Equal(next, base) {
		t.Fatal("owned cleanup")
	}
}
