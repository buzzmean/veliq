package clientservice

import (
	"bytes"
	"errors"
	"testing"
)

func TestManagedHostsFlushRetry(t *testing.T) {
	pending := hostsFlushState{}
	failed := errors.New("flush failed")
	writes, flushes := 0, 0
	write := func() error { writes++; return nil }
	flush := func() error {
		flushes++
		if flushes < 3 {
			return failed
		}
		return nil
	}
	before, after := []byte("original"), []byte("new")
	if !errors.Is(pending.commit("a", before, after, write, flush), failed) {
		t.Fatal("missing failure")
	}
	if pending.commit("b", before, before, write, flush) != nil || flushes != 1 {
		t.Fatal("unrelated flush")
	}
	if !errors.Is(pending.commit("a", after, after, write, flush), failed) {
		t.Fatal("false success on retry")
	}
	for range 2 {
		if err := pending.commit("a", after, after, write, flush); err != nil {
			t.Fatal(err)
		}
	}
	if len(pending) != 0 || writes != 1 || flushes != 3 {
		t.Fatal("wrong commit state")
	}
}
func TestManagedHostsRecoverySize(t *testing.T) {
	pending := hostsFlushState{}
	old := bytes.Repeat([]byte{'#'}, maxManagedHostsSize)
	next, err := continuityHosts(old, []string{"discord.com"})
	if err != nil {
		t.Fatal(err)
	}
	reject := func() error { t.Fatal("unexpected side effect"); return nil }
	if !errors.Is(pending.commit("a", old, next, reject, reject), errManagedHostsSize) {
		t.Fatal("oversize accepted")
	}
	if err = pending.commit("a", old, old, reject, reject); err != nil {
		t.Fatal(err)
	}
}
func TestManagedHostsLocked(t *testing.T) {
	pending := hostsFlushState{}
	locked := errors.New("locked")
	if !errors.Is(pending.commit("a", nil, []byte("new"), func() error { return locked }, func() error { t.Fatal("flush after failed replace"); return nil }), locked) || len(pending) != 0 {
		t.Fatal("false commit")
	}
}
