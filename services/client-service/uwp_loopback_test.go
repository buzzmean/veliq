package clientservice

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	wp "github.com/buzzmean/veliq/platform/windows"
)

const testStoreSID = "S-1-15-2-111-222-333-444-555-666-777"
const testOtherSID = "S-1-15-2-222-333-444-555-666-777-888"

type fakeLoopback struct {
	mu        sync.Mutex
	entries   []loopbackSID
	installed map[string]string
	sets      int
	failSet   bool
	failRead  bool
	beforeSet func()
}

func (f *fakeLoopback) Lock() (func(), error)                 { f.mu.Lock(); return f.mu.Unlock, nil }
func (f *fakeLoopback) Installed() (map[string]string, error) { return f.installed, nil }
func (f *fakeLoopback) Read() ([]loopbackSID, error) {
	if f.failRead {
		return nil, errors.New("read")
	}
	return slices.Clone(f.entries), nil
}
func (f *fakeLoopback) Set(v []loopbackSID) error {
	f.sets++
	if f.failSet {
		return errors.New("set")
	}
	f.entries = slices.Clone(v)
	if f.beforeSet != nil {
		f.beforeSet()
	}
	return nil
}
func loopbackFixture(t *testing.T) (*uwpLoopback, *fakeLoopback) {
	t.Helper()
	f := &fakeLoopback{installed: map[string]string{uwpProxyPackages[0]: testStoreSID}}
	return &uwpLoopback{path: filepath.Join(t.TempDir(), "uwp-loopback.json"), backend: f}, f
}
func TestUWPLoopbackMergeAndRollback(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(map[bool]string{true: "preexisting", false: "new"}[existing], func(t *testing.T) {
			u, f := loopbackFixture(t)
			foreign := loopbackSID{testOtherSID, 4}
			f.entries = []loopbackSID{foreign}
			if existing {
				f.entries = append(f.entries, loopbackSID{testStoreSID, 2})
			}
			original := slices.Clone(f.entries)
			if err := u.ensure(); err != nil {
				t.Fatal(err)
			}
			if len(f.entries) != 2 || !slices.Contains(f.entries, foreign) {
				t.Fatal(f.entries)
			}
			sets := f.sets
			if err := u.ensure(); err != nil || f.sets != sets {
				t.Fatal("not idempotent", err)
			}
			// A foreign addition after acquire must survive release/restart.
			late := loopbackSID{"S-1-15-2-999", 8}
			f.entries = append(f.entries, late)
			u = &uwpLoopback{path: u.path, backend: f}
			if err := u.release(); err != nil {
				t.Fatal(err)
			}
			if !sameLoopback(f.entries, append(original, late)) {
				t.Fatal(f.entries)
			}
		})
	}
}
func TestUWPLoopbackMissingPackages(t *testing.T) {
	u, f := loopbackFixture(t)
	f.installed = map[string]string{"unrelated": testOtherSID}
	if err := u.ensure(); err != nil || f.sets != 0 {
		t.Fatal(err, f.sets)
	}
	if err := u.release(); err != nil || f.sets != 0 {
		t.Fatal(err, f.sets)
	}
}
func TestUWPLoopbackFailuresPreserveOwnership(t *testing.T) {
	u, f := loopbackFixture(t)
	f.failSet = true
	if u.ensure() == nil {
		t.Fatal("missing failure")
	}
	l, err := u.readLease()
	if err != nil || len(l.Owned) != 0 {
		t.Fatal(l, err)
	}
	f.failSet = false
	if err = u.ensure(); err != nil {
		t.Fatal(err)
	}
	f.failSet = true
	if u.release() == nil {
		t.Fatal("missing cleanup failure")
	}
	l, err = u.readLease()
	if err != nil || len(l.Owned) != 1 {
		t.Fatal("lost retry state", l, err)
	}
	f.failSet = false
	if err = u.release(); err != nil {
		t.Fatal(err)
	}
}
func TestUWPLoopbackChangedAttributesAndUnknownAdditions(t *testing.T) {
	u, f := loopbackFixture(t)
	if err := u.ensure(); err != nil {
		t.Fatal(err)
	}
	f.entries[0].Attributes = 4
	if err := u.release(); err != nil || len(f.entries) != 1 {
		t.Fatal(err, f.entries)
	}
	// An addition with no confirmed journal must never be adopted on recovery.
	if err := u.ensure(); err != nil {
		t.Fatal(err)
	}
	if err := u.release(); err != nil || len(f.entries) != 1 {
		t.Fatal(err, f.entries)
	}
}
func TestUWPLoopbackReadbackMismatch(t *testing.T) {
	u, f := loopbackFixture(t)
	f.beforeSet = func() { f.entries = append(f.entries, loopbackSID{testOtherSID, 0}) }
	if u.ensure() == nil {
		t.Fatal("missing readback failure")
	}
	l, err := u.readLease()
	if err != nil || len(l.Owned) != 0 {
		t.Fatal(l, err)
	}
	if err = u.release(); err != nil || len(f.entries) != 2 {
		t.Fatal("uncertain ownership removed", err)
	}
}
func TestUWPLoopbackCorruptJournalFailsClosed(t *testing.T) {
	u, f := loopbackFixture(t)
	if err := os.WriteFile(u.path, []byte(`{"version":99}`), 0600); err != nil {
		t.Fatal(err)
	}
	if u.ensure() == nil || u.release() == nil || f.sets != 0 {
		t.Fatal("corrupt journal accepted")
	}
}
func TestUWPLoopbackProxyLifecycle(t *testing.T) {
	path, _, state, exchange := authorityLeaseFixture(t)
	original := *state
	u, f := loopbackFixture(t)
	desired := authorityFixedState("127.0.0.1:23456")
	wrapped := func(ctx context.Context, q wp.OwnerProxyCommand) (wp.OwnerProxyState, error) {
		if q.Desired != nil && *q.Desired == desired && len(f.entries) == 0 {
			t.Fatal("proxy enabled before exemption")
		}
		return exchange(ctx, q)
	}
	if err := acquireOwnerProxyState(context.Background(), path, "owner", desired, wrapped, u); err != nil {
		t.Fatal(err)
	}
	if err := releaseOwnerProxy(context.Background(), path, "owner", wrapped, u); err != nil || *state != original || len(f.entries) != 0 {
		t.Fatal(err, *state, f.entries)
	}
}
func TestUWPLoopbackForeignProxyPreserved(t *testing.T) {
	path, _, state, exchange := authorityLeaseFixture(t)
	u, f := loopbackFixture(t)
	state.Server = "foreign:1234"
	state.Flags = 3
	original := *state
	if err := acquireOwnerProxyState(context.Background(), path, "owner", authorityFixedState("127.0.0.1:23456"), exchange, u); !errors.Is(err, errOwnerProxyForeign) || f.sets != 0 || *state != original {
		t.Fatal(err)
	}
}
func TestUWPLoopbackConcurrentEnsure(t *testing.T) {
	u, f := loopbackFixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := u.ensure(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if f.sets != 1 {
		t.Fatal(f.sets)
	}
}
