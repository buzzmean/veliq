//go:build windows

package clientservice

import (
	"bytes"
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"testing"
)

func TestContinuityWindowsPrivateFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "fixture.txt")
	original := []byte("\xef\xbb\xbf# fixture\n127.0.0.1 localhost")
	if err := os.WriteFile(file, original, 0600); err != nil {
		t.Fatal(err)
	}
	count := 0
	flush := func() error { count++; return nil }
	publish := func(names []string) error {
		return updateManagedHosts(file, func(data []byte) ([]byte, error) { return continuityHosts(data, names) }, flush)
	}
	names := []string{"discord.com", "gemini.google.com"}
	if publish(names) != nil || publish(names) != nil || count != 1 {
		t.Fatal("publish")
	}
	if err := updateWarzoneHosts(file, true, flush); err != nil {
		t.Fatal("coexistence")
	}
	if publish(nil) != nil || publish(nil) != nil || count != 3 {
		t.Fatal("stale block removal")
	}
	if err := updateWarzoneHosts(file, false, flush); err != nil {
		t.Fatal("warzone removal")
	}
	data, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(data, original) || count != 4 {
		t.Fatal("restore")
	}
}

func TestContinuityWindowsLockAndFlush(t *testing.T) {
	file := filepath.Join(t.TempDir(), "locked.txt")
	orig := []byte("# untouched")
	if e := os.WriteFile(file, orig, 0600); e != nil {
		t.Fatal(e)
	}
	path, e := windows.UTF16PtrFromString(file)
	if e != nil {
		t.Fatal(e)
	}
	var lock windows.Handle
	edits, flushes := 0, 0
	failure := errors.New("fixture cache busy")
	edit := func(data []byte) ([]byte, error) {
		edits++
		switch edits {
		case 1:
			// Share reads but deny replacement on the first attempt only.
			lock, e = windows.CreateFile(path, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
			if e != nil {
				return nil, e
			}
		case 2:
			if err := windows.CloseHandle(lock); err != nil {
				return nil, err
			}
			lock = 0
		}
		return continuityHosts(data, []string{"discord.com"})
	}
	defer func() {
		if lock != 0 && lock != windows.InvalidHandle {
			windows.CloseHandle(lock)
		}
	}()
	flush := func() error {
		flushes++
		if flushes == 1 {
			return failure
		}
		return nil
	}
	if err := updateManagedHosts(file, edit, flush); !errors.Is(err, failure) || edits != 2 || flushes != 1 {
		t.Fatalf("expected locked replace then flush failure, edits=%d flushes=%d", edits, flushes)
	}
	before, err := os.Stat(file)
	if err != nil {
		t.Fatal("missing fixture")
	}
	if updateManagedHosts(file, edit, flush) != nil || flushes != 2 {
		t.Fatal("flush not retried")
	}
	after, err := os.Stat(file)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("retry replaced file")
	}
	if updateManagedHosts(file, edit, flush) != nil || flushes != 2 {
		t.Fatal("redundant flush")
	}
	if updateManagedHosts(file, func(data []byte) ([]byte, error) { return continuityHosts(data, nil) }, flush) != nil {
		t.Fatal("restore failed")
	}
	data, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(orig, data) || flushes != 3 {
		t.Fatal("original not restored")
	}
}
