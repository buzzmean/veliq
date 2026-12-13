//go:build windows

package clientservice

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// Keep the inherited entries, changing only inheritance on a disposable file.
func protectFixture887(t *testing.T, path string) {
	t.Helper()
	security, err := managedFileSecurity(path)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := security.sd.DACL()
	if err != nil || acl == nil {
		t.Fatal("missing fixture ACL")
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	if err := security.verify(path); !errors.Is(err, errManagedSecurity) {
		t.Fatal("expected a changed fixture descriptor")
	}
}
func TestManagedSecurity887(t *testing.T) {
	for _, kind := range []string{"protected", "concurrent-rights", "same-bytes-replacement", "retry-rights"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixture.txt")
			if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			if kind == "protected" {
				protectFixture887(t, path)
			}
			initial, err := managedFileSecurity(path)
			if err != nil {
				t.Fatal(err)
			}
			flushes := 0
			lost := errors.New("fixture flush failed")
			flush := func() error {
				flushes++
				if kind == "retry-rights" {
					return lost
				}
				return nil
			}
			edit := func(b []byte) ([]byte, error) {
				switch kind {
				case "concurrent-rights":
					protectFixture887(t, path)
				case "same-bytes-replacement":
					if err := os.Rename(path, path+".prev"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, b, 0600); err != nil {
						t.Fatal(err)
					}
				}
				return []byte("next"), nil
			}
			err = updateManagedHosts(path, edit, flush)
			want := "original"
			switch kind {
			case "protected":
				if err != nil || flushes != 1 {
					t.Fatal("protected replacement", err)
				}
				if err := initial.verify(path); err != nil {
					t.Fatal(err)
				}
				err = updateManagedHosts(path, func([]byte) ([]byte, error) { return []byte("original"), nil }, flush)
				if err != nil || flushes != 2 || initial.verify(path) != nil {
					t.Fatal("restore", err)
				}
			case "retry-rights":
				defer func() {
					warzoneHostsMu.Lock()
					defer warzoneHostsMu.Unlock()
					delete(pendingHostsSecurity, path)
					delete(pendingHostsFlush, path)
				}()
				if !errors.Is(err, lost) {
					t.Fatal(err)
				}
				protectFixture887(t, path)
				err = updateManagedHosts(path, edit, flush)
				if !errors.Is(err, errManagedSecurity) || flushes != 1 {
					t.Fatal("retry accepted changed rights", err)
				}
				want = "next"
			case "concurrent-rights":
				if !errors.Is(err, errManagedSecurity) || flushes != 0 || !errors.Is(initial.verify(path), errManagedSecurity) {
					t.Fatal("rights conflict", err)
				}
			default:
				if err == nil || err.Error() != "hosts identity changed" || flushes != 0 {
					t.Fatal("identity conflict", err)
				}
			}
			b, err := os.ReadFile(path)
			if err != nil || string(b) != want {
				t.Fatal("unexpected contents")
			}
			if files, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".veliq-warzone-*")); err != nil || len(files) != 0 {
				t.Fatal("staging residue")
			}
		})
	}
}
