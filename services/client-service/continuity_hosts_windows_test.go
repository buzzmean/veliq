//go:build windows

package clientservice

import (
	"bytes"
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
