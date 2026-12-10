package clientservice

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/buzzmean/veliq/core/ipc"
	"github.com/buzzmean/veliq/core/profiles"
)

func TestProfileSetWriteFailureKeepsConfirmedState(t *testing.T) {
	c := New(context.Background())
	defer c.Close()
	if err := c.SetCustomPath(filepath.Join(t.TempDir(), "profiles.json")); err != nil {
		t.Fatal(err)
	}
	p := profiles.Profile{ID: "atomic-game", Name: "Game", Executables: []string{"game.exe"}, Mode: profiles.Direct, Custom: true}
	set := func() error {
		raw, _ := json.Marshal(p)
		_, err := c.Handle(context.Background(), "profile.set", raw)
		return err
	}
	if err := set(); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(c.customPath)
	if err != nil {
		t.Fatal(err)
	}
	before := c.Profiles.List()
	// An existing directory cannot be replaced by the temporary profile file,
	// even under SYSTEM/admin. This deterministically exercises rename failure.
	blocked := filepath.Join(t.TempDir(), "directory-not-file")
	if err = os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	goodPath := c.customPath
	c.customPath = blocked
	p.Mode = profiles.Auto
	if err = set(); err == nil || ipc.Reason(err) != "PROFILE_SAVE_FAILED" {
		t.Fatalf("missing coded persistence failure: %v", err)
	}
	if !reflect.DeepEqual(before, c.Profiles.List()) {
		t.Fatal("live registry changed after write failure")
	}
	if c.localProfiles[p.ID].Mode != profiles.Direct {
		t.Fatal("local registry changed after write failure")
	}
	actual, err := os.ReadFile(goodPath)
	if err != nil || string(actual) != string(original) {
		t.Fatal("original file changed", err)
	}
	c.customPath = goodPath
	if err = set(); err != nil {
		t.Fatal(err)
	}
	c2 := New(context.Background())
	defer c2.Close()
	if err = c2.SetCustomPath(goodPath); err != nil {
		t.Fatal(err)
	}
	if c2.localProfiles[p.ID].Mode != profiles.Auto || c.localProfiles[p.ID].Mode != profiles.Auto {
		t.Fatal("successful disk/memory mismatch")
	}
}
