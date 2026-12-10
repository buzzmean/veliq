package profiles

import (
	"errors"
	"testing"
)

func TestUpsertCommitFailureDoesNotPublish(t *testing.T) {
	p := Profile{ID: "game", Name: "Game", Executables: []string{"game.exe"}, Mode: Direct}
	r := New([]Profile{p})
	p.Mode = Auto
	if r.UpsertWithCommit(p, func() error { return errors.New("disk full") }) == nil {
		t.Fatal("accepted failed commit")
	}
	if r.List()[0].Mode != Direct {
		t.Fatal("published before commit")
	}
	p.Mode = Mode("INVALID")
	called := false
	if r.UpsertWithCommit(p, func() error { called = true; return nil }) == nil || called {
		t.Fatal("persisted invalid candidate")
	}
}
