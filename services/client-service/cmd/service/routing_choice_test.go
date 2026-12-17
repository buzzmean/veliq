package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func fixtureChoice(t *testing.T) routingChoice {
	t.Helper()
	return routingChoice{dir: t.TempDir(), owner: "fixture-owner"}
}
func checkChoice(t *testing.T, c routingChoice, want choiceValue, problem string) {
	t.Helper()
	v, err := c.read()
	if v != want || choiceProblem(err) != problem {
		t.Fatalf("choice=%q problem=%q", v, choiceProblem(err))
	}
}
func TestRoutingChoiceRequiresTwoBoundCopies(t *testing.T) {
	c := fixtureChoice(t)
	checkChoice(t, c, choiceMissing, "")
	if err := c.set(true); err != nil {
		t.Fatal(err)
	}
	checkChoice(t, c, choiceEnabled, "")
	other := c
	other.owner = "fixture-other"
	checkChoice(t, other, choiceMissing, choiceConflict)
	if err := other.set(false); !errors.Is(err, errChoiceConflict) {
		t.Fatal("owner changed", err)
	}
	checkChoice(t, c, choiceEnabled, "")
	paths := c.paths()
	if err := os.Remove(paths[0]); err != nil {
		t.Fatal(err)
	}
	checkChoice(t, c, choiceMissing, choiceUnverified)
	if err := c.set(false); err != nil {
		t.Fatal(err)
	}
	checkChoice(t, c, choiceDisabled, "")
	if err := os.Remove(paths[1]); err != nil {
		t.Fatal(err)
	}
	checkChoice(t, c, choiceMissing, choiceUnverified)
	if err := os.Remove(paths[0]); err != nil {
		t.Fatal(err)
	}
	checkChoice(t, c, choiceMissing, "")
}

func TestRoutingChoiceNoReplacement(t *testing.T) {
	for _, mode := range []string{"foreign", "damaged", "directory", "link", "hardlink"} {
		t.Run(mode, func(t *testing.T) {
			c := fixtureChoice(t)
			if err := c.set(true); err != nil {
				t.Fatal(err)
			}
			paths := c.paths()
			p := paths[0]
			other := filepath.Join(c.dir, "foreign")
			if err := os.Rename(p, other); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(other)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "foreign", "damaged":
				data := []byte("unknown")
				if mode == "damaged" {
					data = append([]byte("X"), before[1:]...)
				}
				if e := os.WriteFile(p, data, 0600); e != nil {
					t.Fatal(e)
				}
				defer func() {
					raw, e := os.ReadFile(p)
					if e != nil || string(raw) != string(data) {
						t.Error("foreign content modified")
					}
				}()
			case "directory":
				if err := os.Mkdir(p, 0700); err != nil {
					t.Fatal(err)
				}
			case "link":
				if err := os.Symlink(other, p); err != nil {
					t.Skip("no link permission")
				}
			case "hardlink":
				if err := os.Link(other, p); err != nil {
					t.Skip("no hard links")
				}
			}
			checkChoice(t, c, choiceMissing, choiceConflict)
			if err := c.set(false); !errors.Is(err, errChoiceConflict) {
				t.Error(err)
			}
			if v, err := readChoice(paths[1], c.record(paths[1])); err != nil || v != choiceDisabled {
				t.Error("valid permit survived")
			}
			if after, err := os.ReadFile(other); err != nil || string(after) != string(before) {
				t.Fatal("foreign target modified")
			}
			if _, err := os.Lstat(p); err != nil {
				t.Fatal("foreign entry removed")
			}
		})
	}
}

func TestRoutingChoiceInterruptedWrite(t *testing.T) {
	for _, on := range []bool{false, true} {
		for _, failed := range []int{0, 1} {
			c := fixtureChoice(t)
			if err := c.set(!on); err != nil {
				t.Fatal(err)
			}
			c.write = func(p, s string, enable bool) error {
				if p == c.paths()[failed] {
					return &os.PathError{Op: "write", Path: p, Err: syscall.ENOSPC}
				}
				return storeChoice(p, s, enable)
			}
			if choiceProblem(c.set(on)) != choiceSpace {
				t.Fatal("lost save error")
			}
			if v, _ := c.read(); v == choiceEnabled {
				t.Fatal("partial pair grants startup")
			}
		}
	}
	if choiceProblem(&os.PathError{Err: os.ErrPermission}) != choiceAccess {
		t.Error("access denied conflated with disk failure")
	}
}
