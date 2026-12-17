package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Both records live in the service's protected state directory. A missing
// record never means ON. Provisioning and migration from a version that had
// no durable choice are deliberately local user actions.
type routingChoice struct {
	dir, owner string
	// Test seam for failed writes to one or both independent records.
	write func(string, string, bool) error
}

const (
	choiceSpace      = "NO_SPACE"
	choiceAccess     = "ACCESS_DENIED"
	choiceConflict   = "UNRECOGNIZED"
	choiceUnverified = "UNVERIFIED"
)

var errChoiceConflict = errors.New("unknown routing choice")
var errChoiceUnverified = errors.New("routing choice not confirmed")

func choiceProblem(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errChoiceConflict):
		return choiceConflict
	case errors.Is(err, os.ErrPermission), errors.Is(err, syscall.EACCES):
		return choiceAccess
	case errors.Is(err, syscall.ENOSPC), diskFull(err):
		return choiceSpace
	default:
		return choiceUnverified
	}
}

func (c routingChoice) paths() [2]string {
	return [2]string{filepath.Join(c.dir, "routing-choice.v2"), filepath.Join(c.dir, "routing-guard.v2")}
}

// Bind an affirmative choice to this protected installation and owner.
// The digest is an identifier, not authentication. Trust comes from the
// service-only write ACL on the state directory.
func (c routingChoice) record(path string) string {
	digest := sha256.Sum256([]byte("VELIQ-ROUTING-V2\x00" + strings.ToLower(c.owner) + "\x00" + strings.ToLower(filepath.Clean(path))))
	return " VELIQ-ROUTING-V2 " + hex.EncodeToString(digest[:]) + "\n"
}

type choiceValue byte

const (
	choiceMissing  choiceValue = 0
	choiceEnabled  choiceValue = '1'
	choiceDisabled choiceValue = '0'
)

func inspectChoice(f *os.File, path, record string) (choiceValue, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return choiceMissing, err
	}
	opened, err := f.Stat()
	if err != nil {
		return choiceMissing, err
	}
	if !info.Mode().IsRegular() || !opened.Mode().IsRegular() || !os.SameFile(info, opened) || opened.Size() != int64(len(record)) || !singleChoiceFile(f, opened) {
		return choiceMissing, errChoiceConflict
	}
	b := make([]byte, len(record))
	if _, err = f.ReadAt(b, 0); err != nil {
		return choiceMissing, err
	}
	v := choiceValue(b[0])
	if string(b[1:]) != record[1:] || v != choiceEnabled && v != choiceDisabled {
		return choiceMissing, errChoiceConflict
	}
	return v, nil
}

func readChoice(path, record string) (choiceValue, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return choiceMissing, nil
	}
	if err != nil {
		return choiceMissing, err
	}
	if !info.Mode().IsRegular() {
		return choiceMissing, errChoiceConflict
	}
	f, err := openChoice(path, false)
	if err != nil {
		return choiceMissing, err
	}
	defer f.Close()
	return inspectChoice(f, path, record)
}

func storeChoice(path, record string, on bool) (err error) {
	wanted := choiceDisabled
	if on {
		wanted = choiceEnabled
	}
	v, err := readChoice(path, record)
	if err != nil {
		return err
	}
	var f *os.File
	var data []byte
	if v == choiceMissing {
		f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if os.IsExist(err) {
			return errChoiceConflict
		}
		data = []byte(record)
	} else {
		f, err = openChoice(path, true)
		// Reuse preallocated space. Never truncate, rename over or delete another
		// file. Existing unknown/hardlinked records are never modified.
		data = make([]byte, 1)
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if v != choiceMissing {
		actual, e := inspectChoice(f, path, record)
		if e != nil {
			return e
		}
		if actual != v {
			return errChoiceConflict
		}
	}
	if v != wanted {
		data[0] = byte(wanted)
		n, e := f.WriteAt(data, 0)
		if e != nil {
			return e
		}
		if n != len(data) {
			return io.ErrShortWrite
		}
	}
	if err = f.Sync(); err != nil {
		return err
	}
	checked, err := inspectChoice(f, path, record)
	if err != nil {
		return err
	}
	if checked != wanted {
		return errChoiceUnverified
	}
	return nil
}

func (c routingChoice) checkDir() error {
	if c.dir == "" || !filepath.IsAbs(c.dir) {
		return errChoiceConflict
	}
	info, err := os.Lstat(c.dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errChoiceConflict
	}
	return nil
}

func (c routingChoice) read() (choiceValue, error) {
	if err := c.checkDir(); err != nil {
		return choiceMissing, err
	}
	paths := c.paths()
	a, err := readChoice(paths[0], c.record(paths[0]))
	if err != nil {
		return choiceMissing, err
	}
	b, err := readChoice(paths[1], c.record(paths[1]))
	if err != nil {
		return choiceMissing, err
	}
	if a != b {
		return choiceMissing, errChoiceUnverified
	}
	return a, nil
}

func (c routingChoice) set(on bool) error {
	if err := c.checkDir(); err != nil {
		return err
	}
	if on {
		if _, err := c.read(); err != nil {
			return err
		}
	}
	write := c.write
	if write == nil {
		write = storeChoice
	}
	var result error
	for _, p := range c.paths() {
		// Refuse to grant on an invalid pair. Revoke each valid copy independently,
		// even when one path has been replaced, locked or has insufficient space.
		if err := write(p, c.record(p), on); err != nil {
			result = errors.Join(result, err)
			if on {
				break
			}
		}
	}
	if result != nil {
		return result
	}
	v, err := c.read()
	if err != nil {
		return err
	}
	if v == choiceMissing || on != (v == choiceEnabled) {
		return errChoiceUnverified
	}
	return nil
}
