package clientservice

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// A crash after ReplaceFileW is different from a clean no-op. Persist only
// the obligation to verify and flush, never any hosts contents. This receipt
// grants no permission to edit hosts. Every attempt re-runs the block checks.
type hostsFlushJournal struct {
	path   string
	record []byte
}

var errHostsJournal = errors.New("unconfirmed hosts recovery record")

func newHostsFlushJournal(dir, path, descriptor string) hostsFlushJournal {
	digest := sha256.Sum256([]byte(dir + "\x00" + path + "\x00" + descriptor))
	return hostsFlushJournal{filepath.Join(dir, "hosts-dns.pending.v1"), []byte(fmt.Sprintf("VELIQ-DNS/1 %x\n", digest))}
}

// Recheck identity as well as contents so a replaced marker is not removed.
func (j hostsFlushJournal) read() (os.FileInfo, error) {
	st, err := os.Lstat(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() != int64(len(j.record)) {
		return nil, errHostsJournal
	}
	f, err := os.Open(j.path)
	if err != nil {
		return nil, err
	}
	pinned, err := f.Stat()
	if err != nil || !pinned.Mode().IsRegular() || !os.SameFile(st, pinned) {
		return nil, errors.Join(errHostsJournal, err, f.Close())
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(len(j.record)+1)))
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	if !bytes.Equal(data, j.record) {
		return nil, errHostsJournal
	}
	return pinned, nil
}

func (j hostsFlushJournal) prepare(changed bool) (os.FileInfo, error) {
	if j.path == "" {
		return nil, nil
	} // detached fixture only
	st, err := j.read()
	if err != nil || st != nil || !changed {
		return st, err
	}
	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	created, err := f.Stat()
	if err == nil {
		_, err = f.Write(j.record)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		// A short write cannot precede a published edit. Remove only this inode.
		if now, e := os.Lstat(j.path); e == nil && created != nil && os.SameFile(created, now) {
			err = errors.Join(err, os.Remove(j.path))
		}
		return nil, err
	}
	st, err = j.read()
	if err != nil || st == nil || !os.SameFile(created, st) {
		return nil, errors.Join(errHostsJournal, err)
	}
	return st, nil
}

func (j hostsFlushJournal) finish(expected os.FileInfo) error {
	if expected == nil {
		return nil
	}
	current, err := j.read()
	if err != nil || current == nil || !os.SameFile(current, expected) {
		return errors.Join(errHostsJournal, err)
	}
	return os.Remove(j.path)
}

func (pending hostsFlushState) publish(j hostsFlushJournal, path string, original, next []byte, replace, verify, flush func() error) error {
	if len(next) > maxManagedHostsSize {
		return errManagedHostsSize
	}
	expected, err := j.prepare(!bytes.Equal(original, next))
	if err != nil {
		return err
	}
	if expected != nil {
		pending[path] = true
	}
	return pending.commit(path, original, next, replace, func() error {
		if err := verify(); err != nil {
			return err
		}
		if err := flush(); err != nil {
			return err
		}
		if err := verify(); err != nil {
			return err
		}
		return j.finish(expected)
	})
}

// Bounded re-read of both the published path and the file used for editing.
// Never pass a replaced file to a delayed cleanup by pathname alone.
func verifyHostsBytes(path string, expected os.FileInfo, want []byte) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() > maxManagedHostsSize || expected != nil && !os.SameFile(st, expected) {
		return errors.New("hosts identity changed")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	pinned, err := f.Stat()
	if err != nil || !pinned.Mode().IsRegular() || !os.SameFile(pinned, st) {
		return errors.Join(errors.New("hosts identity changed"), err, f.Close())
	}
	actual, err := io.ReadAll(io.LimitReader(f, maxManagedHostsSize+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if !bytes.Equal(actual, want) {
		return errors.New("hosts readback mismatch")
	}
	return nil
}
