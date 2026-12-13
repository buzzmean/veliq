package clientservice

import (
	"bytes"
	"errors"
)

const maxManagedHostsSize = 4 << 20

var errManagedHostsSize = errors.New("managed hosts would exceed recovery limit")

// The caller serializes the whole read/edit/replace cycle. A successful file
// replacement and a successful DNS cache flush are separate commitments.
type hostsFlushState map[string]bool

func (pending hostsFlushState) commit(path string, original, next []byte, replace, flush func() error) error {
	if len(next) > maxManagedHostsSize {
		return errManagedHostsSize
	}
	if !bytes.Equal(original, next) {
		if err := replace(); err != nil {
			return err
		}
		pending[path] = true
	}
	if !pending[path] {
		return nil
	}
	if err := flush(); err != nil {
		return err
	}
	delete(pending, path)
	return nil
}
