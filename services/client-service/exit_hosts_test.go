package clientservice

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestExitHostsExactBlocksOnly(t *testing.T) {
	for _, nl := range []string{"\r\n", "\n"} {
		unmanaged := []byte("\xef\xbb\xbf# another program" + nl + "127.0.0.1 localhost")
		on, err := warzoneHosts(unmanaged, true)
		if err != nil {
			t.Fatal(err)
		}
		before := bytes.Clone(on)
		got, err := warzoneHosts(on, false)
		if err != nil || !bytes.Equal(got, unmanaged) || !bytes.Equal(on, before) {
			t.Fatal("not reversible")
		}
		rows := bytes.Split(warzoneBlock(nl), []byte(nl))
		cases := [][]byte{
			[]byte(warzoneBegin + nl + warzoneEnd + nl),
			bytes.Join([][]byte{rows[0], rows[1], rows[len(rows)-2], nil}, []byte(nl)),
			bytes.Join([][]byte{rows[0], rows[2], rows[1], rows[3], rows[len(rows)-2], nil}, []byte(nl)),
			bytes.Replace(on, rows[2], rows[1], 1),
			bytes.Replace(on, rows[0], append([]byte(" "), rows[0]...), 1),
			bytes.Replace(on, rows[1], []byte("# do not remove"), 1),
			bytes.TrimSuffix(warzoneBlock(nl), []byte(nl)),
			append(warzoneBlock(nl), warzoneBlock(nl)...),
		}
		for i, data := range cases {
			backup := bytes.Clone(data)
			for _, enable := range []bool{false, true} {
				if _, err := warzoneHosts(data, enable); err == nil || !bytes.Equal(backup, data) {
					t.Fatalf("unproved block %d", i)
				}
			}
		}
	}
}

func TestExitHostsForeignSession(t *testing.T) {
	a, b := []string{"discord.com"}, []string{"chatgpt.com"}
	data, err := continuityHosts([]byte("# external\n"), a)
	if err != nil {
		t.Fatal(err)
	}
	for _, active := range [][]string{nil, b} {
		if _, err := editContinuitySession(data, b, active); !errors.Is(err, errContinuityHosts) {
			t.Fatal("foreign session", err)
		}
	}
	if out, err := editContinuitySession(data, a, nil); err != nil || string(out) != "# external\n" {
		t.Fatal("same session", err)
	}
}

func TestExitHostsCrashRecovery(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fixture")
	j := newHostsFlushJournal(dir, path, "rights-A")
	before, after := []byte("before"), []byte("after")
	writes, flushes := 0, 0
	write := func() error { writes++; return os.WriteFile(path, after, 0600) }
	flush := func() error { flushes++; return nil }
	verify := func() error { return verifyHostsBytes(path, nil, after) }
	unexpected := func() error { t.Fatal("unexpected action"); return nil }
	crash := errors.New("flush failure")
	fail := func() error { return crash }
	if err := (hostsFlushState{}).publish(j, path, before, after, write, verify, fail); !errors.Is(err, crash) {
		t.Fatal(err)
	}
	if _, err := os.Stat(j.path); err != nil {
		t.Fatal("no record")
	}
	// Simulate process loss with a fresh map on every attempt.
	wrong := newHostsFlushJournal(dir, path, "rights-B")
	if err := (hostsFlushState{}).publish(wrong, path, after, after, unexpected, unexpected, unexpected); !errors.Is(err, errHostsJournal) {
		t.Fatal("security mismatch", err)
	}
	if err := (hostsFlushState{}).publish(j, path, after, after, unexpected, verify, fail); !errors.Is(err, crash) {
		t.Fatal("lost obligation", err)
	}
	if err := (hostsFlushState{}).publish(j, path, after, after, unexpected, verify, flush); err != nil {
		t.Fatal(err)
	}
	if err := (hostsFlushState{}).publish(j, path, after, after, unexpected, unexpected, unexpected); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(j.path); !os.IsNotExist(err) || writes != 1 || flushes != 1 {
		t.Fatal("not acknowledged once")
	}
}

func TestExitHostsConcurrentChange(t *testing.T) {
	for _, kind := range []string{"post-replace", "during-flush", "prior-receipt", "new-receipt", "same-bytes-replacement"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "fixture")
			j := newHostsFlushJournal(dir, path, "rights")
			next := []byte("next")
			foreign := []byte("other program")
			put := func(path string, data []byte) error { return os.WriteFile(path, data, 0600) }
			if kind == "prior-receipt" {
				if err := put(j.path, foreign); err != nil {
					t.Fatal(err)
				}
			}
			write := func() error {
				if kind == "prior-receipt" {
					t.Fatal("ignored prior receipt")
				}
				if kind == "post-replace" {
					return put(path, foreign)
				}
				return put(path, next)
			}
			flush := func() error {
				switch kind {
				case "post-replace":
					t.Fatal("flushed unconfirmed data")
				case "during-flush":
					return put(path, foreign)
				case "new-receipt":
					return put(j.path, foreign)
				case "same-bytes-replacement":
					if err := os.Rename(j.path, j.path+".previous"); err != nil {
						t.Fatal(err)
					}
					return put(j.path, j.record)
				}
				return nil
			}
			err := (hostsFlushState{}).publish(j, path, nil, next, write, func() error { return verifyHostsBytes(path, nil, next) }, flush)
			if err == nil {
				t.Fatal("false success")
			}
			got, e := os.ReadFile(j.path)
			if e != nil {
				t.Fatal("receipt lost", e)
			}
			if kind == "prior-receipt" || kind == "new-receipt" {
				if !bytes.Equal(got, foreign) {
					t.Fatal("unknown receipt overwritten")
				}
			} else if kind != "same-bytes-replacement" {
				if err := verifyHostsBytes(path, nil, foreign); err != nil {
					t.Fatal("unrelated change lost")
				}
			}
		})
	}
}
