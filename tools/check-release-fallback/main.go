// Command check-release-fallback reads the two Go string headers from a
// Windows service image. Finding an address elsewhere in .rdata is insufficient.
package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
)

const prefix = "github.com/buzzmean/veliq/services/client-service.releaseControlPlaneFallback"

func contains(s *pe.Section, off, n uint64) bool {
	limit := uint64(s.VirtualSize)
	if limit > uint64(s.Size) {
		limit = uint64(s.Size)
	}
	return off <= limit && n <= limit-off
}

func checkString(f *pe.File, base uint64, name, want string) error {
	var sym *pe.Symbol
	for _, s := range f.Symbols {
		if s.Name == prefix+name {
			if sym != nil {
				return errors.New("duplicate symbol")
			}
			sym = s
		}
	}
	if sym == nil || sym.SectionNumber <= 0 || int(sym.SectionNumber) > len(f.Sections) {
		return errors.New("missing linker symbol")
	}
	section := f.Sections[sym.SectionNumber-1]
	if want == "" || !contains(section, uint64(sym.Value), 16) {
		return errors.New("uninitialized fallback")
	}
	var h [16]byte
	if _, err := section.ReadAt(h[:], int64(sym.Value)); err != nil {
		return err
	}
	addr, n := binary.LittleEndian.Uint64(h[:8]), binary.LittleEndian.Uint64(h[8:])
	if addr < base || n != uint64(len(want)) {
		return errors.New("bad string header")
	}
	for _, s := range f.Sections {
		if addr-base < uint64(s.VirtualAddress) {
			continue
		}
		off := addr - base - uint64(s.VirtualAddress)
		if !contains(s, off, n) {
			continue
		}
		b := make([]byte, n)
		if _, err := s.ReadAt(b, int64(off)); err != nil {
			return err
		}
		if !bytes.Equal(b, []byte(want)) {
			return errors.New("wrong endpoint")
		}
		return nil
	}
	return errors.New("invalid string pointer")
}

func check(path, primary, backup string) error {
	f, err := pe.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	if !ok || f.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		return errors.New("expected amd64 PE")
	}
	if err = checkString(f, h.ImageBase, "Primary", primary); err != nil {
		return fmt.Errorf("primary: %w", err)
	}
	return checkString(f, h.ImageBase, "Addr", backup)
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: check-release-fallback service.exe primary backup")
		os.Exit(2)
	}
	if err := check(os.Args[1], os.Args[2], os.Args[3]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("RELEASE_FALLBACK_PE_MATCH")
}
