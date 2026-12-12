package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"testing"
)

func TestBoundString(t *testing.T) {
	const base = 0x140000000
	data := make([]byte, 64)
	copy(data[32:], "good")
	copy(data[40:], "evil")
	symbol := &pe.Symbol{Name: prefix + "Addr", SectionNumber: 1}
	sec := &pe.Section{SectionHeader: pe.SectionHeader{VirtualAddress: 4096, Size: 64, VirtualSize: 64}, ReaderAt: bytes.NewReader(data)}
	f := &pe.File{Sections: []*pe.Section{sec}, Symbols: []*pe.Symbol{symbol}}
	for _, tc := range []struct {
		name    string
		addr, n uint64
		ok      bool
	}{
		{"exact", base + 4096 + 32, 4, true}, {"empty", 0, 0, false},
		{"decoy", base + 4096 + 40, 4, false}, {"wrong length", base + 4096 + 32, 3, false},
		{"outside", base + 4096 + 62, 4, false}, {"overflow", ^uint64(0), 4, false},
	} {
		binary.LittleEndian.PutUint64(data, tc.addr)
		binary.LittleEndian.PutUint64(data[8:], tc.n)
		if (checkString(f, base, "Addr", "good") == nil) != tc.ok {
			t.Fatal(tc.name)
		}
	}
	f.Symbols = nil
	if checkString(f, base, "Addr", "good") == nil {
		t.Fatal("missing symbol")
	}
}
