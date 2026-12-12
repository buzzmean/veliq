// Report only whether the two link-time strings are populated in the PE.
package main

import (
	"debug/pe"
	"encoding/binary"
	"fmt"
	"os"
)

func main() {
	f, e := pe.Open(os.Args[1])
	if e != nil {
		panic("PE_OPEN")
	}
	defer f.Close()
	if f.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		panic("ARCH")
	}
	for _, key := range []string{"Primary", "Addr"} {
		found := false
		for _, s := range f.Symbols {
			if s.Name != "github.com/buzzmean/veliq/services/client-service.releaseControlPlaneFallback"+key {
				continue
			}
			if found || s.SectionNumber <= 0 {
				panic("SYMBOL")
			}
			found = true
			section := f.Sections[s.SectionNumber-1]
			end := uint64(s.Value) + 16
			if end > uint64(section.VirtualSize) {
				panic("BOUNDS")
			}
			// The PE loader zero fills the tail of a section beyond SizeOfRawData.
			var value [16]byte
			if s.Value < section.Size {
				data, e := section.Data()
				if e != nil {
					panic("DATA")
				}
				copy(value[:], data[s.Value:])
			}
			size := binary.LittleEndian.Uint64(value[8:])
			fmt.Printf("FALLBACK_%s_NONEMPTY=%t\n", key, size != 0)
		}
		if !found {
			panic("NO_SYMBOL_" + key)
		}
	}
}
