// Command mksyso writes a COFF object (.syso) holding a Windows application manifest
// (resource type RT_MANIFEST, id 1). The Go linker picks up *_windows_<arch>.syso files
// in a package directory and links the resource into the exe.
//
//	go run ./tools/mksyso -arch 386 -manifest cmd/vmsetup/vmsetup.manifest -o cmd/vmsetup/rsrc_windows_386.syso
//
// Why: without a manifest, Windows "installer detection" makes any 32-bit exe whose name
// contains setup/install/update require elevation before it even starts.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
)

func main() {
	arch := flag.String("arch", "386", "386 or amd64")
	manifest := flag.String("manifest", "", "manifest XML file")
	out := flag.String("o", "", "output .syso file")
	flag.Parse()
	data, err := os.ReadFile(*manifest)
	if err != nil || *out == "" {
		fmt.Fprintln(os.Stderr, "usage: mksyso -arch 386|amd64 -manifest file.manifest -o out.syso")
		os.Exit(2)
	}
	obj, err := build(data, *arch)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, obj, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func build(manifest []byte, arch string) ([]byte, error) {
	var machine, relocType uint16
	switch arch {
	case "386":
		machine, relocType = 0x014c, 0x0007 // IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_DIR32NB
	case "amd64":
		machine, relocType = 0x8664, 0x0003 // IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32NB
	default:
		return nil, fmt.Errorf("unsupported arch %q", arch)
	}
	le := binary.LittleEndian
	w := func(b *bytes.Buffer, v interface{}) { _ = binary.Write(b, le, v) }

	// .rsrc section: three one-entry directories (type -> name -> language), one data entry, the data.
	//   0  root dir   + entry: RT_MANIFEST (24) -> dir at 24
	//  24  type dir   + entry: id 1          -> dir at 48
	//  48  name dir   + entry: lang 0x0409   -> data entry at 72
	//  72  data entry: OffsetToData (an RVA, fixed up by the linker), Size, CodePage, Reserved
	//  88  manifest bytes
	var rs bytes.Buffer
	dir := func(id, target uint32) {
		w(&rs, uint32(0)) // Characteristics
		w(&rs, uint32(0)) // TimeDateStamp
		w(&rs, uint16(0)) // MajorVersion
		w(&rs, uint16(0)) // MinorVersion
		w(&rs, uint16(0)) // NumberOfNamedEntries
		w(&rs, uint16(1)) // NumberOfIdEntries
		w(&rs, id)
		w(&rs, target)
	}
	dir(24, 0x80000000|24)
	dir(1, 0x80000000|48)
	dir(0x0409, 72)
	dataEntryOffset := uint32(rs.Len())
	w(&rs, uint32(88)) // OffsetToData: section-relative now, RVA after relocation
	w(&rs, uint32(len(manifest)))
	w(&rs, uint32(0))
	w(&rs, uint32(0))
	rs.Write(manifest)
	for rs.Len()%8 != 0 {
		rs.WriteByte(0)
	}
	raw := rs.Bytes()

	const fileHeader, sectionHeader, relocSize = 20, 40, 10
	rawPtr := uint32(fileHeader + sectionHeader)
	relocPtr := rawPtr + uint32(len(raw))
	symPtr := relocPtr + relocSize

	var f bytes.Buffer
	// IMAGE_FILE_HEADER
	w(&f, machine)
	w(&f, uint16(1)) // NumberOfSections
	w(&f, uint32(0)) // TimeDateStamp
	w(&f, symPtr)    // PointerToSymbolTable
	w(&f, uint32(1)) // NumberOfSymbols
	w(&f, uint16(0)) // SizeOfOptionalHeader
	w(&f, uint16(0)) // Characteristics
	// IMAGE_SECTION_HEADER
	f.WriteString(".rsrc\x00\x00\x00")
	w(&f, uint32(0))           // VirtualSize
	w(&f, uint32(0))           // VirtualAddress
	w(&f, uint32(len(raw)))    // SizeOfRawData
	w(&f, rawPtr)              // PointerToRawData
	w(&f, relocPtr)            // PointerToRelocations
	w(&f, uint32(0))           // PointerToLinenumbers
	w(&f, uint16(1))           // NumberOfRelocations
	w(&f, uint16(0))           // NumberOfLinenumbers
	w(&f, uint32(0x40000040))  // INITIALIZED_DATA | MEM_READ
	f.Write(raw)
	// IMAGE_RELOCATION: make OffsetToData an image-relative address.
	w(&f, dataEntryOffset)
	w(&f, uint32(0)) // symbol index (.rsrc)
	w(&f, relocType)
	// Symbol table: the .rsrc section symbol.
	f.WriteString(".rsrc\x00\x00\x00")
	w(&f, uint32(0)) // Value
	w(&f, int16(1))  // SectionNumber
	w(&f, uint16(0)) // Type
	f.WriteByte(3)   // IMAGE_SYM_CLASS_STATIC
	f.WriteByte(0)   // NumberOfAuxSymbols
	// String table (empty).
	w(&f, uint32(4))
	return f.Bytes(), nil
}
