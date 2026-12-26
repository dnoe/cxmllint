package cxml

import (
	"bytes"
	"encoding/binary"
	"errors"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"
)

func encodeUTF16Test(s string, bigEndian, withBOM bool) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(units)*2+2)
	if withBOM {
		if bigEndian {
			out = append(out, 0xFE, 0xFF)
		} else {
			out = append(out, 0xFF, 0xFE)
		}
	}
	var b [2]byte
	for _, u := range units {
		if bigEndian {
			binary.BigEndian.PutUint16(b[:], u)
		} else {
			binary.LittleEndian.PutUint16(b[:], u)
		}
		out = append(out, b[0], b[1])
	}
	return out
}

func TestNormalizeUTF16ToUTF8StreamingAndBounds(t *testing.T) {
	// Valid UTF-16LE and UTF-16BE with BOM, surrogate pair (emoji), and encoding rewrite.
	src := `<?xml version="1.0" encoding="UTF-16"?><cXML><Note>héllo 🚀</Note></cXML>`
	for _, tc := range []struct {
		name      string
		bigEndian bool
		withBOM   bool
	}{
		{"LE_BOM", false, true},
		{"BE_BOM", true, true},
		{"LE_noBOM", false, false},
		{"BE_noBOM", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := encodeUTF16Test(src, tc.bigEndian, tc.withBOM)
			out, hadBOM, isUTF16, err := normalizeUTF16ToUTF8(in)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !isUTF16 || hadBOM != tc.withBOM {
				t.Fatalf("unexpected flags: isUTF16=%v hadBOM=%v", isUTF16, hadBOM)
			}
			want := `<?xml version="1.0" encoding="UTF-8"?><cXML><Note>héllo 🚀</Note></cXML>`
			if string(out) != want {
				t.Fatalf("got %q, want %q", string(out), want)
			}
		})
	}

	// Lone surrogate decodes to replacement rune without panicking.
	lone := []byte{0xFF, 0xFE, '<', 0x00, 0x00, 0xD8, '>', 0x00}
	out, _, isUTF16, err := normalizeUTF16ToUTF8(lone)
	if err != nil || !isUTF16 || string(out) != "<\uFFFD>" {
		t.Fatalf("lone surrogate: out=%q isUTF16=%v err=%v", string(out), isUTF16, err)
	}

	// Input larger than 2*MaxDocumentBytes must be rejected upfront without decoding.
	oversized := make([]byte, MaxDocumentBytes*2+4)
	oversized[0], oversized[1] = 0xFF, 0xFE
	if _, _, _, err := normalizeUTF16ToUTF8(oversized); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge for >2*MaxDocumentBytes input, got %v", err)
	}

	// Decoded UTF-8 exceeding MaxDocumentBytes (e.g. 2-byte CJK -> 3-byte UTF-8) stops streaming with ErrTooLarge.
	cjkLen := (MaxDocumentBytes / 3) + 100
	cjk := strings.Repeat("中", cjkLen)
	cjkIn := encodeUTF16Test("<cXML>"+cjk+"</cXML>", false, true)
	if len(cjkIn) > MaxDocumentBytes*2 {
		t.Fatalf("test setup error: cjkIn=%d should be <= 2*MaxDocumentBytes", len(cjkIn))
	}
	if _, _, _, err := normalizeUTF16ToUTF8(cjkIn); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge for expanding CJK payload, got %v", err)
	}

	// Allocation bound: decoding a large ASCII UTF-16 payload allocates <= 2x input size.
	large := `<?xml version="1.0" encoding="UTF-16"?><cXML>` + strings.Repeat("a", 2<<20) + `</cXML>`
	largeIn := encodeUTF16Test(large, false, true)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	largeOut, _, _, err := normalizeUTF16ToUTF8(largeIn)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("unexpected error on large ASCII UTF-16: %v", err)
	}
	if !bytes.Contains(largeOut, []byte(`encoding="UTF-8"`)) {
		t.Fatalf("expected encoding rewrite to UTF-8")
	}
	// TotalAlloc delta must be <= 2x input size (single pre-sized buffer is ~0.5x).
	delta := after.TotalAlloc - before.TotalAlloc
	limit := uint64(len(largeIn)) * 2
	if delta > limit {
		t.Fatalf("allocated %d bytes for %d byte input (limit %d)", delta, len(largeIn), limit)
	}
}

func FuzzNormalizeUTF16AllocBound(f *testing.F) {
	f.Add(encodeUTF16Test(`<?xml version="1.0" encoding="UTF-16"?><cXML><A>hello</A></cXML>`, false, true))
	f.Add(encodeUTF16Test(`<?xml version="1.0" encoding="UTF-16BE"?><cXML><A>中🚀</A></cXML>`, true, true))
	f.Add([]byte{0xFF, 0xFE, '<', 0x00, 0x00, 0xD8, '>', 0x00})
	f.Add([]byte(`<cXML/>`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256<<10 {
			return
		}
		out, _, _, err := normalizeUTF16ToUTF8(data)
		if err != nil {
			return
		}
		if len(out) > MaxDocumentBytes {
			t.Fatalf("decoded output %d exceeds MaxDocumentBytes %d", len(out), MaxDocumentBytes)
		}
		// UTF-16 code units (2B) expand to at most 3B UTF-8 (1.5x) + small header tolerance.
		if len(data) > 1024 && len(out) > len(data)*2 {
			t.Fatalf("unexpected UTF-16 expansion: in=%d out=%d", len(data), len(out))
		}
	})
}
