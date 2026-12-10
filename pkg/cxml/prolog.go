package cxml

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const (
	MaxDocumentBytes     = 10 << 20 // 10 MiB
	MaxNestingDepth      = 32
	MaxAttributesPerElem = 64
	MaxXMLTokens         = 250000
	MaxLineItems         = 25000
)

var (
	// ErrDTDProhibited indicates an XXE/DTD firewall violation.
	ErrDTDProhibited = errors.New("ERR_XML_DTD_PROHIBITED")
	// ErrTooLarge indicates the payload exceeds MaxDocumentBytes.
	ErrTooLarge = errors.New("ERR_PAYLOAD_TOO_LARGE")
	// ErrDepthExceeded indicates XML nesting exceeds MaxNestingDepth.
	ErrDepthExceeded = errors.New("ERR_XML_DEPTH_EXCEEDED")
	// ErrMalformedXML indicates unparseable XML syntax.
	ErrMalformedXML = errors.New("ERR_MALFORMED_XML")
)

var (
	cxmlDoctypeRe = regexp.MustCompile(`(?is)^<!DOCTYPE\s+cXML\s+SYSTEM\s+(?:"([^"]+)"|'([^']+)')\s*>$`)
	cxmlDTDURIRe  = regexp.MustCompile(`^https?://xml\.cxml\.org/schemas/cXML/([0-9]+\.[0-9]+\.[0-9]+)/(cXML|InvoiceDetail|Fulfill)\.dtd$`)
)

// PrologInfo summarizes the inspected XML header and security checks.
type PrologInfo struct {
	HasBOM     bool
	HasDoctype bool
	DTDVersion string
	DTDFile    string
	Cleaned    []byte
}

// InspectProlog enforces the byte-0 XML DTD/XXE security firewall and strips optional UTF-8 BOM.
func InspectProlog(raw []byte) (PrologInfo, error) {
	var info PrologInfo
	if len(raw) > MaxDocumentBytes {
		return info, fmt.Errorf("%w: payload exceeds %d bytes", ErrTooLarge, MaxDocumentBytes)
	}
	b := raw
	if bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) {
		info.HasBOM = true
		b = b[3:]
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return info, fmt.Errorf("%w: empty XML payload", ErrMalformedXML)
	}
	if bytes.IndexByte(trimmed, 0) >= 0 {
		return info, fmt.Errorf("%w: NUL byte not allowed", ErrMalformedXML)
	}

	for _, forbidden := range [][]byte{
		[]byte("<!entity"),
		[]byte("<!element"),
		[]byte("<!attlist"),
		[]byte("<!notation"),
	} {
		if containsTagASCIIFold(trimmed, forbidden) {
			return info, fmt.Errorf("%w: prohibited DTD declaration %q", ErrDTDProhibited, string(forbidden))
		}
	}

	// Scan <!DOCTYPE occurrences outside PIs, comments, and post-root CDATA; disallow internal subsets.
	doctypeCount := 0
	rootStarted := false
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] != '<' {
			continue
		}
		if bytes.HasPrefix(trimmed[i:], []byte("<?")) {
			end := bytes.Index(trimmed[i+2:], []byte("?>"))
			if end < 0 {
				return info, fmt.Errorf("%w: unterminated processing instruction", ErrMalformedXML)
			}
			i += 2 + end + 1
			continue
		}
		if bytes.HasPrefix(trimmed[i:], []byte("<!--")) {
			end := bytes.Index(trimmed[i+4:], []byte("-->"))
			if end < 0 {
				return info, fmt.Errorf("%w: unterminated XML comment", ErrMalformedXML)
			}
			i += 4 + end + 2
			continue
		}
		if bytes.HasPrefix(trimmed[i:], []byte("<![CDATA[")) {
			if !rootStarted {
				return info, fmt.Errorf("%w: CDATA section not permitted before root element", ErrDTDProhibited)
			}
			end := bytes.Index(trimmed[i+9:], []byte("]]>"))
			if end < 0 {
				return info, fmt.Errorf("%w: unterminated CDATA section", ErrMalformedXML)
			}
			i += 9 + end + 2
			continue
		}
		if hasPrefixASCIIFold(trimmed[i:], []byte("<!doctype")) {
			doctypeCount++
			if doctypeCount > 1 {
				return info, fmt.Errorf("%w: multiple DOCTYPE declarations", ErrDTDProhibited)
			}
			endIdx, hasSubset, ok := scanDirectiveEnd(trimmed[i:])
			if !ok {
				return info, fmt.Errorf("%w: unterminated DOCTYPE declaration", ErrDTDProhibited)
			}
			if hasSubset {
				return info, fmt.Errorf("%w: internal DTD subset '[' is prohibited", ErrDTDProhibited)
			}
			decl := string(trimmed[i : i+endIdx+1])
			m := cxmlDoctypeRe.FindStringSubmatch(decl)
			if m == nil {
				return info, fmt.Errorf("%w: non-canonical DOCTYPE declaration", ErrDTDProhibited)
			}
			uri := m[1]
			if uri == "" {
				uri = m[2]
			}
			uriMatch := cxmlDTDURIRe.FindStringSubmatch(uri)
			if uriMatch == nil {
				return info, fmt.Errorf("%w: non-cXML DTD URI %q", ErrDTDProhibited, uri)
			}
			info.HasDoctype = true
			info.DTDVersion = uriMatch[1]
			info.DTDFile = uriMatch[2] + ".dtd"
			i += endIdx
			continue
		}
		if i+1 < len(trimmed) && (isASCIIAlpha(trimmed[i+1]) || trimmed[i+1] == '_' || trimmed[i+1] == ':') {
			rootStarted = true
		}
	}

	if err := checkEntityReferences(trimmed); err != nil {
		return info, err
	}
	if err := checkStructureBounds(trimmed); err != nil {
		return info, err
	}

	info.Cleaned = trimmed
	return info, nil
}

func scanDirectiveEnd(b []byte) (endIdx int, hasInternalSubset bool, ok bool) {
	var quote byte
	for i := 0; i < len(b); i++ {
		c := b[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '[' {
			return 0, true, true
		}
		if c == '>' {
			return i, false, true
		}
	}
	return 0, false, false
}

func checkEntityReferences(b []byte) error {
	rootStarted := false
	for i := 0; i < len(b); i++ {
		if b[i] == '<' {
			if bytes.HasPrefix(b[i:], []byte("<?")) {
				end := bytes.Index(b[i+2:], []byte("?>"))
				if end < 0 {
					return fmt.Errorf("%w: unterminated processing instruction", ErrMalformedXML)
				}
				i += 2 + end + 1
				continue
			}
			if bytes.HasPrefix(b[i:], []byte("<!--")) {
				end := bytes.Index(b[i+4:], []byte("-->"))
				if end < 0 {
					return fmt.Errorf("%w: unterminated XML comment", ErrMalformedXML)
				}
				i += 4 + end + 2
				continue
			}
			if bytes.HasPrefix(b[i:], []byte("<![CDATA[")) {
				if !rootStarted {
					return fmt.Errorf("%w: CDATA section not permitted before root element", ErrDTDProhibited)
				}
				end := bytes.Index(b[i+9:], []byte("]]>"))
				if end < 0 {
					return fmt.Errorf("%w: unterminated CDATA section", ErrMalformedXML)
				}
				i += 9 + end + 2
				continue
			}
			if i+1 < len(b) && (isASCIIAlpha(b[i+1]) || b[i+1] == '_' || b[i+1] == ':') {
				rootStarted = true
			}
		}
		if b[i] != '&' {
			continue
		}
		semi := bytes.IndexByte(b[i+1:], ';')
		if semi < 0 || semi > 32 {
			return fmt.Errorf("%w: malformed entity reference", ErrMalformedXML)
		}
		ref := string(b[i+1 : i+1+semi])
		switch ref {
		case "amp", "lt", "gt", "quot", "apos":
			i += semi + 1
			continue
		}
		if strings.HasPrefix(ref, "#x") || strings.HasPrefix(ref, "#X") {
			hexPart := ref[2:]
			if len(hexPart) == 0 || len(hexPart) > 6 || !isHexDigits(hexPart) {
				return fmt.Errorf("%w: invalid hex character reference &%s;", ErrMalformedXML, ref)
			}
			i += semi + 1
			continue
		}
		if strings.HasPrefix(ref, "#") {
			decPart := ref[1:]
			if len(decPart) == 0 || len(decPart) > 7 || !isDecDigits(decPart) {
				return fmt.Errorf("%w: invalid decimal character reference &%s;", ErrMalformedXML, ref)
			}
			i += semi + 1
			continue
		}
		return fmt.Errorf("%w: undeclared custom XML entity &%s;", ErrDTDProhibited, ref)
	}
	return nil
}

func checkStructureBounds(b []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = true
	dec.Entity = map[string]string{}
	depth := 0
	tokens := 0
	rootSeen := false
	directiveCount := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrMalformedXML, err)
		}
		tokens++
		if tokens > MaxXMLTokens {
			return fmt.Errorf("%w: XML token limit (%d) exceeded", ErrTooLarge, MaxXMLTokens)
		}
		switch t := tok.(type) {
		case xml.Directive:
			if rootSeen {
				return fmt.Errorf("%w: directive not permitted after root element", ErrDTDProhibited)
			}
			directiveCount++
			if directiveCount > 1 {
				return fmt.Errorf("%w: multiple DOCTYPE declarations", ErrDTDProhibited)
			}
			declBytes := append([]byte("<!"), t...)
			declBytes = append(declBytes, '>')
			_, hasSubset, ok := scanDirectiveEnd(declBytes)
			if !ok || hasSubset {
				return fmt.Errorf("%w: internal DTD subset '[' is prohibited", ErrDTDProhibited)
			}
			m := cxmlDoctypeRe.FindStringSubmatch(string(declBytes))
			if m == nil {
				return fmt.Errorf("%w: non-canonical DOCTYPE declaration", ErrDTDProhibited)
			}
			uri := m[1]
			if uri == "" {
				uri = m[2]
			}
			if !cxmlDTDURIRe.MatchString(uri) {
				return fmt.Errorf("%w: non-cXML DTD URI %q", ErrDTDProhibited, uri)
			}
		case xml.StartElement:
			if !rootSeen {
				rootSeen = true
				if t.Name.Local != "cXML" {
					return fmt.Errorf("%w: root element must be <cXML>, got <%s>", ErrMalformedXML, t.Name.Local)
				}
			}
			depth++
			if depth > MaxNestingDepth {
				return fmt.Errorf("%w: XML depth %d exceeds limit %d", ErrDepthExceeded, depth, MaxNestingDepth)
			}
			if len(t.Attr) > MaxAttributesPerElem {
				return fmt.Errorf("%w: attribute count %d exceeds limit %d", ErrMalformedXML, len(t.Attr), MaxAttributesPerElem)
			}
		case xml.EndElement:
			depth--
		}
	}
	if !rootSeen {
		return fmt.Errorf("%w: missing root <cXML> element", ErrMalformedXML)
	}
	return nil
}

func asciiLower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func hasPrefixASCIIFold(s, prefix []byte) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := range prefix {
		if asciiLower(s[i]) != asciiLower(prefix[i]) {
			return false
		}
	}
	return true
}

// containsTagASCIIFold checks for tag prefixes (e.g. "<!entity") without allocating a full lowercased copy.
func containsTagASCIIFold(s, tagPrefix []byte) bool {
	if len(tagPrefix) == 0 || len(s) < len(tagPrefix) {
		return false
	}
	lead := tagPrefix[0]
	for pos := 0; pos <= len(s)-len(tagPrefix); {
		idx := bytes.IndexByte(s[pos:], lead)
		if idx < 0 {
			return false
		}
		pos += idx
		if hasPrefixASCIIFold(s[pos:], tagPrefix) {
			return true
		}
		pos++
	}
	return false
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isHexDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isDecDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
