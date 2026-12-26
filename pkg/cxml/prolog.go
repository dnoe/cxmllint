package cxml

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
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
	cxmlDoctypeRe = regexp.MustCompile(`(?is)^<!DOCTYPE\s+cXML\s+(?:SYSTEM|PUBLIC\s+(?:"-//cXML//[^"]*"|'-//cXML//[^']*'))\s+(?:"([^"]+)"|'([^']+)')\s*>$`)
	cxmlDTDURIRe  = regexp.MustCompile(`^(?i:https?://xml\.cxml\.org/schemas/cXML/)([0-9]+\.[0-9]+\.[0-9]+)/(cXML|InvoiceDetail|Fulfill|Quote|Contract|Catalog|PaymentRemittance|ServiceEntry|TimeCard|OrganizationData|ApprovalRequest|MasterAgreement|Sourcing|SupplyChain|Receipt|RequestForQuote)\.dtd$`)
	xmlDeclEncRe  = regexp.MustCompile(`(?i)\bencoding\s*=\s*(?:"([^"]*)"|'([^']*)')`)
)

// PrologInfo summarizes the inspected XML header and security checks.
type PrologInfo struct {
	HasBOM      bool
	HasDoctype  bool
	DoctypeDecl string
	DTDVersion  string
	DTDFile     string
	Cleaned     []byte
}

// InspectProlog enforces the byte-0 XML DTD/XXE security firewall and strips optional UTF-8 BOM.
func InspectProlog(raw []byte) (PrologInfo, error) {
	var info PrologInfo
	if len(raw) > MaxDocumentBytes {
		return info, fmt.Errorf("%w: payload exceeds %d bytes", ErrTooLarge, MaxDocumentBytes)
	}
	b := raw
	if decoded, hadUTF16BOM, isUTF16, uErr := normalizeUTF16ToUTF8(b); uErr != nil {
		return info, uErr
	} else if isUTF16 {
		if hadUTF16BOM {
			info.HasBOM = true
		}
		b = decoded
	} else if bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) {
		info.HasBOM = true
		b = b[3:]
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return info, fmt.Errorf("%w: empty XML payload", ErrMalformedXML)
	}

	// Single-pass byte scan: reject illegal XML 1.0 C0 control bytes, inspect prolog/DTD/CDATA/comments/PIs,
	// reject non-whitespace pre-root text, and validate XML entity & character references outside skipped spans.
	doctypeCount := 0
	rootStarted := false
	for i := 0; i < len(trimmed); i++ {
		if b := trimmed[i]; b == 0 {
			return info, fmt.Errorf("%w: NUL byte not allowed", ErrMalformedXML)
		} else if b < 0x20 && b != 0x09 && b != 0x0A && b != 0x0D {
			return info, fmt.Errorf("%w: illegal XML 1.0 control byte 0x%02X", ErrMalformedXML, b)
		}
		if trimmed[i] == '<' {
			if bytes.HasPrefix(trimmed[i:], []byte("<?")) {
				end := bytes.Index(trimmed[i+2:], []byte("?>"))
				if end < 0 {
					return info, fmt.Errorf("%w: unterminated processing instruction", ErrMalformedXML)
				}
				endPos := i + 2 + end + 2
				if bytes.IndexByte(trimmed[i:endPos], 0) >= 0 {
					return info, fmt.Errorf("%w: NUL byte not allowed", ErrMalformedXML)
				}
				i = endPos - 1
				continue
			}
			if bytes.HasPrefix(trimmed[i:], []byte("<!--")) {
				end := bytes.Index(trimmed[i+4:], []byte("-->"))
				if end < 0 {
					return info, fmt.Errorf("%w: unterminated XML comment", ErrMalformedXML)
				}
				endPos := i + 4 + end + 3
				if bytes.IndexByte(trimmed[i:endPos], 0) >= 0 {
					return info, fmt.Errorf("%w: NUL byte not allowed", ErrMalformedXML)
				}
				i = endPos - 1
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
				endPos := i + 9 + end + 3
				if bytes.IndexByte(trimmed[i:endPos], 0) >= 0 {
					return info, fmt.Errorf("%w: NUL byte not allowed", ErrMalformedXML)
				}
				i = endPos - 1
				continue
			}
			for _, forbidden := range [][]byte{
				[]byte("<!entity"),
				[]byte("<!element"),
				[]byte("<!attlist"),
				[]byte("<!notation"),
			} {
				if hasPrefixASCIIFold(trimmed[i:], forbidden) {
					return info, fmt.Errorf("%w: prohibited DTD declaration %q", ErrDTDProhibited, string(forbidden))
				}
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
				endPos := i + endIdx + 1
				if bytes.IndexByte(trimmed[i:endPos], 0) >= 0 {
					return info, fmt.Errorf("%w: NUL byte not allowed", ErrMalformedXML)
				}
				decl := string(trimmed[i:endPos])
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
				info.DoctypeDecl = decl
				info.DTDVersion = uriMatch[1]
				info.DTDFile = uriMatch[2] + ".dtd"
				i = endPos - 1
				continue
			}
			if i+1 < len(trimmed) && (isASCIIAlpha(trimmed[i+1]) || trimmed[i+1] == '_' || trimmed[i+1] == ':') {
				rootStarted = true
			}
			continue
		}
		if !rootStarted && trimmed[i] != ' ' && trimmed[i] != '\t' && trimmed[i] != '\r' && trimmed[i] != '\n' {
			return info, fmt.Errorf("%w: unexpected character data before root <cXML> element", ErrMalformedXML)
		}
		if trimmed[i] != '&' {
			continue
		}
		semi := bytes.IndexByte(trimmed[i+1:], ';')
		if semi < 0 || semi > 32 {
			return info, fmt.Errorf("%w: malformed entity reference", ErrMalformedXML)
		}
		refBytes := trimmed[i+1 : i+1+semi]
		switch string(refBytes) {
		case "amp", "lt", "gt", "quot", "apos":
			i += semi + 1
			continue
		}
		ref := string(refBytes)
		if strings.HasPrefix(ref, "#x") || strings.HasPrefix(ref, "#X") {
			hexPart := ref[2:]
			if len(hexPart) == 0 || !isHexDigits(hexPart) {
				return info, fmt.Errorf("%w: invalid hex character reference &%s;", ErrMalformedXML, ref)
			}
			cp, err := parseCharRefCodePoint(hexPart, 16)
			if err != nil || !isValidXML10Rune(cp) {
				return info, fmt.Errorf("%w: invalid XML 1.0 character reference &%s;", ErrMalformedXML, ref)
			}
			i += semi + 1
			continue
		}
		if strings.HasPrefix(ref, "#") {
			decPart := ref[1:]
			if len(decPart) == 0 || !isDecDigits(decPart) {
				return info, fmt.Errorf("%w: invalid decimal character reference &%s;", ErrMalformedXML, ref)
			}
			cp, err := parseCharRefCodePoint(decPart, 10)
			if err != nil || !isValidXML10Rune(cp) {
				return info, fmt.Errorf("%w: invalid XML 1.0 character reference &%s;", ErrMalformedXML, ref)
			}
			i += semi + 1
			continue
		}
		return info, fmt.Errorf("%w: undeclared custom XML entity &%s;", ErrDTDProhibited, ref)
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

type structFrame struct {
	local  string
	space  string
	counts map[string]int
}

func checkParentChildCardinality(parent *structFrame, child xml.Name) error {
	c := parent.counts[child.Local]
	switch parent.local {
	case "cXML":
		switch child.Local {
		case "Header":
			if c > 1 {
				return fmt.Errorf("%w: multiple <Header> elements are prohibited", ErrMalformedXML)
			}
			if parent.counts["Response"] > 0 {
				return fmt.Errorf("%w: <Header> is prohibited with <Response>", ErrMalformedXML)
			}
		case "Request", "Message", "Response":
			if c > 1 {
				return fmt.Errorf("%w: multiple <%s> elements are prohibited", ErrMalformedXML, child.Local)
			}
			total := parent.counts["Request"] + parent.counts["Message"] + parent.counts["Response"]
			if total > 1 {
				return fmt.Errorf("%w: <cXML> may contain only one of <Request>, <Message>, or <Response>", ErrMalformedXML)
			}
			if child.Local == "Response" && parent.counts["Header"] > 0 {
				return fmt.Errorf("%w: <Response> cannot be combined with <Header>", ErrMalformedXML)
			}
		}
	case "Header":
		switch child.Local {
		case "From", "To", "Sender":
			if c > 1 {
				return fmt.Errorf("%w: multiple <%s> elements in <Header> are prohibited", ErrMalformedXML, child.Local)
			}
		}
	case "Credential":
		switch child.Local {
		case "Identity":
			if c > 1 {
				return fmt.Errorf("%w: multiple <Identity> elements in <Credential> are prohibited", ErrMalformedXML)
			}
		case "SharedSecret", "CredentialMac", "DigitalSignature":
			authTotal := parent.counts["SharedSecret"] + parent.counts["CredentialMac"] + parent.counts["DigitalSignature"]
			if authTotal > 1 {
				return fmt.Errorf("%w: <Credential> may contain at most one authentication element", ErrMalformedXML)
			}
		}
	case "Request":
		total := 0
		for _, n := range parent.counts {
			total += n
		}
		if total > 1 {
			return fmt.Errorf("%w: <Request> must contain exactly one payload element", ErrMalformedXML)
		}
	case "Message":
		// cXML.dtd: <!ELEMENT Message (Status?, %cxml.messages;)>
		if child.Local == "Status" && c > 1 {
			return fmt.Errorf("%w: multiple <Status> elements in <Message> are prohibited", ErrMalformedXML)
		}
		payloadTotal := 0
		for k, n := range parent.counts {
			if k == "Status" {
				continue
			}
			payloadTotal += n
		}
		if payloadTotal > 1 {
			return fmt.Errorf("%w: <Message> must contain exactly one payload element", ErrMalformedXML)
		}
	case "OrderRequest":
		if child.Local == "OrderRequestHeader" && c > 1 {
			return fmt.Errorf("%w: multiple <OrderRequestHeader> elements are prohibited", ErrMalformedXML)
		}
	case "OrderRequestHeader", "PunchOutOrderMessageHeader":
		switch child.Local {
		case "Total", "Shipping", "Tax", "ShipTo", "BillTo":
			if c > 1 {
				return fmt.Errorf("%w: multiple <%s> elements in <%s> are prohibited", ErrMalformedXML, child.Local, parent.local)
			}
		}
	case "PunchOutOrderMessage":
		switch child.Local {
		case "BuyerCookie", "PunchOutOrderMessageHeader":
			if c > 1 {
				return fmt.Errorf("%w: multiple <%s> elements in <PunchOutOrderMessage> are prohibited", ErrMalformedXML, child.Local)
			}
		}
	case "PunchOutSetupRequest":
		switch child.Local {
		case "BuyerCookie", "BrowserFormPost", "SupplierSetup", "ShipTo", "SelectedItem":
			if c > 1 {
				return fmt.Errorf("%w: multiple <%s> elements in <PunchOutSetupRequest> are prohibited", ErrMalformedXML, child.Local)
			}
		}
	case "InvoiceDetailRequest":
		switch child.Local {
		case "InvoiceDetailRequestHeader", "InvoiceDetailSummary":
			if c > 1 {
				return fmt.Errorf("%w: multiple <%s> elements in <InvoiceDetailRequest> are prohibited", ErrMalformedXML, child.Local)
			}
		}
	case "InvoiceDetailSummary":
		switch child.Local {
		case "SubtotalAmount", "Tax", "SpecialHandlingAmount", "ShippingAmount",
			"GrossAmount", "NetAmount", "DepositAmount", "DueAmount":
			if c > 1 {
				return fmt.Errorf("%w: multiple <%s> elements in <InvoiceDetailSummary> are prohibited", ErrMalformedXML, child.Local)
			}
		case "InvoiceDetailDiscount", "Discount":
			if parent.counts["InvoiceDetailDiscount"]+parent.counts["Discount"] > 1 {
				return fmt.Errorf("%w: multiple discount elements in <InvoiceDetailSummary> are prohibited", ErrMalformedXML)
			}
		}
	case "InvoiceDetailItem", "InvoiceDetailServiceItem":
		switch child.Local {
		case "UnitPrice", "UnitOfMeasure", "PriceBasisQuantity", "SubtotalAmount", "Tax",
			"InvoiceDetailLineShipping", "ShippingAmount",
			"InvoiceDetailLineSpecialHandling", "SpecialHandlingAmount",
			"InvoiceDetailDiscount", "GrossAmount", "NetAmount":
			if c > 1 {
				return fmt.Errorf("%w: multiple <%s> elements in <%s> are prohibited", ErrMalformedXML, child.Local, parent.local)
			}
		}
	case "ConfirmationRequest":
		switch child.Local {
		case "ConfirmationHeader", "OrderReference":
			if c > 1 {
				return fmt.Errorf("%w: multiple <%s> elements in <ConfirmationRequest> are prohibited", ErrMalformedXML, child.Local)
			}
		}
	case "ShipNoticeRequest":
		// Fulfill.dtd: <!ELEMENT ShipNoticeRequest (ShipNoticeHeader, ShipControl*, ShipNoticePortion*)>
		if child.Local == "ShipNoticeHeader" && c > 1 {
			return fmt.Errorf("%w: multiple <ShipNoticeHeader> elements in <ShipNoticeRequest> are prohibited", ErrMalformedXML)
		}
	case "StatusUpdateRequest":
		switch child.Local {
		case "DocumentReference", "Status", "InvoiceStatus", "PaymentStatus":
			if c > 1 {
				return fmt.Errorf("%w: multiple <%s> elements in <StatusUpdateRequest> are prohibited", ErrMalformedXML, child.Local)
			}
		}
	case "Response":
		switch child.Local {
		case "Status":
			if c > 1 {
				return fmt.Errorf("%w: multiple <Status> elements in <Response> are prohibited", ErrMalformedXML)
			}
		case "PunchOutSetupResponse", "ProfileResponse":
			if parent.counts["PunchOutSetupResponse"]+parent.counts["ProfileResponse"] > 1 {
				return fmt.Errorf("%w: multiple response payload elements in <Response> are prohibited", ErrMalformedXML)
			}
		}
	case "Total", "SubtotalAmount", "ShippingAmount", "SpecialHandlingAmount",
		"GrossAmount", "NetAmount", "DepositAmount", "DueAmount",
		"UnitPrice", "TaxAmount", "TaxableAmount", "Tax", "Shipping",
		"InvoiceDetailDiscount", "Discount", "InvoiceDetailLineShipping",
		"InvoiceDetailLineSpecialHandling", "TotalCharges", "TotalAllowances":
		if child.Local == "Money" && c > 1 {
			return fmt.Errorf("%w: multiple <Money> elements in <%s> are prohibited", ErrMalformedXML, parent.local)
		}
	}
	return nil
}

func checkStructureBounds(b []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = true
	dec.Entity = map[string]string{}
	dec.CharsetReader = cxmlCharsetReader
	depth := 0
	tokens := 0
	rootSeen := false
	rootClosed := false
	directiveCount := 0
	dsigDepth := 0
	var stack []structFrame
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
			if rootClosed {
				return fmt.Errorf("%w: unexpected trailing element <%s> after </cXML>", ErrMalformedXML, t.Name.Local)
			}
			if !rootSeen {
				rootSeen = true
				if t.Name.Local != "cXML" {
					return fmt.Errorf("%w: root element must be <cXML>, got <%s>", ErrMalformedXML, t.Name.Local)
				}
				if t.Name.Space != "" {
					return fmt.Errorf("%w: root <cXML> element must not use a foreign namespace %q", ErrMalformedXML, t.Name.Space)
				}
			} else if dsigDepth == 0 {
				if t.Name.Local == "Signature" && t.Name.Space == "http://www.w3.org/2000/09/xmldsig#" {
					dsigDepth = depth + 1
				} else if t.Name.Space != "" {
					return fmt.Errorf("%w: foreign XML namespace %q on <%s> is not permitted in cXML", ErrMalformedXML, t.Name.Space, t.Name.Local)
				}
			}
			depth++
			if depth > MaxNestingDepth {
				return fmt.Errorf("%w: XML depth %d exceeds limit %d", ErrDepthExceeded, depth, MaxNestingDepth)
			}
			if len(t.Attr) > MaxAttributesPerElem {
				return fmt.Errorf("%w: attribute count %d exceeds limit %d", ErrMalformedXML, len(t.Attr), MaxAttributesPerElem)
			}
			if len(stack) > 0 {
				parent := &stack[len(stack)-1]
				if parent.counts == nil {
					parent.counts = make(map[string]int, 4)
				}
				parent.counts[t.Name.Local]++
				if err := checkParentChildCardinality(parent, t.Name); err != nil {
					return err
				}
			}
			stack = append(stack, structFrame{local: t.Name.Local, space: t.Name.Space})
		case xml.CharData:
			if !rootSeen && len(bytes.TrimSpace(t)) > 0 {
				return fmt.Errorf("%w: unexpected character data before <cXML>", ErrMalformedXML)
			}
			if rootClosed && len(bytes.TrimSpace(t)) > 0 {
				return fmt.Errorf("%w: unexpected trailing character data after </cXML>", ErrMalformedXML)
			}
		case xml.EndElement:
			if dsigDepth > 0 && depth == dsigDepth {
				dsigDepth = 0
			}
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			depth--
			if depth == 0 && rootSeen {
				rootClosed = true
			}
		}
	}
	if !rootSeen {
		return fmt.Errorf("%w: missing root <cXML> element", ErrMalformedXML)
	}
	return nil
}

var cp1252Table = [32]rune{
	0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD,
	0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
}

type singleByteUTF8Reader struct {
	r      io.Reader
	is1252 bool
	raw    [1024]byte
	out    []byte
}

func (s *singleByteUTF8Reader) Read(p []byte) (int, error) {
	if len(s.out) == 0 {
		n, err := s.r.Read(s.raw[:])
		if n > 0 {
			var encBuf [utf8.UTFMax]byte
			for i := 0; i < n; i++ {
				b := s.raw[i]
				if b < 0x80 {
					s.out = append(s.out, b)
					continue
				}
				var r rune
				if s.is1252 && b >= 0x80 && b <= 0x9F {
					r = cp1252Table[b-0x80]
				} else {
					r = rune(b)
				}
				w := utf8.EncodeRune(encBuf[:], r)
				s.out = append(s.out, encBuf[:w]...)
			}
		}
		if len(s.out) == 0 {
			return 0, err
		}
	}
	copied := copy(p, s.out)
	s.out = s.out[copied:]
	return copied, nil
}

// CharsetReader transcodes legacy cXML encodings (US-ASCII, ISO-8859-1, Windows-1252) to UTF-8.
func CharsetReader(charset string, input io.Reader) (io.Reader, error) {
	return cxmlCharsetReader(charset, input)
}

func normalizeUTF16ToUTF8(b []byte) (out []byte, hadBOM bool, isUTF16 bool, err error) {
	var bigEndian bool
	payload := b
	switch {
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE:
		hadBOM = true
		isUTF16 = true
		bigEndian = false
		payload = b[2:]
	case len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF:
		hadBOM = true
		isUTF16 = true
		bigEndian = true
		payload = b[2:]
	case len(b) >= 4 && b[0] == '<' && b[1] == 0x00 && (b[2] == '?' || b[2] == 'c' || b[2] == '!') && b[3] == 0x00:
		isUTF16 = true
		bigEndian = false
	case len(b) >= 4 && b[0] == 0x00 && b[1] == '<' && b[2] == 0x00 && (b[3] == '?' || b[3] == 'c' || b[3] == '!'):
		isUTF16 = true
		bigEndian = true
	default:
		return nil, false, false, nil
	}
	if len(payload)%2 != 0 {
		return nil, hadBOM, true, fmt.Errorf("%w: odd byte length in UTF-16 XML payload", ErrMalformedXML)
	}
	// Each UTF-16 code unit (2 bytes) decodes to at least 1 UTF-8 byte, so any input
	// longer than 2*MaxDocumentBytes is guaranteed to exceed MaxDocumentBytes once decoded.
	if len(payload) > MaxDocumentBytes*2 {
		return nil, hadBOM, true, fmt.Errorf("%w: decoded payload exceeds %d bytes", ErrTooLarge, MaxDocumentBytes)
	}
	initCap := len(payload)/2 + 64
	if initCap > MaxDocumentBytes {
		initCap = MaxDocumentBytes
	}
	utf8Bytes := make([]byte, 0, initCap)
	var encBuf [utf8.UTFMax]byte
	for i := 0; i < len(payload); {
		var u uint16
		if bigEndian {
			u = uint16(payload[i])<<8 | uint16(payload[i+1])
		} else {
			u = uint16(payload[i]) | uint16(payload[i+1])<<8
		}
		i += 2
		if u == 0 {
			return nil, hadBOM, true, fmt.Errorf("%w: NUL byte not allowed", ErrMalformedXML)
		}
		var r rune
		if utf16.IsSurrogate(rune(u)) && u >= 0xD800 && u <= 0xDBFF && i+1 < len(payload) {
			var u2 uint16
			if bigEndian {
				u2 = uint16(payload[i])<<8 | uint16(payload[i+1])
			} else {
				u2 = uint16(payload[i]) | uint16(payload[i+1])<<8
			}
			if u2 >= 0xDC00 && u2 <= 0xDFFF {
				r = utf16.DecodeRune(rune(u), rune(u2))
				i += 2
			} else {
				r = utf8.RuneError
			}
		} else if utf16.IsSurrogate(rune(u)) {
			r = utf8.RuneError
		} else {
			r = rune(u)
		}
		if r == '\uFEFF' && len(utf8Bytes) == 0 {
			continue
		}
		w := utf8.EncodeRune(encBuf[:], r)
		if len(utf8Bytes)+w > MaxDocumentBytes {
			return nil, hadBOM, true, fmt.Errorf("%w: decoded payload exceeds %d bytes", ErrTooLarge, MaxDocumentBytes)
		}
		utf8Bytes = append(utf8Bytes, encBuf[:w]...)
	}
	if bytes.HasPrefix(bytes.TrimSpace(utf8Bytes), []byte("<?xml")) {
		if end := bytes.Index(utf8Bytes, []byte("?>")); end >= 0 {
			header := utf8Bytes[:end+2]
			rewritten := xmlDeclEncRe.ReplaceAllFunc(header, func(m []byte) []byte {
				lower := strings.ToLower(string(m))
				if strings.Contains(lower, "utf-16") || strings.Contains(lower, "utf16") {
					return []byte(`encoding="UTF-8"`)
				}
				return m
			})
			if !bytes.Equal(header, rewritten) {
				if len(rewritten) <= len(header) {
					diff := len(header) - len(rewritten)
					copy(utf8Bytes, rewritten)
					copy(utf8Bytes[len(rewritten):], utf8Bytes[len(header):])
					utf8Bytes = utf8Bytes[:len(utf8Bytes)-diff]
				} else {
					newLen := len(rewritten) + len(utf8Bytes) - len(header)
					if newLen > MaxDocumentBytes {
						return nil, hadBOM, true, fmt.Errorf("%w: decoded payload exceeds %d bytes", ErrTooLarge, MaxDocumentBytes)
					}
					merged := make([]byte, newLen)
					copy(merged, rewritten)
					copy(merged[len(rewritten):], utf8Bytes[len(header):])
					utf8Bytes = merged
				}
			}
		}
	}
	return utf8Bytes, hadBOM, true, nil
}

// cxmlCharsetReader transcodes common legacy cXML encodings (US-ASCII, ISO-8859-1, Windows-1252) to UTF-8.
func cxmlCharsetReader(charset string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "", "utf-8", "utf8", "us-ascii", "ascii":
		return input, nil
	case "iso-8859-1", "iso8859-1", "latin1", "latin-1", "iso_8859-1":
		return &singleByteUTF8Reader{r: input, is1252: false}, nil
	case "windows-1252", "cp1252":
		return &singleByteUTF8Reader{r: input, is1252: true}, nil
	default:
		return nil, fmt.Errorf("unsupported XML charset %q", charset)
	}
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

func parseCharRefCodePoint(s string, base int) (rune, error) {
	// Skip leading zeros so valid padded references like &#x00000041; succeed.
	i := 0
	for i < len(s) && s[i] == '0' {
		i++
	}
	if i == len(s) {
		return 0, nil
	}
	digits := s[i:]
	if len(digits) > 7 {
		return 0, errors.New("code point out of range")
	}
	var val uint64
	for j := 0; j < len(digits); j++ {
		c := digits[j]
		var d uint64
		switch {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case base == 16 && c >= 'a' && c <= 'f':
			d = uint64(c-'a') + 10
		case base == 16 && c >= 'A' && c <= 'F':
			d = uint64(c-'A') + 10
		default:
			return 0, errors.New("invalid digit")
		}
		val = val*uint64(base) + d
		if val > 0x10FFFF {
			return 0, errors.New("code point out of range")
		}
	}
	return rune(val), nil
}

func isValidXML10Rune(r rune) bool {
	return r == 0x09 || r == 0x0A || r == 0x0D ||
		(r >= 0x20 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0xFFFD) ||
		(r >= 0x10000 && r <= 0x10FFFF)
}
