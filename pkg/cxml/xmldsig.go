package cxml

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	xmlDSigNS    = "http://www.w3.org/2000/09/xmldsig#"
	xmlExcC14NNS = "http://www.w3.org/2001/10/xml-exc-c14n#"
	xmlNSURI     = "http://www.w3.org/XML/1998/namespace"

	c14n10            = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
	c14n10Comments    = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
	c14n11            = "http://www.w3.org/2006/12/xml-c14n11"
	c14n11Comments    = "http://www.w3.org/2006/12/xml-c14n11#WithComments"
	excC14N10         = "http://www.w3.org/2001/10/xml-exc-c14n#"
	excC14N10Comments = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
	envelopedSig      = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"

	algRSASHA256   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	algRSASHA384   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
	algRSASHA512   = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	algECDSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	algECDSASHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
	algECDSASHA512 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"

	digestSHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
	digestSHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384"
	digestSHA512 = "http://www.w3.org/2001/04/xmlenc#sha512"
)

type domNodeKind int

const (
	domElement domNodeKind = iota
	domText
	domComment
	domPI
)

type domAttr struct {
	Prefix string
	Local  string
	Space  string
	Value  string
}

type domNSDecl struct {
	Prefix string // "" for default xmlns="..."
	URI    string
}

type domNode struct {
	Kind     domNodeKind
	Prefix   string
	Local    string
	Space    string
	NSDecls  []domNSDecl
	Attrs    []domAttr
	Text     string
	PITarget string
	Children []*domNode
	Parent   *domNode
}

func (n *domNode) qname() string {
	if n.Prefix != "" {
		return n.Prefix + ":" + n.Local
	}
	return n.Local
}

func (n *domNode) attrVal(local string) string {
	for _, a := range n.Attrs {
		if a.Local == local && (a.Space == "" || a.Space == xmlNSURI) {
			return a.Value
		}
	}
	return ""
}

func (n *domNode) idValue() string {
	for _, a := range n.Attrs {
		if (a.Space == xmlNSURI && a.Local == "id") || (a.Space == "" && (a.Local == "Id" || a.Local == "id" || a.Local == "ID")) {
			if strings.TrimSpace(a.Value) != "" {
				return strings.TrimSpace(a.Value)
			}
		}
	}
	return ""
}

func (n *domNode) childByName(space, local string) *domNode {
	for _, ch := range n.Children {
		if ch.Kind == domElement && ch.Local == local && (space == "" || ch.Space == space) {
			return ch
		}
	}
	return nil
}

func (n *domNode) childrenByName(space, local string) []*domNode {
	var out []*domNode
	for _, ch := range n.Children {
		if ch.Kind == domElement && ch.Local == local && (space == "" || ch.Space == space) {
			out = append(out, ch)
		}
	}
	return out
}

func (n *domNode) textContent() string {
	var sb strings.Builder
	for _, ch := range n.Children {
		if ch.Kind == domText {
			sb.WriteString(ch.Text)
		} else if ch.Kind == domElement {
			sb.WriteString(ch.textContent())
		}
	}
	return sb.String()
}

func parseXMLDOM(raw []byte) (*domNode, error) {
	norm := normalizeXMLLineEndings(string(raw))
	var root *domNode
	var stack []*domNode
	nsStack := []map[string]string{{
		"xml": xmlNSURI,
	}}

	resolvePrefix := func(prefix string) string {
		for i := len(nsStack) - 1; i >= 0; i-- {
			if u, ok := nsStack[i][prefix]; ok {
				return u
			}
		}
		return ""
	}

	i := 0
	n := len(norm)
	tokens := 0
	countToken := func() error {
		tokens++
		if tokens > MaxXMLTokens {
			return fmt.Errorf("%w: XML token limit (%d) exceeded", ErrTooLarge, MaxXMLTokens)
		}
		return nil
	}
	for i < n {
		if norm[i] != '<' {
			j := strings.IndexByte(norm[i:], '<')
			if j < 0 {
				j = n - i
			}
			if err := countToken(); err != nil {
				return nil, err
			}
			txt := unescapeXMLText(norm[i : i+j])
			if len(stack) > 0 && txt != "" {
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, &domNode{Kind: domText, Text: txt, Parent: parent})
			}
			i += j
			continue
		}
		if err := countToken(); err != nil {
			return nil, err
		}
		if strings.HasPrefix(norm[i:], "<!--") {
			end := strings.Index(norm[i+4:], "-->")
			if end < 0 {
				return nil, fmt.Errorf("%w: unterminated XML comment", ErrMalformedXML)
			}
			cText := norm[i+4 : i+4+end]
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, &domNode{Kind: domComment, Text: cText, Parent: parent})
			}
			i = i + 4 + end + 3
			continue
		}
		if strings.HasPrefix(norm[i:], "<![CDATA[") {
			end := strings.Index(norm[i+9:], "]]>")
			if end < 0 {
				return nil, fmt.Errorf("%w: unterminated CDATA", ErrMalformedXML)
			}
			cText := norm[i+9 : i+9+end]
			if len(stack) > 0 && cText != "" {
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, &domNode{Kind: domText, Text: cText, Parent: parent})
			}
			i = i + 9 + end + 3
			continue
		}
		if strings.HasPrefix(norm[i:], "<?") {
			end := strings.Index(norm[i+2:], "?>")
			if end < 0 {
				return nil, fmt.Errorf("%w: unterminated PI", ErrMalformedXML)
			}
			piBody := norm[i+2 : i+2+end]
			if !strings.HasPrefix(strings.ToLower(piBody), "xml") && len(stack) > 0 {
				target, data, _ := cutXMLWS(piBody)
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, &domNode{
					Kind:     domPI,
					PITarget: target,
					Text:     strings.TrimLeft(data, " \t\r\n"),
					Parent:   parent,
				})
			}
			i = i + 2 + end + 2
			continue
		}
		if strings.HasPrefix(norm[i:], "<!") {
			endIdx, _, ok := scanDirectiveEnd([]byte(norm[i:]))
			if !ok {
				return nil, fmt.Errorf("%w: unterminated directive", ErrMalformedXML)
			}
			i = i + endIdx + 1
			continue
		}
		if strings.HasPrefix(norm[i:], "</") {
			end := strings.IndexByte(norm[i+2:], '>')
			if end < 0 {
				return nil, fmt.Errorf("%w: unterminated end tag", ErrMalformedXML)
			}
			if len(stack) == 0 {
				return nil, fmt.Errorf("%w: unexpected end tag", ErrMalformedXML)
			}
			closeQName := strings.TrimSpace(norm[i+2 : i+2+end])
			top := stack[len(stack)-1]
			if closeQName != top.qname() {
				return nil, fmt.Errorf("%w: mismatched closing tag </%s> for <%s>", ErrMalformedXML, closeQName, top.qname())
			}
			stack = stack[:len(stack)-1]
			nsStack = nsStack[:len(nsStack)-1]
			i = i + 2 + end + 1
			continue
		}

		tagEnd, selfClose, qname, rawAttrs, err := scanStartTag(norm, i)
		if err != nil {
			return nil, err
		}
		prefix, local := splitQName(qname)
		scope := make(map[string]string)
		var nsDecls []domNSDecl
		var attrs []domAttr

		for _, ra := range rawAttrs {
			ap, al := splitQName(ra.qname)
			val := unescapeXMLAttr(ra.value)
			if ap == "" && al == "xmlns" {
				scope[""] = val
				nsDecls = append(nsDecls, domNSDecl{Prefix: "", URI: val})
			} else if ap == "xmlns" {
				scope[al] = val
				nsDecls = append(nsDecls, domNSDecl{Prefix: al, URI: val})
			} else {
				attrs = append(attrs, domAttr{Prefix: ap, Local: al, Value: val})
			}
		}

		nsStack = append(nsStack, scope)
		for idx := range attrs {
			if attrs[idx].Prefix != "" {
				attrs[idx].Space = resolvePrefix(attrs[idx].Prefix)
			}
		}
		node := &domNode{
			Kind:    domElement,
			Prefix:  prefix,
			Local:   local,
			Space:   resolvePrefix(prefix),
			NSDecls: nsDecls,
			Attrs:   attrs,
		}
		if len(stack) > 0 {
			parent := stack[len(stack)-1]
			node.Parent = parent
			parent.Children = append(parent.Children, node)
		} else {
			root = node
		}
		if selfClose {
			nsStack = nsStack[:len(nsStack)-1]
		} else {
			if len(stack)+1 > MaxNestingDepth {
				return nil, fmt.Errorf("%w: XML depth %d exceeds limit %d", ErrDepthExceeded, len(stack)+1, MaxNestingDepth)
			}
			stack = append(stack, node)
		}
		i = tagEnd
	}
	if len(stack) != 0 {
		return nil, fmt.Errorf("%w: unclosed element <%s>", ErrMalformedXML, stack[len(stack)-1].qname())
	}
	if root == nil {
		return nil, fmt.Errorf("%w: empty DOM", ErrMalformedXML)
	}
	return root, nil
}

type rawDOMAttr struct {
	qname string
	value string
}

func scanStartTag(s string, start int) (next int, selfClose bool, qname string, attrs []rawDOMAttr, err error) {
	i := start + 1
	n := len(s)
	nameStart := i
	for i < n && !isXMLWS(s[i]) && s[i] != '>' && s[i] != '/' {
		i++
	}
	qname = s[nameStart:i]
	if qname == "" {
		return 0, false, "", nil, fmt.Errorf("%w: empty start tag name", ErrMalformedXML)
	}
	for i < n {
		for i < n && isXMLWS(s[i]) {
			i++
		}
		if i >= n {
			return 0, false, "", nil, fmt.Errorf("%w: unterminated start tag", ErrMalformedXML)
		}
		if s[i] == '>' {
			return i + 1, false, qname, attrs, nil
		}
		if i+1 < n && s[i] == '/' && s[i+1] == '>' {
			return i + 2, true, qname, attrs, nil
		}
		aStart := i
		for i < n && !isXMLWS(s[i]) && s[i] != '=' && s[i] != '>' {
			i++
		}
		aq := s[aStart:i]
		for i < n && isXMLWS(s[i]) {
			i++
		}
		if i >= n || s[i] != '=' {
			return 0, false, "", nil, fmt.Errorf("%w: malformed attribute %q", ErrMalformedXML, aq)
		}
		i++
		for i < n && isXMLWS(s[i]) {
			i++
		}
		if i >= n || (s[i] != '"' && s[i] != '\'') {
			return 0, false, "", nil, fmt.Errorf("%w: unquoted attribute %q", ErrMalformedXML, aq)
		}
		q := s[i]
		i++
		vStart := i
		for i < n && s[i] != q {
			i++
		}
		if i >= n {
			return 0, false, "", nil, fmt.Errorf("%w: unterminated attribute value", ErrMalformedXML)
		}
		attrs = append(attrs, rawDOMAttr{qname: aq, value: s[vStart:i]})
		i++
	}
	return 0, false, "", nil, fmt.Errorf("%w: unterminated start tag", ErrMalformedXML)
}

func normalizeXMLLineEndings(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

func isXMLWS(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func cutXMLWS(s string) (head, tail string, found bool) {
	for i := 0; i < len(s); i++ {
		if isXMLWS(s[i]) {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

func splitQName(q string) (prefix, local string) {
	if p, l, ok := strings.Cut(q, ":"); ok {
		return p, l
	}
	return "", q
}

func unescapeXMLText(s string) string {
	return unescapeXMLEntities(s, false)
}

func unescapeXMLAttr(s string) string {
	return unescapeXMLEntities(s, true)
}

func unescapeXMLEntities(s string, isAttr bool) string {
	if !strings.ContainsRune(s, '&') && (!isAttr || !strings.ContainsAny(s, "\t\n\r")) {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isAttr && (c == '\t' || c == '\n' || c == '\r') {
			sb.WriteByte(' ')
			continue
		}
		if c != '&' {
			sb.WriteByte(c)
			continue
		}
		semi := strings.IndexByte(s[i+1:], ';')
		if semi < 0 {
			sb.WriteByte(c)
			continue
		}
		ref := s[i+1 : i+1+semi]
		switch ref {
		case "amp":
			sb.WriteByte('&')
		case "lt":
			sb.WriteByte('<')
		case "gt":
			sb.WriteByte('>')
		case "quot":
			sb.WriteByte('"')
		case "apos":
			sb.WriteByte('\'')
		default:
			if strings.HasPrefix(ref, "#x") || strings.HasPrefix(ref, "#X") {
				if v, err := strconv.ParseInt(ref[2:], 16, 32); err == nil && isValidXML10Rune(rune(v)) {
					sb.WriteRune(rune(v))
				}
			} else if strings.HasPrefix(ref, "#") {
				if v, err := strconv.ParseInt(ref[1:], 10, 32); err == nil && isValidXML10Rune(rune(v)) {
					sb.WriteRune(rune(v))
				}
			} else {
				sb.WriteByte('&')
				sb.WriteString(ref)
				sb.WriteByte(';')
			}
		}
		i += semi + 1
	}
	return sb.String()
}

// canonicalizeNode implements Inclusive C14N 1.0/1.1 and Exclusive C14N 1.0 over subtree target,
// optionally omitting omitNode (used for enveloped-signature removal).
func canonicalizeNode(target, omitNode *domNode, alg string, inclusivePrefixes []string) ([]byte, error) {
	if target == nil || target.Kind != domElement {
		return nil, fmt.Errorf("canonicalize requires element target")
	}
	exclusive := false
	withComments := false
	switch alg {
	case "", c14n10, c14n11:
	case c14n10Comments, c14n11Comments:
		withComments = true
	case excC14N10:
		exclusive = true
	case excC14N10Comments:
		exclusive = true
		withComments = true
	default:
		return nil, fmt.Errorf("unsupported C14N algorithm %q", alg)
	}

	incSet := make(map[string]bool, len(inclusivePrefixes))
	for _, p := range inclusivePrefixes {
		if p == "#default" {
			incSet[""] = true
		} else if p != "" {
			incSet[p] = true
		}
	}

	// Collect ancestor scope stack (from root down to target.Parent).
	var ancestors []*domNode
	for p := target.Parent; p != nil; p = p.Parent {
		ancestors = append(ancestors, p)
	}
	slices.Reverse(ancestors)

	inScope := map[string]string{}
	rendered := map[string]string{}
	var xmlAttrsInherited []domAttr

	for _, anc := range ancestors {
		for _, nd := range anc.NSDecls {
			inScope[nd.Prefix] = nd.URI
		}
		if !exclusive {
			for _, a := range anc.Attrs {
				if a.Space == xmlNSURI {
					setOrReplaceXMLAttr(&xmlAttrsInherited, a)
				}
			}
		}
	}

	var buf bytes.Buffer
	writeC14NSubtree(&buf, target, omitNode, exclusive, withComments, incSet, inScope, rendered, xmlAttrsInherited, true)
	return buf.Bytes(), nil
}

func setOrReplaceXMLAttr(list *[]domAttr, a domAttr) {
	for i := range *list {
		if (*list)[i].Local == a.Local {
			(*list)[i] = a
			return
		}
	}
	*list = append(*list, a)
}

func writeC14NSubtree(
	buf *bytes.Buffer,
	node *domNode,
	omitNode *domNode,
	exclusive bool,
	withComments bool,
	incSet map[string]bool,
	parentInScope map[string]string,
	parentRendered map[string]string,
	inheritedXMLAttrs []domAttr,
	isSubtreeRoot bool,
) {
	if node == omitNode {
		return
	}
	switch node.Kind {
	case domComment:
		if withComments {
			buf.WriteString("<!--")
			buf.WriteString(node.Text)
			buf.WriteString("-->")
		}
		return
	case domPI:
		buf.WriteString("<?")
		buf.WriteString(node.PITarget)
		if node.Text != "" {
			buf.WriteByte(' ')
			buf.WriteString(node.Text)
		}
		buf.WriteString("?>")
		return
	case domText:
		writeC14NText(buf, node.Text)
		return
	}

	// Copy in-scope and rendered maps for this element frame.
	inScope := make(map[string]string, len(parentInScope)+len(node.NSDecls))
	for k, v := range parentInScope {
		inScope[k] = v
	}
	for _, nd := range node.NSDecls {
		inScope[nd.Prefix] = nd.URI
	}
	rendered := make(map[string]string, len(parentRendered))
	for k, v := range parentRendered {
		rendered[k] = v
	}

	var nsOut []domNSDecl
	if exclusive {
		needed := map[string]bool{
			node.Prefix: true,
		}
		for _, a := range node.Attrs {
			if a.Prefix != "" && a.Prefix != "xml" {
				needed[a.Prefix] = true
			}
		}
		for p := range incSet {
			needed[p] = true
		}
		for p := range needed {
			if p == "xml" {
				continue
			}
			uri, ok := inScope[p]
			if !ok {
				if p == "" {
					// Default namespace absent; only emit xmlns="" if parent rendered a non-empty default namespace.
					if prev, had := rendered[""]; had && prev != "" {
						nsOut = append(nsOut, domNSDecl{Prefix: "", URI: ""})
						rendered[""] = ""
					}
				}
				continue
			}
			if p == "" && uri == "" {
				if prev, had := rendered[""]; had && prev != "" {
					nsOut = append(nsOut, domNSDecl{Prefix: "", URI: ""})
					rendered[""] = ""
				}
				continue
			}
			if prev, had := rendered[p]; !had || prev != uri {
				nsOut = append(nsOut, domNSDecl{Prefix: p, URI: uri})
				rendered[p] = uri
			}
		}
	} else {
		// Inclusive C14N: render all in-scope namespace declarations differing from rendered,
		// omitting xmlns="" unless default namespace was previously rendered non-empty.
		for p, uri := range inScope {
			if p == "xml" && uri == xmlNSURI {
				continue
			}
			if p == "" && uri == "" {
				if prev, had := rendered[""]; had && prev != "" {
					nsOut = append(nsOut, domNSDecl{Prefix: "", URI: ""})
					rendered[""] = ""
				}
				continue
			}
			if prev, had := rendered[p]; !had || prev != uri {
				nsOut = append(nsOut, domNSDecl{Prefix: p, URI: uri})
				rendered[p] = uri
			}
		}
	}

	// Sort namespace declarations: default "" first, then lexicographical by Prefix.
	slices.SortFunc(nsOut, func(a, b domNSDecl) int {
		if a.Prefix == b.Prefix {
			return 0
		}
		if a.Prefix == "" {
			return -1
		}
		if b.Prefix == "" {
			return 1
		}
		return strings.Compare(a.Prefix, b.Prefix)
	})

	attrsOut := slices.Clone(node.Attrs)
	if !exclusive && isSubtreeRoot && len(inheritedXMLAttrs) > 0 {
		for _, ia := range inheritedXMLAttrs {
			present := false
			for _, a := range attrsOut {
				if a.Space == xmlNSURI && a.Local == ia.Local {
					present = true
					break
				}
			}
			if !present {
				attrsOut = append(attrsOut, ia)
			}
		}
	}
	// Sort attributes by (Space, Local).
	slices.SortFunc(attrsOut, func(a, b domAttr) int {
		if c := strings.Compare(a.Space, b.Space); c != 0 {
			return c
		}
		return strings.Compare(a.Local, b.Local)
	})

	buf.WriteByte('<')
	buf.WriteString(node.qname())
	for _, nd := range nsOut {
		if nd.Prefix == "" {
			buf.WriteString(` xmlns="`)
		} else {
			buf.WriteString(` xmlns:` + nd.Prefix + `="`)
		}
		writeC14NAttrValue(buf, nd.URI)
		buf.WriteByte('"')
	}
	for _, a := range attrsOut {
		buf.WriteByte(' ')
		if a.Prefix != "" {
			buf.WriteString(a.Prefix + ":" + a.Local)
		} else {
			buf.WriteString(a.Local)
		}
		buf.WriteString(`="`)
		writeC14NAttrValue(buf, a.Value)
		buf.WriteByte('"')
	}
	buf.WriteByte('>')

	for _, ch := range node.Children {
		writeC14NSubtree(buf, ch, omitNode, exclusive, withComments, incSet, inScope, rendered, nil, false)
	}

	buf.WriteString("</")
	buf.WriteString(node.qname())
	buf.WriteByte('>')
}

func writeC14NText(buf *bytes.Buffer, s string) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&':
			buf.WriteString("&amp;")
		case '<':
			buf.WriteString("&lt;")
		case '>':
			buf.WriteString("&gt;")
		case '\r':
			buf.WriteString("&#xD;")
		default:
			buf.WriteByte(s[i])
		}
	}
}

func writeC14NAttrValue(buf *bytes.Buffer, s string) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&':
			buf.WriteString("&amp;")
		case '<':
			buf.WriteString("&lt;")
		case '"':
			buf.WriteString("&quot;")
		case '\t':
			buf.WriteString("&#x9;")
		case '\n':
			buf.WriteString("&#xA;")
		case '\r':
			buf.WriteString("&#xD;")
		default:
			buf.WriteByte(s[i])
		}
	}
}

func hasSignatureToken(raw []byte) bool {
	return bytes.Contains(raw, []byte("Signature"))
}

func transcodeXMLToUTF8(raw []byte) ([]byte, error) {
	enc := detectXMLDeclEncoding(raw)
	if enc == "" || strings.EqualFold(enc, "utf-8") || strings.EqualFold(enc, "utf8") {
		return raw, nil
	}
	r, err := cxmlCharsetReader(enc, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	const maxTranscoded = MaxDocumentBytes * 4
	out, err := io.ReadAll(io.LimitReader(r, maxTranscoded+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxTranscoded {
		return nil, fmt.Errorf("%w: transcoded payload exceeds %d bytes", ErrTooLarge, maxTranscoded)
	}
	return out, nil
}

func detectXMLDeclEncoding(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if !bytes.HasPrefix(trimmed, []byte("<?xml")) {
		return ""
	}
	end := bytes.Index(trimmed, []byte("?>"))
	if end < 0 || end > 256 {
		return ""
	}
	decl := string(trimmed[:end])
	idx := strings.Index(strings.ToLower(decl), "encoding")
	if idx < 0 {
		return ""
	}
	rest := strings.TrimSpace(decl[idx+len("encoding"):])
	if !strings.HasPrefix(rest, "=") {
		return ""
	}
	rest = strings.TrimSpace(rest[1:])
	if len(rest) < 2 || (rest[0] != '"' && rest[0] != '\'') {
		return ""
	}
	q := rest[0]
	closeIdx := strings.IndexByte(rest[1:], q)
	if closeIdx < 0 {
		return ""
	}
	return strings.TrimSpace(rest[1 : 1+closeIdx])
}

func verifyXMLDSig(cleaned []byte, doc *Document, trustedCerts []*x509.Certificate, trustedKeys []crypto.PublicKey) []Diagnostic {
	return verifyXMLDSigWithOpts(cleaned, doc, ParseOptions{
		TrustedCerts: trustedCerts,
		TrustedKeys:  trustedKeys,
	})
}

func verifyXMLDSigWithOpts(cleaned []byte, doc *Document, opts ParseOptions) []Diagnostic {
	if !hasSignatureToken(cleaned) {
		if opts.RequireSignature {
			doc.Signature = &SignatureInfo{
				HasSignature: false,
				Error:        "missing required XMLDSig Signature element",
			}
			return []Diagnostic{{
				Severity: "error",
				Code:     "ERR_XMLDSIG_MISSING",
				Field:    "cXML.Signature",
				Message:  doc.Signature.Error,
			}}
		}
		return nil
	}
	utf8Bytes, encErr := transcodeXMLToUTF8(cleaned)
	if encErr != nil {
		doc.Signature = &SignatureInfo{
			HasSignature: true,
			Error:        fmt.Sprintf("failed to decode signed XML encoding: %v", encErr),
		}
		return []Diagnostic{{
			Severity: "error",
			Code:     "ERR_XMLDSIG_INVALID",
			Field:    "cXML.Signature",
			Message:  doc.Signature.Error,
		}}
	}
	root, err := parseXMLDOM(utf8Bytes)
	if err != nil {
		// Never fail open when a Signature token is present.
		doc.Signature = &SignatureInfo{
			HasSignature: true,
			Error:        fmt.Sprintf("failed to parse signed XML DOM: %v", err),
		}
		return []Diagnostic{{
			Severity: "error",
			Code:     "ERR_XMLDSIG_INVALID",
			Field:    "cXML.Signature",
			Message:  doc.Signature.Error,
		}}
	}
	sigs := root.childrenByName(xmlDSigNS, "Signature")
	// Also detect misplaced ds:Signature elements inside non-root containers (possible XSW).
	var misplacedSigs []*domNode
	var findNested func(*domNode)
	findNested = func(n *domNode) {
		for _, ch := range n.Children {
			if ch.Kind != domElement {
				continue
			}
			if ch.Space == xmlDSigNS && ch.Local == "Signature" && n != root {
				misplacedSigs = append(misplacedSigs, ch)
			}
			findNested(ch)
		}
	}
	findNested(root)

	if len(sigs) == 0 && len(misplacedSigs) == 0 {
		if opts.RequireSignature {
			doc.Signature = &SignatureInfo{
				HasSignature: false,
				Error:        "missing required XMLDSig Signature element",
			}
			return []Diagnostic{{
				Severity: "error",
				Code:     "ERR_XMLDSIG_MISSING",
				Field:    "cXML.Signature",
				Message:  doc.Signature.Error,
			}}
		}
		return nil
	}
	if len(sigs) == 0 && len(misplacedSigs) > 0 {
		doc.Signature = &SignatureInfo{
			HasSignature: true,
			Error:        "misplaced XMLDSig Signature element does not sign root <cXML>",
		}
		return []Diagnostic{{
			Severity: "error",
			Code:     "ERR_XMLDSIG_XSW",
			Field:    "cXML.Signature",
			Message:  doc.Signature.Error,
		}}
	}

	// Collect all IDs in document to ensure uniqueness (prevents XSW ID shadowing).
	idCounts := make(map[string]int)
	idNodes := make(map[string]*domNode)
	var collectIDs func(*domNode)
	collectIDs = func(n *domNode) {
		if id := n.idValue(); id != "" {
			idCounts[id]++
			if idCounts[id] == 1 {
				idNodes[id] = n
			}
		}
		for _, ch := range n.Children {
			if ch.Kind == domElement {
				collectIDs(ch)
			}
		}
	}
	collectIDs(root)

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var diags []Diagnostic
	allVerified := true
	allTrusted := true
	info := &SignatureInfo{HasSignature: true}

	for _, sigNode := range sigs {
		sInfo, sDiags := verifySingleSignature(root, sigNode, idCounts, idNodes, doc, opts.TrustedCerts, opts.TrustedKeys, now)
		if info.SignatureFormat == "" {
			info.SignatureFormat = sInfo.SignatureFormat
		}
		if info.SignatureMethod == "" {
			info.SignatureMethod = sInfo.SignatureMethod
		}
		if info.DigestMethod == "" {
			info.DigestMethod = sInfo.DigestMethod
		}
		info.ReferenceURIs = append(info.ReferenceURIs, sInfo.ReferenceURIs...)
		if info.CertSubject == "" {
			info.CertSubject = sInfo.CertSubject
		}
		if !sInfo.Verified {
			allVerified = false
			if info.Error == "" {
				info.Error = sInfo.Error
			}
		}
		if !sInfo.Trusted {
			allTrusted = false
			if info.Error == "" {
				info.Error = sInfo.Error
			}
		}
		diags = append(diags, sDiags...)
	}

	info.Verified = allVerified
	info.Trusted = allVerified && allTrusted
	doc.Signature = info
	return diags
}

func isAllowedDSObjectChild(ch *domNode) bool {
	if ch.Local == "cXMLSignedInfo" {
		return true
	}
	if ch.Local == "QualifyingProperties" && (ch.Space == "" || strings.Contains(ch.Space, "xades") || strings.Contains(ch.Space, "etsi.org")) {
		return true
	}
	return false
}

func findCXMLPayloadNode(root *domNode) *domNode {
	var found *domNode
	for _, ch := range root.Children {
		if ch.Kind != domElement {
			continue
		}
		switch ch.Local {
		case "Request", "Message", "Response":
			if found != nil {
				return nil
			}
			found = ch
		}
	}
	return found
}

func isDescendantOf(node, ancestor *domNode) bool {
	for p := node; p != nil; p = p.Parent {
		if p == ancestor {
			return true
		}
	}
	return false
}

func verifySingleSignature(
	root, sigNode *domNode,
	idCounts map[string]int,
	idNodes map[string]*domNode,
	doc *Document,
	trustedCerts []*x509.Certificate,
	trustedKeys []crypto.PublicKey,
	now time.Time,
) (SignatureInfo, []Diagnostic) {
	var info SignatureInfo
	info.HasSignature = true

	fail := func(code, field, msg string) (SignatureInfo, []Diagnostic) {
		info.Verified = false
		info.Trusted = false
		info.Error = msg
		return info, []Diagnostic{{
			Severity: "error",
			Code:     code,
			Field:    field,
			Message:  msg,
		}}
	}

	// Forbid decoy procurement elements inside <ds:Signature><ds:Object>.
	var cxmlSignedInfoNode *domNode
	for _, obj := range sigNode.childrenByName(xmlDSigNS, "Object") {
		for _, ch := range obj.Children {
			if ch.Kind != domElement {
				continue
			}
			if !isAllowedDSObjectChild(ch) {
				return fail("ERR_XMLDSIG_XSW", "Signature.Object", fmt.Sprintf("Unexpected element <%s> inside <ds:Object> is prohibited.", ch.Local))
			}
			if ch.Local == "cXMLSignedInfo" {
				cxmlSignedInfoNode = ch
			}
		}
	}

	signedInfo := sigNode.childByName(xmlDSigNS, "SignedInfo")
	if signedInfo == nil {
		return fail("ERR_XMLDSIG_INVALID", "Signature.SignedInfo", "XMLDSig Signature is missing <SignedInfo>.")
	}
	c14nNode := signedInfo.childByName(xmlDSigNS, "CanonicalizationMethod")
	if c14nNode == nil {
		return fail("ERR_XMLDSIG_TRANSFORM_REJECTED", "SignedInfo.CanonicalizationMethod", "SignedInfo is missing <CanonicalizationMethod>.")
	}
	c14nAlg := strings.TrimSpace(c14nNode.attrVal("Algorithm"))
	var c14nIncPrefixes []string
	if inc := c14nNode.childByName(xmlExcC14NNS, "InclusiveNamespaces"); inc != nil {
		if pl := strings.TrimSpace(inc.attrVal("PrefixList")); pl != "" {
			c14nIncPrefixes = strings.Fields(pl)
		}
	}

	sigMethodNode := signedInfo.childByName(xmlDSigNS, "SignatureMethod")
	if sigMethodNode == nil {
		return fail("ERR_XMLDSIG_ALGORITHM_REJECTED", "SignedInfo.SignatureMethod", "SignedInfo is missing <SignatureMethod>.")
	}
	sigAlg := strings.TrimSpace(sigMethodNode.attrVal("Algorithm"))
	info.SignatureMethod = sigAlg
	hashAlg, keyKind, err := parseAsymmetricSignatureAlg(sigAlg)
	if err != nil {
		return fail("ERR_XMLDSIG_ALGORITHM_REJECTED", "SignedInfo.SignatureMethod", err.Error())
	}

	refs := signedInfo.childrenByName(xmlDSigNS, "Reference")
	if len(refs) == 0 {
		return fail("ERR_XMLDSIG_XSW", "SignedInfo.Reference", "SignedInfo must contain at least one <Reference>.")
	}

	rootID := root.idValue()
	if rootID != "" && idCounts[rootID] > 1 {
		return fail("ERR_XMLDSIG_XSW", "cXML.Id", fmt.Sprintf("Duplicate XML ID %q detected (XML Signature Wrapping).", rootID))
	}

	payloadNode := findCXMLPayloadNode(root)
	coversRoot := false
	coversPayload := false
	for _, ref := range refs {
		uri := strings.TrimSpace(ref.attrVal("URI"))
		info.ReferenceURIs = append(info.ReferenceURIs, uri)
		var target *domNode
		var isRootEnveloped bool
		switch {
		case uri == "":
			target = root
			isRootEnveloped = true
			coversRoot = true
		case strings.HasPrefix(uri, "#"):
			targetID := uri[1:]
			if targetID == "" {
				return fail("ERR_XMLDSIG_XSW", "Reference.URI", "Empty fragment Reference URI '#' is prohibited.")
			}
			if idCounts[targetID] != 1 {
				return fail("ERR_XMLDSIG_XSW", "Reference.URI", fmt.Sprintf("Reference URI %q does not uniquely resolve (count=%d).", uri, idCounts[targetID]))
			}
			t := idNodes[targetID]
			switch {
			case rootID != "" && targetID == rootID && t == root:
				target = root
				isRootEnveloped = true
				coversRoot = true
			case payloadNode != nil && t == payloadNode:
				// cXML 1.2 signatureVersion="1.0": Reference targets <Request>/<Message>/<Response>.
				target = payloadNode
				coversPayload = true
			case cxmlSignedInfoNode != nil && t == cxmlSignedInfoNode:
				target = cxmlSignedInfoNode
				if pid := strings.TrimSpace(t.attrVal("payloadID")); pid != "" && doc != nil && pid != doc.PayloadID {
					return fail("ERR_XMLDSIG_XSW", "cXMLSignedInfo.payloadID", fmt.Sprintf("cXMLSignedInfo payloadID %q does not match cXML/@payloadID %q.", pid, doc.PayloadID))
				}
				if sv := strings.TrimSpace(t.attrVal("signatureVersion")); sv != "" && doc != nil && doc.SignatureVersion != "" && sv != doc.SignatureVersion {
					return fail("ERR_XMLDSIG_XSW", "cXMLSignedInfo.signatureVersion", fmt.Sprintf("cXMLSignedInfo signatureVersion %q does not match cXML/@signatureVersion %q.", sv, doc.SignatureVersion))
				}
			case t.Local == "SignedProperties" && isDescendantOf(t, sigNode) && (t.Space == "" || strings.Contains(t.Space, "xades") || strings.Contains(t.Space, "etsi.org")):
				target = t
			default:
				return fail("ERR_XMLDSIG_XSW", "Reference.URI", fmt.Sprintf("Reference URI %q does not target root <cXML> or cXML 1.2 signed payload (possible XSW attack).", uri))
			}
		default:
			return fail("ERR_XMLDSIG_XSW", "Reference.URI", fmt.Sprintf("External or non-root Reference URI %q is prohibited.", uri))
		}

		// Validate transforms: strictly enveloped-signature + optional C14N/Exc-C14N only.
		hasEnveloped := false
		refC14NAlg := c14n10
		var refIncPrefixes []string
		if trsNode := ref.childByName(xmlDSigNS, "Transforms"); trsNode != nil {
			for _, tr := range trsNode.childrenByName(xmlDSigNS, "Transform") {
				trAlg := strings.TrimSpace(tr.attrVal("Algorithm"))
				switch trAlg {
				case envelopedSig:
					hasEnveloped = true
				case c14n10, c14n10Comments, c14n11, c14n11Comments, excC14N10, excC14N10Comments:
					refC14NAlg = trAlg
					if inc := tr.childByName(xmlExcC14NNS, "InclusiveNamespaces"); inc != nil {
						if pl := strings.TrimSpace(inc.attrVal("PrefixList")); pl != "" {
							refIncPrefixes = strings.Fields(pl)
						}
					}
				default:
					return fail("ERR_XMLDSIG_TRANSFORM_REJECTED", "Reference.Transforms", fmt.Sprintf("Disallowed XMLDSig transform %q.", trAlg))
				}
			}
		}
		if isRootEnveloped && !hasEnveloped {
			return fail("ERR_XMLDSIG_TRANSFORM_REJECTED", "Reference.Transforms", "Enveloped root Reference must include the enveloped-signature transform.")
		}

		digMethodNode := ref.childByName(xmlDSigNS, "DigestMethod")
		if digMethodNode == nil {
			return fail("ERR_XMLDSIG_ALGORITHM_REJECTED", "Reference.DigestMethod", "Reference is missing <DigestMethod>.")
		}
		digAlg := strings.TrimSpace(digMethodNode.attrVal("Algorithm"))
		info.DigestMethod = digAlg
		digHash, err := parseDigestAlg(digAlg)
		if err != nil {
			return fail("ERR_XMLDSIG_ALGORITHM_REJECTED", "Reference.DigestMethod", err.Error())
		}
		digValNode := ref.childByName(xmlDSigNS, "DigestValue")
		if digValNode == nil {
			return fail("ERR_XMLDSIG_INVALID", "Reference.DigestValue", "Reference is missing <DigestValue>.")
		}
		wantDigest, err := base64.StdEncoding.DecodeString(stripAllWS(digValNode.textContent()))
		if err != nil {
			return fail("ERR_XMLDSIG_INVALID", "Reference.DigestValue", "Invalid base64 in <DigestValue>.")
		}
		var omit *domNode
		if isRootEnveloped || hasEnveloped {
			omit = sigNode
		}
		refBytes, err := canonicalizeNode(target, omit, refC14NAlg, refIncPrefixes)
		if err != nil {
			return fail("ERR_XMLDSIG_TRANSFORM_REJECTED", "Reference.Transforms", err.Error())
		}
		gotDigest := computeDigest(digHash, refBytes)
		if len(gotDigest) != len(wantDigest) || subtle.ConstantTimeCompare(gotDigest, wantDigest) != 1 {
			return fail("ERR_XMLDSIG_INVALID", "Reference.DigestValue", "XMLDSig digest verification failed; document was modified after signing.")
		}
	}
	if !coversRoot && !coversPayload {
		return fail("ERR_XMLDSIG_XSW", "SignedInfo.Reference", "XMLDSig does not cover root <cXML> or its payload element.")
	}
	if coversPayload {
		info.SignatureFormat = "cxml-1.2-xades"
	} else {
		info.SignatureFormat = "enveloped"
	}

	sigValNode := sigNode.childByName(xmlDSigNS, "SignatureValue")
	if sigValNode == nil {
		return fail("ERR_XMLDSIG_INVALID", "Signature.SignatureValue", "XMLDSig Signature is missing <SignatureValue>.")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(stripAllWS(sigValNode.textContent()))
	if err != nil {
		return fail("ERR_XMLDSIG_INVALID", "Signature.SignatureValue", "Invalid base64 in <SignatureValue>.")
	}

	signedInfoBytes, err := canonicalizeNode(signedInfo, nil, c14nAlg, c14nIncPrefixes)
	if err != nil {
		return fail("ERR_XMLDSIG_TRANSFORM_REJECTED", "SignedInfo.CanonicalizationMethod", err.Error())
	}

	pubKey, certs, err := extractKeyInfo(sigNode, trustedKeys)
	if err != nil {
		return fail("ERR_XMLDSIG_INVALID", "Signature.KeyInfo", err.Error())
	}
	if len(certs) > 0 {
		info.CertSubject = certs[0].Subject.String()
	}

	if err := verifyAsymmetricSig(pubKey, keyKind, hashAlg, signedInfoBytes, sigBytes); err != nil {
		return fail("ERR_XMLDSIG_INVALID", "Signature.SignatureValue", err.Error())
	}
	info.Verified = true

	// Trust verification fails closed unless explicit trust anchors validate the signer cert or key.
	if len(trustedCerts) == 0 && len(trustedKeys) == 0 {
		info.Trusted = false
		info.Error = "XMLDSig signature is cryptographically valid, but no trusted certificates or keys are configured."
		return info, []Diagnostic{{
			Severity: "error",
			Code:     "ERR_XMLDSIG_UNTRUSTED",
			Field:    "Signature.KeyInfo",
			Message:  info.Error,
		}}
	}
	if !isSignerTrusted(pubKey, certs, trustedCerts, trustedKeys, now) {
		info.Trusted = false
		info.Error = "XMLDSig signer certificate or public key is not trusted or has expired."
		return info, []Diagnostic{{
			Severity: "error",
			Code:     "ERR_XMLDSIG_UNTRUSTED",
			Field:    "Signature.KeyInfo",
			Message:  info.Error,
		}}
	}

	info.Trusted = true
	return info, nil
}

func parseAsymmetricSignatureAlg(alg string) (crypto.Hash, string, error) {
	switch alg {
	case algRSASHA256:
		return crypto.SHA256, "rsa", nil
	case algRSASHA384:
		return crypto.SHA384, "rsa", nil
	case algRSASHA512:
		return crypto.SHA512, "rsa", nil
	case algECDSASHA256:
		return crypto.SHA256, "ecdsa", nil
	case algECDSASHA384:
		return crypto.SHA384, "ecdsa", nil
	case algECDSASHA512:
		return crypto.SHA512, "ecdsa", nil
	default:
		return 0, "", fmt.Errorf("disallowed or unsupported XMLDSig SignatureMethod %q", alg)
	}
}

func parseDigestAlg(alg string) (crypto.Hash, error) {
	switch alg {
	case digestSHA256:
		return crypto.SHA256, nil
	case digestSHA384:
		return crypto.SHA384, nil
	case digestSHA512:
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("disallowed or unsupported XMLDSig DigestMethod %q", alg)
	}
}

func computeDigest(hAlg crypto.Hash, data []byte) []byte {
	var h hash.Hash
	switch hAlg {
	case crypto.SHA256:
		h = sha256.New()
	case crypto.SHA384:
		h = sha512.New384()
	case crypto.SHA512:
		h = sha512.New()
	default:
		return nil
	}
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func extractKeyInfo(sigNode *domNode, trustedKeys []crypto.PublicKey) (crypto.PublicKey, []*x509.Certificate, error) {
	ki := sigNode.childByName(xmlDSigNS, "KeyInfo")
	if ki != nil {
		if x509Data := ki.childByName(xmlDSigNS, "X509Data"); x509Data != nil {
			var certs []*x509.Certificate
			for _, cn := range x509Data.childrenByName(xmlDSigNS, "X509Certificate") {
				der, err := base64.StdEncoding.DecodeString(stripAllWS(cn.textContent()))
				if err != nil {
					return nil, nil, fmt.Errorf("invalid base64 X509Certificate: %w", err)
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return nil, nil, fmt.Errorf("invalid X509Certificate: %w", err)
				}
				certs = append(certs, cert)
			}
			if len(certs) > 0 {
				return certs[0].PublicKey, certs, nil
			}
		}
		if kv := ki.childByName(xmlDSigNS, "KeyValue"); kv != nil {
			if rkv := kv.childByName(xmlDSigNS, "RSAKeyValue"); rkv != nil {
				modNode := rkv.childByName(xmlDSigNS, "Modulus")
				expNode := rkv.childByName(xmlDSigNS, "Exponent")
				if modNode == nil || expNode == nil {
					return nil, nil, errors.New("incomplete RSAKeyValue")
				}
				modBytes, err := base64.StdEncoding.DecodeString(stripAllWS(modNode.textContent()))
				if err != nil || len(modBytes) == 0 {
					return nil, nil, errors.New("invalid RSAKeyValue Modulus")
				}
				expBytes, err := base64.StdEncoding.DecodeString(stripAllWS(expNode.textContent()))
				if err != nil || len(expBytes) == 0 {
					return nil, nil, errors.New("invalid RSAKeyValue Exponent")
				}
				eBig := new(big.Int).SetBytes(expBytes)
				if !eBig.IsInt64() || eBig.Int64() < 3 || eBig.Int64()%2 == 0 || eBig.Int64() > int64(^uint(0)>>1) {
					return nil, nil, errors.New("invalid RSA exponent")
				}
				return &rsa.PublicKey{
					N: new(big.Int).SetBytes(modBytes),
					E: int(eBig.Int64()),
				}, nil, nil
			}
		}
	}
	if len(trustedKeys) == 1 {
		return trustedKeys[0], nil, nil
	}
	return nil, nil, errors.New("no usable signing certificate or KeyValue in <KeyInfo>")
}

func verifyAsymmetricSig(pub crypto.PublicKey, keyKind string, hAlg crypto.Hash, signedInfoBytes, sigBytes []byte) error {
	digest := computeDigest(hAlg, signedInfoBytes)
	switch keyKind {
	case "rsa":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("XMLDSig SignatureMethod requires RSA public key")
		}
		if rsaPub.N == nil || rsaPub.N.BitLen() < 2048 {
			return fmt.Errorf("RSA public key must be at least 2048 bits (got %d)", func() int {
				if rsaPub.N == nil {
					return 0
				}
				return rsaPub.N.BitLen()
			}())
		}
		if err := rsa.VerifyPKCS1v15(rsaPub, hAlg, digest, sigBytes); err != nil {
			return fmt.Errorf("RSA signature verification failed: %w", err)
		}
		return nil
	case "ecdsa":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("XMLDSig SignatureMethod requires ECDSA public key")
		}
		if ecPub.Curve == nil || ecPub.Curve.Params().BitSize < 256 {
			return errors.New("ECDSA curve must be at least 256 bits")
		}
		coordLen := (ecPub.Curve.Params().BitSize + 7) / 8
		if len(sigBytes) != 2*coordLen {
			return fmt.Errorf("invalid ECDSA IEEE P1363 signature length %d, want %d", len(sigBytes), 2*coordLen)
		}
		r := new(big.Int).SetBytes(sigBytes[:coordLen])
		s := new(big.Int).SetBytes(sigBytes[coordLen:])
		if !ecdsa.Verify(ecPub, digest, r, s) {
			return errors.New("ECDSA signature verification failed")
		}
		return nil
	default:
		return errors.New("unsupported signature key kind")
	}
}

func isSignerTrusted(pub crypto.PublicKey, certs []*x509.Certificate, trustedCerts []*x509.Certificate, trustedKeys []crypto.PublicKey, now time.Time) bool {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if len(certs) > 0 && len(trustedCerts) > 0 {
		leaf := certs[0]
		if leaf.KeyUsage != 0 && (leaf.KeyUsage&x509.KeyUsageDigitalSignature) == 0 {
			return false
		}
		for _, tc := range trustedCerts {
			if bytes.Equal(leaf.Raw, tc.Raw) {
				if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
					return false
				}
				return true
			}
		}
		roots := x509.NewCertPool()
		for _, tc := range trustedCerts {
			roots.AddCert(tc)
		}
		inter := x509.NewCertPool()
		for _, ic := range certs[1:] {
			inter.AddCert(ic)
		}
		// Ariba/Coupa cXML signing certificates may omit EKU or use email/code/client/server EKUs,
		// so ExtKeyUsageAny is accepted after enforcing KeyUsageDigitalSignature above.
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: inter,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err == nil {
			return true
		}
	}
	type equalKey interface {
		Equal(crypto.PublicKey) bool
	}
	if eq, ok := pub.(equalKey); ok {
		for _, tk := range trustedKeys {
			if eq.Equal(tk) {
				return true
			}
		}
	}
	return false
}

func stripAllWS(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if !isXMLWS(s[i]) {
			sb.WriteByte(s[i])
		}
	}
	return sb.String()
}
