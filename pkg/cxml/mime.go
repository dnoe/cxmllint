package cxml

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"path/filepath"
	"strings"
)

const (
	MaxMIMEParts       = 16
	MaxPartBytes       = 10 << 20 // 10 MiB
	MaxTotalEnvelopeMi = 16 << 20 // 16 MiB
)

var ErrInvalidMultipart = errors.New("ERR_INVALID_MULTIPART")

// Attachment describes a non-XML MIME part extracted from a multipart/related cXML envelope.
// Raw bytes are hashed and immediately cleared from volatile RAM (Zero Data Retention).
type Attachment struct {
	ContentID   string `json:"content_id,omitempty"`
	Filename    string `json:"filename,omitempty"`
	ContentType string `json:"content_type"`
	SizeBytes   int64  `json:"size_bytes"`
	SHA256      string `json:"sha256"`
}

// Envelope holds the root XML payload and metadata-only attachment fingerprints.
type Envelope struct {
	XMLBytes    []byte
	Attachments []Attachment
}

// UnpackEnvelope handles direct XML (text/xml, application/xml) or RFC 2387 multipart/related envelopes.
func UnpackEnvelope(contentType string, body []byte) (*Envelope, error) {
	if len(body) > MaxTotalEnvelopeMi {
		return nil, fmt.Errorf("%w: envelope exceeds %d bytes", ErrTooLarge, MaxTotalEnvelopeMi)
	}
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		// Sniff: if it begins with XML or BOM+XML, treat as direct XML.
		return &Envelope{XMLBytes: body}, nil
	}

	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid Content-Type %q: %v", ErrInvalidMultipart, contentType, err)
	}
	mediaType = strings.ToLower(mediaType)
	if !strings.HasPrefix(mediaType, "multipart/") {
		return &Envelope{XMLBytes: body}, nil
	}

	boundary := strings.TrimSpace(params["boundary"])
	if boundary == "" {
		return nil, fmt.Errorf("%w: multipart Content-Type missing boundary", ErrInvalidMultipart)
	}

	startCID := strings.Trim(strings.TrimSpace(params["start"]), "<>")
	if len(startCID) >= 4 && strings.EqualFold(startCID[:4], "cid:") {
		startCID = strings.Trim(strings.TrimSpace(startCID[4:]), "<>")
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)

	env := &Envelope{}
	var rootMeta struct {
		cid         string
		fname       string
		contentType string
	}
	partCount := 0
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: reading multipart part: %v", ErrInvalidMultipart, err)
		}
		partCount++
		if partCount > MaxMIMEParts {
			_ = part.Close()
			return nil, fmt.Errorf("%w: exceeds maximum %d MIME parts", ErrInvalidMultipart, MaxMIMEParts)
		}

		partCT := strings.TrimSpace(part.Header.Get("Content-Type"))
		partMedia := "application/octet-stream"
		if partCT != "" {
			if m, _, pErr := mime.ParseMediaType(partCT); pErr == nil {
				partMedia = strings.ToLower(m)
			}
		}
		cid := strings.Trim(strings.TrimSpace(part.Header.Get("Content-ID")), "<>")
		fname := sanitizePartFilename(part.FileName())
		if fname == "" {
			if cd := strings.TrimSpace(part.Header.Get("Content-Disposition")); cd != "" {
				if _, cdParams, cdErr := mime.ParseMediaType(cd); cdErr == nil {
					fname = sanitizePartFilename(cdParams["filename"])
				}
			}
		}

		isXMLPart := partMedia == "text/xml" || partMedia == "application/xml" || partMedia == "application/cxml" || strings.HasSuffix(partMedia, "+xml")
		isExplicitStart := startCID != "" && cid == startCID
		isRootCandidate := (env.XMLBytes == nil && (isExplicitStart || (startCID == "" && isXMLPart))) ||
			(startCID == "" && partMedia == "application/cxml" && !looksLikeCXMLRoot(env.XMLBytes))

		var partReader io.Reader = io.LimitReader(part, int64(MaxPartBytes)*2)
		if strings.EqualFold(strings.TrimSpace(part.Header.Get("Content-Transfer-Encoding")), "base64") {
			partReader = base64.NewDecoder(base64.StdEncoding, &whitespaceStripReader{r: partReader})
		}

		if isRootCandidate {
			data, readErr := io.ReadAll(io.LimitReader(partReader, MaxPartBytes+1))
			_ = part.Close()
			if readErr != nil {
				clear(data)
				return nil, fmt.Errorf("%w: reading part payload: %v", ErrInvalidMultipart, readErr)
			}
			if len(data) > MaxPartBytes {
				clear(data)
				return nil, fmt.Errorf("%w: MIME part exceeds %d bytes", ErrTooLarge, MaxPartBytes)
			}
			if env.XMLBytes != nil {
				// Previous XML candidate wasn't cXML; demote it to an attachment fingerprint preserving metadata.
				sum := sha256.Sum256(env.XMLBytes)
				demotedCT := rootMeta.contentType
				if demotedCT == "" {
					demotedCT = "text/xml"
				}
				env.Attachments = append(env.Attachments, Attachment{
					ContentID:   rootMeta.cid,
					Filename:    rootMeta.fname,
					ContentType: demotedCT,
					SizeBytes:   int64(len(env.XMLBytes)),
					SHA256:      hex.EncodeToString(sum[:]),
				})
				clear(env.XMLBytes)
			}
			env.XMLBytes = data
			rootMeta.cid = cid
			rootMeta.fname = fname
			rootMeta.contentType = partMedia
			continue
		}

		h := sha256.New()
		var buf [4096]byte
		var size int64
		limited := io.LimitReader(partReader, MaxPartBytes+1)
		for {
			n, readErr := limited.Read(buf[:])
			if n > 0 {
				h.Write(buf[:n])
				size += int64(n)
			}
			if size > MaxPartBytes {
				clear(buf[:])
				_ = part.Close()
				return nil, fmt.Errorf("%w: MIME part exceeds %d bytes", ErrTooLarge, MaxPartBytes)
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				clear(buf[:])
				_ = part.Close()
				return nil, fmt.Errorf("%w: reading part payload: %v", ErrInvalidMultipart, readErr)
			}
		}
		clear(buf[:]) // zero volatile attachment bytes immediately
		_ = part.Close()
		var sum [sha256.Size]byte
		h.Sum(sum[:0])
		env.Attachments = append(env.Attachments, Attachment{
			ContentID:   cid,
			Filename:    fname,
			ContentType: partMedia,
			SizeBytes:   size,
			SHA256:      hex.EncodeToString(sum[:]),
		})
	}

	if len(env.XMLBytes) == 0 {
		return nil, fmt.Errorf("%w: no root cXML XML part found in multipart envelope", ErrInvalidMultipart)
	}
	return env, nil
}

func sanitizePartFilename(raw string) string {
	s := stripControlChars(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, `"`, "")
	s = strings.ReplaceAll(s, "\\", "/")
	if s == "" {
		return ""
	}
	base := filepath.Base(s)
	if base == "." || base == "/" || base == ".." {
		return ""
	}
	return base
}

func stripControlChars(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// MarshalMultipartRelated builds an RFC 2387 multipart/related envelope carrying root cXML plus binary attachments.
func MarshalMultipartRelated(cxmlBytes []byte, attachments []MultipartPart) (contentType string, body []byte, err error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	rootCID := "cxml-root@cxmlhook.dev"

	rootHdr := make(map[string][]string)
	rootHdr["Content-Type"] = []string{"text/xml; charset=utf-8"}
	rootHdr["Content-ID"] = []string{"<" + rootCID + ">"}
	rootHdr["Content-Transfer-Encoding"] = []string{"8bit"}
	w, err := mw.CreatePart(rootHdr)
	if err != nil {
		return "", nil, err
	}
	if _, err := w.Write(cxmlBytes); err != nil {
		return "", nil, err
	}

	for _, att := range attachments {
		hdr := make(map[string][]string)
		rawCT := strings.TrimSpace(att.ContentType)
		if rawCT == "" {
			rawCT = "application/octet-stream"
		}
		if strings.ContainsAny(rawCT, "\r\n") {
			return "", nil, fmt.Errorf("%w: invalid control character in attachment Content-Type", ErrInvalidMultipart)
		}
		mediaType, params, ctErr := mime.ParseMediaType(rawCT)
		if ctErr != nil {
			return "", nil, fmt.Errorf("%w: invalid attachment Content-Type %q: %v", ErrInvalidMultipart, rawCT, ctErr)
		}
		formattedCT := mime.FormatMediaType(mediaType, params)
		if formattedCT == "" {
			formattedCT = mediaType
		}
		hdr["Content-Type"] = []string{formattedCT}
		if att.ContentID != "" {
			cid := strings.Trim(stripControlChars(strings.TrimSpace(att.ContentID)), "<>")
			if strings.ContainsAny(att.ContentID, "\r\n") {
				return "", nil, fmt.Errorf("%w: invalid control character in attachment Content-ID", ErrInvalidMultipart)
			}
			if cid != "" {
				hdr["Content-ID"] = []string{"<" + cid + ">"}
			}
		}
		if att.Filename != "" {
			cleanName := sanitizePartFilename(att.Filename)
			if cleanName != "" {
				hdr["Content-Disposition"] = []string{mime.FormatMediaType("attachment", map[string]string{"filename": cleanName})}
			}
		}
		hdr["Content-Transfer-Encoding"] = []string{"base64"}
		pw, pErr := mw.CreatePart(hdr)
		if pErr != nil {
			return "", nil, pErr
		}
		if err := writeWrappedBase64(pw, att.Body); err != nil {
			return "", nil, err
		}
	}
	if err := mw.Close(); err != nil {
		return "", nil, err
	}
	ct := fmt.Sprintf(`multipart/related; boundary="%s"; type="text/xml"; start="<%s>"`, mw.Boundary(), rootCID)
	return ct, buf.Bytes(), nil
}

// MultipartPart represents an attachment to embed into an RFC 2387 multipart/related envelope.
type MultipartPart struct {
	ContentID   string
	Filename    string
	ContentType string
	Body        []byte
}

// whitespaceStripReader strips RFC 2045 whitespace (' ', '\t', '\r', '\n') from base64 MIME streams.
type whitespaceStripReader struct {
	r io.Reader
}

func (w *whitespaceStripReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		n, err := w.r.Read(p)
		if n > 0 {
			out := 0
			for i := 0; i < n; i++ {
				c := p[i]
				if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
					continue
				}
				p[out] = c
				out++
			}
			if out > 0 || err != nil {
				return out, err
			}
			// Whitespace-only chunk with err == nil: loop to satisfy io.Reader contract.
			continue
		}
		if err != nil {
			return 0, err
		}
	}
}

func writeWrappedBase64(w io.Writer, raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	encoded := base64.StdEncoding.EncodeToString(raw)
	for i := 0; i < len(encoded); i += 76 {
		end := i + 76
		if end > len(encoded) {
			end = len(encoded)
		}
		if _, err := io.WriteString(w, encoded[i:end]+"\r\n"); err != nil {
			return err
		}
	}
	return nil
}

func normalizeContentID(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 4 && strings.EqualFold(s[:4], "cid:") {
		s = strings.TrimSpace(s[4:])
	}
	s = strings.Trim(s, "<>")
	if unesc, err := url.PathUnescape(s); err == nil && unesc != "" {
		s = unesc
	}
	return strings.TrimSpace(s)
}

func looksLikeCXMLRoot(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	b := raw
	if decoded, _, isUTF16, err := normalizeUTF16ToUTF8(raw); err == nil && isUTF16 {
		b = decoded
	}
	return bytes.Contains(bytes.ToLower(b), []byte("<cxml"))
}

func validateCIDReferences(xmlBytes []byte, attachments []Attachment) []Diagnostic {
	if len(xmlBytes) == 0 {
		return nil
	}
	if decoded, _, isUTF16, err := normalizeUTF16ToUTF8(xmlBytes); err == nil && isUTF16 {
		if prolog, pErr := InspectProlog(xmlBytes); pErr == nil {
			xmlBytes = prolog.Cleaned
		} else {
			xmlBytes = decoded
		}
	}
	present := make(map[string]bool, len(attachments)*2)
	for _, att := range attachments {
		if cid := strings.Trim(strings.TrimSpace(att.ContentID), "<>"); cid != "" {
			present[cid] = true
			present[normalizeContentID(cid)] = true
		}
	}

	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	dec.Strict = true
	dec.Entity = map[string]string{}
	dec.CharsetReader = cxmlCharsetReader

	var diags []Diagnostic
	seenMissing := make(map[string]bool)
	inURL := false
	var urlBuf strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "URL" {
				inURL = true
				urlBuf.Reset()
			} else if inURL {
				inURL = false
				urlBuf.Reset()
			}
		case xml.CharData:
			if inURL {
				urlBuf.Write(t)
			}
		case xml.EndElement:
			if t.Name.Local == "URL" && inURL {
				inURL = false
				rawURL := strings.TrimSpace(urlBuf.String())
				urlBuf.Reset()
				if len(rawURL) >= 4 && strings.EqualFold(rawURL[:4], "cid:") {
					targetCID := normalizeContentID(rawURL)
					if targetCID == "" || !present[targetCID] {
						if !seenMissing[rawURL] {
							seenMissing[rawURL] = true
							diags = append(diags, Diagnostic{
								Severity: "error",
								Code:     "ERR_MISSING_MIME_ATTACHMENT",
								Field:    "Attachment.URL",
								Message:  fmt.Sprintf("Attachment URL %q references Content-ID missing from multipart/related envelope.", rawURL),
							})
						}
					}
				}
			}
		}
	}
	return diags
}
