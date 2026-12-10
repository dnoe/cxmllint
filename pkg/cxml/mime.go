package cxml

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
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
	mr := multipart.NewReader(bytes.NewReader(body), boundary)

	env := &Envelope{}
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

		var partReader io.Reader = io.LimitReader(part, int64(MaxPartBytes)*2)
		if strings.EqualFold(strings.TrimSpace(part.Header.Get("Content-Transfer-Encoding")), "base64") {
			partReader = base64.NewDecoder(base64.StdEncoding, partReader)
		}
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

		isXMLPart := partMedia == "text/xml" || partMedia == "application/xml" || strings.HasSuffix(partMedia, "+xml")
		isRootCandidate := env.XMLBytes == nil && ((startCID != "" && cid == startCID) || (startCID == "" && isXMLPart))
		if isRootCandidate {
			env.XMLBytes = data
			continue
		}

		sum := sha256.Sum256(data)
		size := int64(len(data))
		clear(data) // zero volatile attachment bytes immediately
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
		pw, pErr := mw.CreatePart(hdr)
		if pErr != nil {
			return "", nil, pErr
		}
		if _, wErr := pw.Write(att.Body); wErr != nil {
			return "", nil, wErr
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
