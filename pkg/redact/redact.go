package redact

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/dnoe/cxmllint/pkg/cxml"
)

// RedactSummary reports how many sensitive elements were masked.
type RedactSummary struct {
	SharedSecretsMasked int `json:"shared_secrets_masked"`
	IdentitiesMasked    int `json:"identities_masked"`
	ContactsMasked      int `json:"contacts_masked"`
	AddressesMasked     int `json:"addresses_masked"`
	CookiesMasked       int `json:"cookies_masked"`
	CommentsMasked      int `json:"comments_masked"`
}

// Redact masks SharedSecrets, partner Identities, BuyerCookies, Contact names/emails/phones,
// PostalAddress street/city/postal lines, Comments, and sensitive Extrinsics while preserving
// exact XML structure, <!DOCTYPE> header, UOMs, UNSPSC classifications, and exact int64 amounts/quantities.
func Redact(raw []byte, salt string) ([]byte, RedactSummary, error) {
	prolog, err := cxml.InspectProlog(raw)
	if err != nil {
		return nil, RedactSummary{}, err
	}

	var sum RedactSummary
	var out bytes.Buffer
	out.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	if prolog.HasDoctype {
		dtdVer := prolog.DTDVersion
		if dtdVer == "" {
			dtdVer = "1.2.061"
		}
		dtdFile := prolog.DTDFile
		if dtdFile == "" {
			dtdFile = "cXML.dtd"
		}
		out.WriteString(fmt.Sprintf(`<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/%s/%s">`+"\n", dtdVer, dtdFile))
	}

	dec := xml.NewDecoder(bytes.NewReader(prolog.Cleaned))
	dec.Strict = true
	dec.Entity = map[string]string{}
	dec.CharsetReader = cxml.CharsetReader

	var stack []string
	var attrNameStack []string
	var sensitiveKindStack []string
	var charBuf strings.Builder
	flushCharBuf := func() {
		if charBuf.Len() == 0 {
			return
		}
		text := charBuf.String()
		charBuf.Reset()
		if len(stack) == 0 {
			return
		}
		trimmed := strings.TrimSpace(text)
		if trimmed == "" {
			out.WriteString(text)
			return
		}
		masked := maskElementText(stack, attrNameStack, sensitiveKindStack, trimmed, salt, &sum)
		if masked == trimmed {
			_ = xml.EscapeText(&out, []byte(text))
			return
		}
		_ = xml.EscapeText(&out, []byte(masked))
	}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, sum, err
		}
		switch t := tok.(type) {
		case xml.ProcInst, xml.Directive, xml.Comment:
			continue
		case xml.StartElement:
			flushCharBuf()
			local := t.Name.Local
			stack = append(stack, local)
			attrVal := ""
			for _, a := range t.Attr {
				if a.Name.Local == "name" {
					attrVal = a.Value
				}
			}
			attrNameStack = append(attrNameStack, attrVal)
			sensitiveKindStack = append(sensitiveKindStack, classifySensitiveElement(local, attrVal))

			out.WriteByte('<')
			out.WriteString(formatName(t.Name))
			for _, a := range t.Attr {
				aname := formatName(a.Name)
				aval := a.Value
				if local == "Address" && a.Name.Local == "addressID" && aval != "" {
					aval = "ADDR-" + shortHash(salt, aval)
				}
				out.WriteByte(' ')
				out.WriteString(aname)
				out.WriteString(`="`)
				_ = xml.EscapeText(&out, []byte(aval))
				out.WriteByte('"')
			}
			out.WriteByte('>')

		case xml.EndElement:
			flushCharBuf()
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
				attrNameStack = attrNameStack[:len(attrNameStack)-1]
				sensitiveKindStack = sensitiveKindStack[:len(sensitiveKindStack)-1]
			}
			out.WriteString("</")
			out.WriteString(formatName(t.Name))
			out.WriteByte('>')

		case xml.CharData:
			if len(stack) == 0 {
				continue
			}
			charBuf.Write(t)
		}
	}
	return out.Bytes(), sum, nil
}

func classifySensitiveElement(local, attrName string) string {
	switch local {
	case "SharedSecret", "CredentialMac", "DigitalSignature":
		return "secret"
	case "Extrinsic":
		if isSensitiveExtrinsicName(attrName) {
			return "extrinsic"
		}
	}
	return ""
}

func isSensitiveExtrinsicName(raw string) bool {
	name := strings.ToLower(strings.TrimSpace(raw))
	for _, kw := range []string{
		"email", "user", "name", "secret", "token", "phone",
		"password", "pwd", "pass", "key", "auth", "session", "cookie", "credential", "mac",
	} {
		if strings.Contains(name, kw) {
			return true
		}
	}
	return false
}

func maskElementText(stack, attrs, sensitiveKinds []string, val, salt string, sum *RedactSummary) string {
	for i := len(sensitiveKinds) - 1; i >= 0; i-- {
		switch sensitiveKinds[i] {
		case "secret":
			sum.SharedSecretsMasked++
			return "REDACTED-SECRET"
		case "extrinsic":
			sum.ContactsMasked++
			return "EXT-" + shortHash(salt, val)
		}
	}

	cur := stack[len(stack)-1]
	parent := ""
	if len(stack) >= 2 {
		parent = stack[len(stack)-2]
	}

	switch cur {
	case "Identity":
		sum.IdentitiesMasked++
		return "ID-" + shortHash(salt, val)
	case "BuyerCookie":
		sum.CookiesMasked++
		return "COOKIE-" + shortHash(salt, val)
	case "URL":
		if parent == "BrowserFormPost" || parent == "StartPage" || parent == "SupplierSetup" {
			return sanitizeReturnURL(val, sum)
		}
	case "Email":
		sum.ContactsMasked++
		return "user-" + shortHash(salt, val) + "@redacted.invalid"
	case "AreaOrCityCode":
		sum.ContactsMasked++
		return "000"
	case "Extension":
		sum.ContactsMasked++
		return "0000"
	case "Number":
		if parent == "TelephoneNumber" {
			sum.ContactsMasked++
			return "000-0000"
		}
	case "Name":
		if parent == "Contact" || parent == "Address" {
			sum.ContactsMasked++
			return "Party-" + shortHash(salt, val)
		}
	case "DeliverTo":
		sum.AddressesMasked++
		return "Recipient-" + shortHash(salt, val)
	case "Street":
		sum.AddressesMasked++
		return "100 Redacted Way"
	case "City":
		sum.AddressesMasked++
		return "Redacted City"
	case "State":
		sum.AddressesMasked++
		return "XX"
	case "PostalCode":
		sum.AddressesMasked++
		return "00000"
	case "Comments":
		sum.CommentsMasked++
		return "[REDACTED COMMENTS len=" + fmt.Sprintf("%d", len(val)) + "]"
	case "Extrinsic":
		if len(attrs) > 0 && isSensitiveExtrinsicName(attrs[len(attrs)-1]) {
			sum.ContactsMasked++
			return "EXT-" + shortHash(salt, val)
		}
	}
	return val
}

func sanitizeReturnURL(raw string, sum *RedactSummary) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		sum.CookiesMasked++
		return "https://redacted.invalid/url"
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		sum.CookiesMasked++
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func formatName(n xml.Name) string {
	switch n.Space {
	case "http://www.w3.org/XML/1998/namespace", "xml":
		return "xml:" + n.Local
	case "xmlns":
		return "xmlns:" + n.Local
	default:
		return n.Local
	}
}

func shortHash(salt, val string) string {
	h := sha256.Sum256([]byte(salt + "\x00" + val))
	return hex.EncodeToString(h[:4])
}
