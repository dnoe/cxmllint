package redact

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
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
	dtdVer := prolog.DTDVersion
	if dtdVer == "" {
		dtdVer = "1.2.061"
	}
	out.WriteString(fmt.Sprintf(`<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/%s/cXML.dtd">`+"\n", dtdVer))

	dec := xml.NewDecoder(bytes.NewReader(prolog.Cleaned))
	dec.Strict = true
	dec.Entity = map[string]string{}

	var stack []string
	var attrNameStack []string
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
			local := t.Name.Local
			stack = append(stack, local)
			attrVal := ""
			for _, a := range t.Attr {
				if a.Name.Local == "name" {
					attrVal = a.Value
				}
			}
			attrNameStack = append(attrNameStack, attrVal)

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
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
				attrNameStack = attrNameStack[:len(attrNameStack)-1]
			}
			out.WriteString("</")
			out.WriteString(formatName(t.Name))
			out.WriteByte('>')

		case xml.CharData:
			text := string(t)
			trimmed := strings.TrimSpace(text)
			if trimmed == "" || len(stack) == 0 {
				_ = xml.EscapeText(&out, t)
				continue
			}
			masked := maskElementText(stack, attrNameStack, trimmed, salt, &sum)
			_ = xml.EscapeText(&out, []byte(masked))
		}
	}
	return out.Bytes(), sum, nil
}

func maskElementText(stack, attrs []string, val, salt string, sum *RedactSummary) string {
	cur := stack[len(stack)-1]
	parent := ""
	if len(stack) >= 2 {
		parent = stack[len(stack)-2]
	}

	switch cur {
	case "SharedSecret":
		sum.SharedSecretsMasked++
		return "REDACTED-SECRET"
	case "Identity":
		sum.IdentitiesMasked++
		return "ID-" + shortHash(salt, val)
	case "BuyerCookie":
		sum.CookiesMasked++
		return "COOKIE-" + shortHash(salt, val)
	case "Email":
		sum.ContactsMasked++
		return "user-" + shortHash(salt, val) + "@redacted.invalid"
	case "AreaOrCityCode":
		sum.ContactsMasked++
		return "000"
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
	case "PostalCode":
		sum.AddressesMasked++
		return "00000"
	case "Comments":
		sum.CommentsMasked++
		return "[REDACTED COMMENTS len=" + fmt.Sprintf("%d", len(val)) + "]"
	case "Extrinsic":
		if len(attrs) > 0 {
			name := strings.ToLower(attrs[len(attrs)-1])
			if strings.Contains(name, "email") || strings.Contains(name, "user") || strings.Contains(name, "name") || strings.Contains(name, "secret") || strings.Contains(name, "token") || strings.Contains(name, "phone") {
				sum.ContactsMasked++
				return "EXT-" + shortHash(salt, val)
			}
		}
	}
	return val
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
