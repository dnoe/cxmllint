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
		if prolog.DoctypeDecl != "" {
			out.WriteString(prolog.DoctypeDecl + "\n")
		} else {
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
	}

	dec := xml.NewDecoder(bytes.NewReader(prolog.Cleaned))
	dec.Strict = true
	dec.Entity = map[string]string{}
	dec.CharsetReader = cxml.CharsetReader

	var stack []string
	var attrNameStack []string
	var sensitiveKindStack []string
	var nsStack [][]nsBinding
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
			writeEscapedPreservingWS(&out, text)
			return
		}
		writeEscapedPreservingWS(&out, masked)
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
			var frameNS []nsBinding
			attrVal := ""
			for _, a := range t.Attr {
				if a.Name.Local == "name" {
					attrVal = a.Value
				}
				if a.Name.Space == "" && a.Name.Local == "xmlns" {
					frameNS = append(frameNS, nsBinding{prefix: "", uri: a.Value})
				} else if a.Name.Space == "xmlns" {
					frameNS = append(frameNS, nsBinding{prefix: a.Name.Local, uri: a.Value})
				}
			}
			nsStack = append(nsStack, frameNS)
			attrNameStack = append(attrNameStack, attrVal)
			sensitiveKindStack = append(sensitiveKindStack, classifySensitiveElement(t.Name, attrVal))

			out.WriteByte('<')
			out.WriteString(formatElemName(t.Name, nsStack))
			for _, a := range t.Attr {
				aname := formatAttrName(a.Name, nsStack)
				aval := a.Value
				if (local == "Address" || local == "Contact") && a.Name.Local == "addressID" && aval != "" {
					aval = "ADDR-" + shortHash(salt, aval)
					sum.AddressesMasked++
				} else if local == "PostalAddress" && a.Name.Local == "name" && aval != "" {
					aval = "ADDR-" + shortHash(salt, aval)
					sum.AddressesMasked++
				} else if local == "PCard" && aval != "" {
					switch a.Name.Local {
					case "number", "expiration", "name", "postalCode":
						aval = "PCARD-" + shortHash(salt, aval)
						sum.SharedSecretsMasked++
					}
				} else if local == "PaymentToken" && aval != "" {
					switch a.Name.Local {
					case "number", "token", "expiration", "name", "postalCode", "value":
						aval = "TOKEN-" + shortHash(salt, aval)
						sum.SharedSecretsMasked++
					}
				} else if local == "IdReference" && a.Name.Local == "identifier" && aval != "" {
					dom := ""
					for _, other := range t.Attr {
						if other.Name.Local == "domain" {
							dom = other.Value
							break
						}
					}
					if isSensitiveIDRefDomain(dom) {
						aval = "IDREF-" + shortHash(salt, aval)
						sum.IdentitiesMasked++
					}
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
			out.WriteString("</")
			out.WriteString(formatElemName(t.Name, nsStack))
			out.WriteByte('>')
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
				attrNameStack = attrNameStack[:len(attrNameStack)-1]
				sensitiveKindStack = sensitiveKindStack[:len(sensitiveKindStack)-1]
				nsStack = nsStack[:len(nsStack)-1]
			}

		case xml.CharData:
			if len(stack) == 0 {
				continue
			}
			charBuf.Write(t)
		}
	}
	return out.Bytes(), sum, nil
}

const xmlDSigNamespace = "http://www.w3.org/2000/09/xmldsig#"

func classifySensitiveElement(name xml.Name, attrName string) string {
	switch name.Local {
	case "SharedSecret", "CredentialMac", "DigitalSignature", "PCard", "PaymentToken":
		return "secret"
	case "SignatureValue", "DigestValue", "KeyInfo", "X509Certificate", "X509SKI", "KeyValue",
		"EncapsulatedX509Certificate", "RSAKeyValue", "ECKeyValue", "DSAKeyValue",
		"Modulus", "Exponent", "P", "Q", "G", "Y", "PublicKey":
		return "secret"
	case "X509SubjectName", "X509IssuerName":
		if name.Space == "" || name.Space == xmlDSigNamespace {
			return "xmldsig_contact"
		}
	case "Extrinsic":
		if isSensitiveExtrinsicName(attrName) {
			return "extrinsic"
		}
	}
	return ""
}

func isSensitiveIDRefDomain(raw string) bool {
	dom := strings.ToLower(strings.TrimSpace(raw))
	for _, kw := range []string{
		"iban", "bankaccount", "abarouting", "routing", "swift", "bic", "vat", "tax", "ein", "ssn", "tin", "pcard",
	} {
		if strings.Contains(dom, kw) {
			return true
		}
	}
	return false
}

func writeEscapedPreservingWS(out *bytes.Buffer, s string) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<':
			out.WriteString("&lt;")
		case '>':
			out.WriteString("&gt;")
		case '&':
			out.WriteString("&amp;")
		default:
			out.WriteByte(s[i])
		}
	}
}

func isSensitiveExtrinsicName(raw string) bool {
	name := strings.ToLower(strings.TrimSpace(raw))
	for _, kw := range []string{
		"email", "user", "name", "secret", "token", "phone", "bearer",
		"password", "pwd", "pass", "key", "auth", "session", "cookie", "credential", "mac",
		"tax", "vat", "ein", "ssn", "iban", "swift", "bic", "bank", "account", "routing", "card", "pan",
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
			if len(stack) > 0 && stack[len(stack)-1] == "CredentialMac" {
				return "UkVEQUNURUQ="
			}
			return "REDACTED-SECRET"
		case "xmldsig_contact":
			sum.ContactsMasked++
			return "CN=Party-" + shortHash(salt, val)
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
		low := strings.ToLower(strings.TrimSpace(val))
		if strings.HasPrefix(low, "cid:") {
			return val
		}
		if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") ||
			parent == "BrowserFormPost" || parent == "StartPage" || parent == "SupplierSetup" {
			return sanitizeReturnURL(val, sum)
		}
	case "Email":
		sum.ContactsMasked++
		return "user-" + shortHash(salt, val) + "@redacted.invalid"
	case "CountryCode":
		if parent == "TelephoneNumber" {
			sum.ContactsMasked++
			return "000"
		}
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
	case "Municipality":
		sum.AddressesMasked++
		return "Redacted Municipality"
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
	if u.Path != "" && u.Path != "/" {
		segs := strings.Split(u.Path, "/")
		changed := false
		for i, seg := range segs {
			if isLikelySessionPathSegment(seg) {
				segs[i] = "REDACTED"
				changed = true
			}
		}
		if changed {
			u.Path = strings.Join(segs, "/")
			sum.CookiesMasked++
		}
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func isLikelySessionPathSegment(seg string) bool {
	s := strings.TrimSpace(seg)
	if len(s) < 8 {
		return false
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "sess_") || strings.HasPrefix(low, "sid_") || strings.HasPrefix(low, "tok_") || strings.HasPrefix(low, "token_") {
		return true
	}
	if len(s) >= 16 {
		hasDigit := false
		hasAlpha := false
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= '0' && c <= '9' {
				hasDigit = true
			} else if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				hasAlpha = true
			}
		}
		if hasDigit && hasAlpha {
			return true
		}
	}
	return false
}

type nsBinding struct {
	prefix string
	uri    string
}

func lookupPrefix(uri string, nsStack [][]nsBinding, requireNonEmpty bool) (string, bool) {
	for i := len(nsStack) - 1; i >= 0; i-- {
		frame := nsStack[i]
		for j := len(frame) - 1; j >= 0; j-- {
			if frame[j].uri == uri {
				if requireNonEmpty && frame[j].prefix == "" {
					continue
				}
				return frame[j].prefix, true
			}
		}
	}
	return "", false
}

func formatElemName(n xml.Name, nsStack [][]nsBinding) string {
	switch n.Space {
	case "":
		return n.Local
	case "http://www.w3.org/XML/1998/namespace", "xml":
		return "xml:" + n.Local
	case "xmlns":
		return "xmlns:" + n.Local
	default:
		if p, ok := lookupPrefix(n.Space, nsStack, false); ok && p != "" {
			return p + ":" + n.Local
		}
		return n.Local
	}
}

func formatAttrName(n xml.Name, nsStack [][]nsBinding) string {
	switch n.Space {
	case "":
		return n.Local
	case "http://www.w3.org/XML/1998/namespace", "xml":
		return "xml:" + n.Local
	case "xmlns":
		return "xmlns:" + n.Local
	default:
		if p, ok := lookupPrefix(n.Space, nsStack, true); ok && p != "" {
			return p + ":" + n.Local
		}
		return n.Local
	}
}

func shortHash(salt, val string) string {
	h := sha256.Sum256([]byte(salt + "\x00" + val))
	return hex.EncodeToString(h[:4])
}
