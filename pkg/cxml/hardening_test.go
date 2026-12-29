package cxml

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestParseXMLDOM_Hardening(t *testing.T) {
	if _, err := parseXMLDOM([]byte(`<cXML><Header></cXML>`)); !errors.Is(err, ErrMalformedXML) {
		t.Fatalf("mismatched closing tag err=%v, want ErrMalformedXML", err)
	}
	if _, err := parseXMLDOM([]byte(`<cXML><Header>`)); !errors.Is(err, ErrMalformedXML) {
		t.Fatalf("unclosed tag err=%v, want ErrMalformedXML", err)
	}
	var deep strings.Builder
	for i := 0; i < MaxNestingDepth+2; i++ {
		deep.WriteString("<a>")
	}
	for i := 0; i < MaxNestingDepth+2; i++ {
		deep.WriteString("</a>")
	}
	if _, err := parseXMLDOM([]byte(deep.String())); !errors.Is(err, ErrDepthExceeded) {
		t.Fatalf("deep nesting err=%v, want ErrDepthExceeded", err)
	}
	if got := unescapeXMLText("a&#x0;b&#xD800;c&#x41;"); got != "abcA" {
		t.Fatalf("unescapeXMLText invalid runes = %q, want %q", got, "abcA")
	}
}

func TestDetectXMLDeclEncoding_CaseInsensitive(t *testing.T) {
	if got := detectXMLDeclEncoding([]byte(`<?xml version="1.0" ENCODING="ISO-8859-1"?><cXML/>`)); got != "ISO-8859-1" {
		t.Fatalf("got %q, want ISO-8859-1", got)
	}
}

func TestTranscodeXMLToUTF8_RejectsOversized(t *testing.T) {
	// Each CP1252 0x80 byte expands to 3 UTF-8 bytes (€ = E2 82 AC).
	// (MaxDocumentBytes*4)/3 + 100 bytes exceeds MaxDocumentBytes*4 when transcoded.
	raw := append([]byte(`<?xml version="1.0" encoding="windows-1252"?><x>`), bytes.Repeat([]byte{0x80}, (MaxDocumentBytes*4)/3+100)...)
	raw = append(raw, []byte(`</x>`)...)
	if _, err := transcodeXMLToUTF8(raw); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("transcodeXMLToUTF8 oversized err=%v, want ErrTooLarge", err)
	}
}

func TestVerifyAsymmetricSig_RejectsWeakECDSA(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey P224: %v", err)
	}
	if err := verifyAsymmetricSig(&priv.PublicKey, "ecdsa", 5, []byte("msg"), make([]byte, 56)); err == nil || !strings.Contains(err.Error(), "256 bits") {
		t.Fatalf("expected weak ECDSA curve error, got %v", err)
	}
}

func TestIsSignerTrusted_RejectsNonSigningKeyUsage(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "encrypt-only.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if isSignerTrusted(&priv.PublicKey, []*x509.Certificate{cert}, []*x509.Certificate{cert}, nil, time.Now()) {
		t.Fatalf("expected encrypt-only leaf cert to be rejected")
	}
	_ = sha256.Sum256(der)
}

func TestParseScaledInt_BoundsAndMinInt64(t *testing.T) {
	if _, err := ParseScaledInt("1.23", -1); err == nil {
		t.Fatalf("expected error for negative scale")
	}
	if _, err := ParseScaledInt("1.23", 19); err == nil {
		t.Fatalf("expected error for scale > 18")
	}
	v, err := ParseScaledInt("-9223372036854775808", 0)
	if err != nil || v != math.MinInt64 {
		t.Fatalf("got (%d, %v), want (%d, nil)", v, err, int64(math.MinInt64))
	}
	v2, err := ParseScaledInt("-92233720368547758.08", 2)
	if err != nil || v2 != math.MinInt64 {
		t.Fatalf("got (%d, %v), want (%d, nil)", v2, err, int64(math.MinInt64))
	}
	if _, err := ParseScaledInt("-9223372036854775809", 0); err == nil {
		t.Fatalf("expected overflow for MinInt64 - 1")
	}
}
