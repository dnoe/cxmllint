package cxml_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/dnoe/cxmllint/pkg/cxml"
)

func hasDiagCode(diags []cxml.Diagnostic, code string) bool {
	for _, d := range diags {
		if d.Code == code {
			return true
		}
	}
	return false
}

func makeTestCertAndRSAKey(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: "signer.buyer.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func signCXMLDocumentRSA(t *testing.T, unsignedCXML string, c14nAlg string, key *rsa.PrivateKey, cert *x509.Certificate) string {
	t.Helper()
	// Canonicalize the document root as enveloped (without Signature).
	// For this test fixture without comments/nested default ns, C14N of the unsigned root is deterministic:
	// compute digest over canonicalized unsigned root via a helper Parse or canonical bytes.
	const marker = "</cXML>"
	idx := strings.LastIndex(unsignedCXML, marker)
	if idx < 0 {
		t.Fatalf("missing </cXML>")
	}
	// Strip <?xml ...?> and <!DOCTYPE ...> to obtain canonical element bytes when already canonical.
	elemStart := strings.Index(unsignedCXML, "<cXML")
	canonDoc := unsignedCXML[elemStart:]
	docDigest := sha256.Sum256([]byte(canonDoc))
	digestB64 := base64.StdEncoding.EncodeToString(docDigest[:])

	var sigInfo string
	if c14nAlg == "http://www.w3.org/2001/10/xml-exc-c14n#" {
		sigInfo = fmt.Sprintf(`<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="%s"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="%s"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`, c14nAlg, c14nAlg, digestB64)
	} else {
		// In Inclusive C14N 1.0, SignedInfo inherits xml:lang="en-US" from <cXML> if xml:lang is on <cXML>
		// and xmlns:ds from <ds:Signature>. Here our test fixture places xmlns:ds on <ds:Signature>.
		sigInfo = fmt.Sprintf(`<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="%s"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="%s"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`, c14nAlg, c14nAlg, digestB64)
	}
	siHash := sha256.Sum256([]byte(sigInfo))
	sigBytes, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, siHash[:])
	if err != nil {
		t.Fatal(err)
	}
	sigB64 := base64.StdEncoding.EncodeToString(sigBytes)
	certB64 := base64.StdEncoding.EncodeToString(cert.Raw)

	sigElem := fmt.Sprintf(`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="%s"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="%s"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>%s</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>`, c14nAlg, c14nAlg, digestB64, sigB64, certB64)

	return unsignedCXML[:idx] + sigElem + marker
}

func baseUnsignedInvoiceXML() string {
	return `<?xml version="1.0" encoding="UTF-8"?>` +
		`<cXML payloadID="inv-sig-1" signatureVersion="1.0" timestamp="2026-12-10T01:00:00Z">` +
		`<Header><From><Credential domain="NetworkId"><Identity>AN1</Identity></Credential></From><To><Credential domain="NetworkId"><Identity>AN2</Identity></Credential></To><Sender><Credential domain="NetworkId"><Identity>AN1</Identity></Credential></Sender></Header>` +
		`<Request deploymentMode="production"><InvoiceDetailRequest><InvoiceDetailRequestHeader invoiceDate="2026-12-10" invoiceID="INV-SIG-1" operation="new" purpose="standard"><InvoiceDetailHeaderIndicator></InvoiceDetailHeaderIndicator><InvoiceDetailLineIndicator></InvoiceDetailLineIndicator></InvoiceDetailRequestHeader><InvoiceDetailOrder><InvoiceDetailOrderInfo><OrderReference orderID="PO-1"><DocumentReference payloadID="po-1"></DocumentReference></OrderReference></InvoiceDetailOrderInfo><InvoiceDetailItem invoiceLineNumber="1" quantity="1"><UnitOfMeasure>EA</UnitOfMeasure><UnitPrice><Money currency="USD">100.00</Money></UnitPrice><InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>PART-1</SupplierPartID></ItemID><Description>Widget</Description></InvoiceDetailItemReference><SubtotalAmount><Money currency="USD">100.00</Money></SubtotalAmount></InvoiceDetailItem></InvoiceDetailOrder><InvoiceDetailSummary><SubtotalAmount><Money currency="USD">100.00</Money></SubtotalAmount><Tax><Money currency="USD">0.00</Money></Tax><NetAmount><Money currency="USD">100.00</Money></NetAmount></InvoiceDetailSummary></InvoiceDetailRequest></Request></cXML>`
}

func TestXMLDSigVerificationAndAttackVectors(t *testing.T) {
	rsaKey, cert := makeTestCertAndRSAKey(t)
	unsigned := baseUnsignedInvoiceXML()

	// 1. Valid enveloped RSA-SHA256 XMLDSig (Inclusive C14N 1.0 and Exclusive C14N 1.0)
	for _, alg := range []string{
		"http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
		"http://www.w3.org/2001/10/xml-exc-c14n#",
	} {
		signed := signCXMLDocumentRSA(t, unsigned, alg, rsaKey, cert)
		doc, err := cxml.Parse([]byte(signed), cxml.ParseOptions{TrustedCerts: []*x509.Certificate{cert}})
		if err != nil {
			t.Fatalf("Parse(%s): %v", alg, err)
		}
		if doc.Signature == nil || !doc.Signature.HasSignature || !doc.Signature.Verified || !doc.Signature.Trusted {
			t.Fatalf("expected verified & trusted signature for %s, got %+v diags=%+v", alg, doc.Signature, doc.Diagnostics)
		}
		for _, d := range doc.Diagnostics {
			if d.Severity == "error" {
				t.Fatalf("unexpected error diag for %s: %+v", alg, d)
			}
		}

		// Valid signature with NO trust anchor fails closed with ERR_XMLDSIG_UNTRUSTED.
		untrustedDoc, err := cxml.Parse([]byte(signed), cxml.ParseOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if untrustedDoc.Signature == nil || !untrustedDoc.Signature.Verified || untrustedDoc.Signature.Trusted {
			t.Fatalf("expected Verified=true Trusted=false without trust anchor, got %+v", untrustedDoc.Signature)
		}
		if !hasDiagCode(untrustedDoc.Diagnostics, "ERR_XMLDSIG_UNTRUSTED") {
			t.Fatalf("expected ERR_XMLDSIG_UNTRUSTED without trust anchor, got %+v", untrustedDoc.Diagnostics)
		}
	}

	// 2. Post-signature NetAmount tampering -> ERR_XMLDSIG_INVALID
	signed := signCXMLDocumentRSA(t, unsigned, "http://www.w3.org/2001/10/xml-exc-c14n#", rsaKey, cert)
	tampered := strings.Replace(signed, `<NetAmount><Money currency="USD">100.00</Money></NetAmount>`, `<NetAmount><Money currency="USD">999.00</Money></NetAmount>`, 1)
	tamperedDoc, err := cxml.Parse([]byte(tampered), cxml.ParseOptions{TrustedCerts: []*x509.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagCode(tamperedDoc.Diagnostics, "ERR_XMLDSIG_INVALID") || tamperedDoc.Signature.Verified {
		t.Fatalf("expected ERR_XMLDSIG_INVALID on tampered NetAmount, got sig=%+v diags=%+v", tamperedDoc.Signature, tamperedDoc.Diagnostics)
	}

	// 3. XML Signature Wrapping (XSW) with decoy ds:Object -> ERR_XMLDSIG_XSW
	decoyElem := `<ds:Object Id="decoy-obj"><cXML payloadID="decoy" timestamp="2026-12-10T01:00:00Z"></cXML></ds:Object>`
	decoyDigest := sha256.Sum256([]byte(`<ds:Object xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="decoy-obj"><cXML payloadID="decoy" timestamp="2026-12-10T01:00:00Z"></cXML></ds:Object>`))
	decoyB64 := base64.StdEncoding.EncodeToString(decoyDigest[:])
	xswSignedInfo := fmt.Sprintf(`<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod><ds:Reference URI="#decoy-obj"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`, decoyB64)
	xswHash := sha256.Sum256([]byte(xswSignedInfo))
	xswSig, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, xswHash[:])
	xswXML := strings.Replace(unsigned, "</cXML>", fmt.Sprintf(`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">%s<ds:SignatureValue>%s</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo>%s</ds:Signature></cXML>`, xswSignedInfo, base64.StdEncoding.EncodeToString(xswSig), base64.StdEncoding.EncodeToString(cert.Raw), decoyElem), 1)
	xswDoc, err := cxml.Parse([]byte(xswXML), cxml.ParseOptions{TrustedCerts: []*x509.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagCode(xswDoc.Diagnostics, "ERR_XMLDSIG_XSW") || xswDoc.Signature.Verified {
		t.Fatalf("expected ERR_XMLDSIG_XSW on decoy ds:Object, got sig=%+v diags=%+v", xswDoc.Signature, xswDoc.Diagnostics)
	}

	// 4. HMAC algorithm confusion -> ERR_XMLDSIG_ALGORITHM_REJECTED
	mac := hmac.New(sha256.New, cert.Raw)
	elemStart := strings.Index(unsigned, "<cXML")
	docDig := sha256.Sum256([]byte(unsigned[elemStart:]))
	hmacSI := fmt.Sprintf(`<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"></ds:SignatureMethod><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`, base64.StdEncoding.EncodeToString(docDig[:]))
	_, _ = mac.Write([]byte(hmacSI))
	hmacXML := strings.Replace(unsigned, "</cXML>", fmt.Sprintf(`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">%s<ds:SignatureValue>%s</ds:SignatureValue></ds:Signature></cXML>`, hmacSI, base64.StdEncoding.EncodeToString(mac.Sum(nil))), 1)
	hmacDoc, err := cxml.Parse([]byte(hmacXML), cxml.ParseOptions{TrustedCerts: []*x509.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagCode(hmacDoc.Diagnostics, "ERR_XMLDSIG_ALGORITHM_REJECTED") {
		t.Fatalf("expected ERR_XMLDSIG_ALGORITHM_REJECTED on HMAC confusion, got %+v", hmacDoc.Diagnostics)
	}

	// 5. signatureVersion="1.0" with missing ds:Signature -> ERR_XMLDSIG_MISSING
	missingSigDoc, err := cxml.Parse([]byte(unsigned), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagCode(missingSigDoc.Diagnostics, "ERR_XMLDSIG_MISSING") {
		t.Fatalf("expected ERR_XMLDSIG_MISSING when signatureVersion set without ds:Signature, got %+v", missingSigDoc.Diagnostics)
	}

	// 6. XPath transform bypass -> ERR_XMLDSIG_TRANSFORM_REJECTED
	xpathXML := strings.Replace(signed, `Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform>`, `Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>ancestor-or-self::*</ds:XPath></ds:Transform>`, 1)
	xpathDoc, err := cxml.Parse([]byte(xpathXML), cxml.ParseOptions{TrustedCerts: []*x509.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagCode(xpathDoc.Diagnostics, "ERR_XMLDSIG_TRANSFORM_REJECTED") {
		t.Fatalf("expected ERR_XMLDSIG_TRANSFORM_REJECTED on XPath transform, got %+v", xpathDoc.Diagnostics)
	}

	// 7. Valid ECDSA-SHA256 IEEE P1363 signature verification
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2002),
		Subject:      pkix.Name{CommonName: "ecdsa.buyer.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	ecDER, err := x509.CreateCertificate(rand.Reader, ecTmpl, ecTmpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecCert, err := x509.ParseCertificate(ecDER)
	if err != nil {
		t.Fatal(err)
	}
	ecSI := fmt.Sprintf(`<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"></ds:SignatureMethod><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`, base64.StdEncoding.EncodeToString(docDig[:]))
	ecHash := sha256.Sum256([]byte(ecSI))
	r, s, err := ecdsa.Sign(rand.Reader, ecKey, ecHash[:])
	if err != nil {
		t.Fatal(err)
	}
	p1363 := make([]byte, 64)
	r.FillBytes(p1363[:32])
	s.FillBytes(p1363[32:])
	ecXML := strings.Replace(unsigned, "</cXML>", fmt.Sprintf(`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">%s<ds:SignatureValue>%s</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature></cXML>`, ecSI, base64.StdEncoding.EncodeToString(p1363), base64.StdEncoding.EncodeToString(ecCert.Raw)), 1)
	ecDoc, err := cxml.Parse([]byte(ecXML), cxml.ParseOptions{TrustedCerts: []*x509.Certificate{ecCert}})
	if err != nil {
		t.Fatal(err)
	}
	if ecDoc.Signature == nil || !ecDoc.Signature.Verified || !ecDoc.Signature.Trusted {
		t.Fatalf("expected verified & trusted ECDSA-SHA256 signature, got %+v diags=%+v", ecDoc.Signature, ecDoc.Diagnostics)
	}
}
