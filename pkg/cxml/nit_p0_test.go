package cxml

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestNIT_CSX_OrderTotalBlanketShipControlMessageStatusAndConfirmUOM(t *testing.T) {
	// 1. Canonical cXML 1.2 PO: Total == sum(ItemOut), excluding header Shipping & Tax.
	canonicalPO := `<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="po-tax@buyer" timestamp="2026-12-23T12:00:00Z">
  <Request>
    <OrderRequest>
      <OrderRequestHeader orderID="PO-100" orderDate="2026-12-23" type="new">
        <Total><Money currency="USD">100.00</Money></Total>
        <Shipping><Money currency="USD">10.00</Money></Shipping>
        <Tax><Money currency="USD">8.00</Money></Tax>
      </OrderRequestHeader>
      <ItemOut quantity="2" lineNumber="1">
        <ItemID><SupplierPartID>SKU-1</SupplierPartID></ItemID>
        <ItemDetail><UnitPrice><Money currency="USD">50.00</Money></UnitPrice><Description>Widget</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail>
      </ItemOut>
    </OrderRequest>
  </Request>
</cXML>`
	doc, err := Parse([]byte(canonicalPO), ParseOptions{})
	if err != nil {
		t.Fatalf("canonical PO failed: %v", err)
	}
	if !doc.Order.Reconciled || doc.Order.ComputedTotalMin != 10000 || len(doc.Diagnostics) != 0 {
		t.Fatalf("expected clean reconciled canonical PO, got reconciled=%v total=%d diags=%+v", doc.Order.Reconciled, doc.Order.ComputedTotalMin, doc.Diagnostics)
	}

	// 2. Blanket PO with BlanketItemDetail and commitment Total != line sum.
	blanketPO := `<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="bpo-1@buyer" timestamp="2026-12-23T12:00:00Z">
  <Request>
    <OrderRequest>
      <OrderRequestHeader orderID="BPO-1" orderDate="2026-12-23" type="new" orderType="blanket">
        <Total><Money currency="USD">50000.00</Money></Total>
      </OrderRequestHeader>
      <ItemOut quantity="1" lineNumber="1">
        <ItemID><SupplierPartID>SERV-1</SupplierPartID></ItemID>
        <BlanketItemDetail><Description>Annual Retainer</Description><UnitOfMeasure>EA</UnitOfMeasure></BlanketItemDetail>
      </ItemOut>
    </OrderRequest>
  </Request>
</cXML>`
	bdoc, err := Parse([]byte(blanketPO), ParseOptions{})
	if err != nil {
		t.Fatalf("blanket PO failed: %v", err)
	}
	if !bdoc.Order.Reconciled || len(bdoc.Diagnostics) != 0 {
		t.Fatalf("expected clean blanket PO, got reconciled=%v diags=%+v", bdoc.Order.Reconciled, bdoc.Diagnostics)
	}

	// 3. ShipNoticeRequest with multiple <ShipControl> elements (Fulfill.dtd: ShipControl*).
	multiASN := `<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="asn-multi@supp" timestamp="2026-12-23T12:00:00Z">
  <Request>
    <ShipNoticeRequest>
      <ShipNoticeHeader shipmentID="SHP-1" noticeDate="2026-12-23T12:00:00Z"/>
      <ShipControl><CarrierIdentifier domain="SCAC">UPSN</CarrierIdentifier><ShipmentIdentifier>1Z111</ShipmentIdentifier></ShipControl>
      <ShipControl><CarrierIdentifier domain="SCAC">FXFE</CarrierIdentifier><ShipmentIdentifier>999222</ShipmentIdentifier></ShipControl>
      <ShipNoticePortion>
        <OrderReference orderID="PO-100"><DocumentReference payloadID="po-tax@buyer"/></OrderReference>
        <ShipNoticeItem lineNumber="1" quantity="2"><UnitOfMeasure>EA</UnitOfMeasure></ShipNoticeItem>
      </ShipNoticePortion>
    </ShipNoticeRequest>
  </Request>
</cXML>`
	sdoc, err := Parse([]byte(multiASN), ParseOptions{})
	if err != nil {
		t.Fatalf("multi-ShipControl ASN failed: %v", err)
	}
	if len(sdoc.ShipNotice.ShipControls) != 2 || sdoc.ShipNotice.ShipControls[1].TrackingNumber != "999222" {
		t.Fatalf("expected 2 ShipControls, got %+v", sdoc.ShipNotice.ShipControls)
	}

	// 4. <Message> with optional leading <Status>.
	msgWithStatus := `<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="msg-1@supp" timestamp="2026-12-23T12:00:00Z">
  <Message>
    <Status code="200" text="OK"/>
    <PunchOutOrderMessage>
      <BuyerCookie>abc</BuyerCookie>
      <PunchOutOrderMessageHeader operationAllowed="edit">
        <Total><Money currency="USD">10.00</Money></Total>
      </PunchOutOrderMessageHeader>
      <ItemIn quantity="1" lineNumber="1">
        <ItemID><SupplierPartID>S1</SupplierPartID></ItemID>
        <ItemDetail><UnitPrice><Money currency="USD">10.00</Money></UnitPrice><Description>D</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail>
      </ItemIn>
    </PunchOutOrderMessage>
  </Message>
</cXML>`
	mdoc, err := Parse([]byte(msgWithStatus), ParseOptions{})
	if err != nil {
		t.Fatalf("Message with Status failed: %v", err)
	}
	if mdoc.DocType != DocPunchOutOrderMessage || mdoc.PunchOutOrder == nil {
		t.Fatalf("unexpected doc from Message+Status: %+v", mdoc.DocType)
	}

	// 5. Single-status ConfirmationItem with alternate UOM (10 BOX -> 100 EA) round-trips without error.
	convConf := `<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="conf-uom@supp" timestamp="2026-12-23T12:00:00Z">
  <Request>
    <ConfirmationRequest>
      <ConfirmationHeader noticeDate="2026-12-23T12:00:00Z" type="detail"/>
      <OrderReference><DocumentReference payloadID="po-tax@buyer"/></OrderReference>
      <ConfirmationItem quantity="10" lineNumber="1">
        <UnitOfMeasure>BOX</UnitOfMeasure>
        <ConfirmationStatus type="accept" quantity="100">
          <UnitOfMeasure>EA</UnitOfMeasure>
        </ConfirmationStatus>
      </ConfirmationItem>
    </ConfirmationRequest>
  </Request>
</cXML>`
	cdoc, err := Parse([]byte(convConf), ParseOptions{})
	if err != nil {
		t.Fatalf("conversion confirmation failed: %v", err)
	}
	for _, d := range cdoc.Diagnostics {
		if d.Severity == "error" {
			t.Fatalf("unexpected error on alternate-UOM confirmation: %+v", cdoc.Diagnostics)
		}
	}
	if len(cdoc.Confirmation.Items[0].Statuses) != 1 || cdoc.Confirmation.Items[0].Statuses[0].UnitOfMeasure != "EA" {
		t.Fatalf("expected preserved status UOM EA, got %+v", cdoc.Confirmation.Items[0])
	}
	marshaled, err := Marshal(cdoc)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	if !strings.Contains(string(marshaled), "<UnitOfMeasure>EA</UnitOfMeasure>") {
		t.Fatalf("marshaled confirmation lost status UOM EA: %s", marshaled)
	}
}

func testHasDiagCode(diags []Diagnostic, code string) bool {
	for _, d := range diags {
		if d.Code == code {
			return true
		}
	}
	return false
}

func makeTestRSA2048Cert(t *testing.T, notBefore, notAfter time.Time, bits int) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("GenerateKey(%d): %v", bits, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "cxml-test-signer"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return key, cert
}

func TestNIT_CSW_RequireSignatureWeakKeyExpiryAndCXML12XAdES(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	// 1. RequireSignature rejects unsigned XML.
	unsigned := `<cXML payloadID="u1" timestamp="2026-12-23T12:00:00Z"><Request><ProfileRequest/></Request></cXML>`
	udoc, err := Parse([]byte(unsigned), ParseOptions{RequireSignature: true})
	if err != nil {
		t.Fatalf("Parse unsigned failed: %v", err)
	}
	if !testHasDiagCode(udoc.Diagnostics, "ERR_XMLDSIG_MISSING") {
		t.Fatalf("expected ERR_XMLDSIG_MISSING, got %+v", udoc.Diagnostics)
	}

	// 2. Build a cXML 1.2 signatureVersion="1.0" XAdES-style signature over <Request Id="req1">,
	// <cXMLSignedInfo Id="cXMLSignedInfo">, and <xades:SignedProperties Id="sp1">.
	key, cert := makeTestRSA2048Cert(t, now.Add(-time.Hour), now.Add(time.Hour), 2048)

	reqXML := `<Request Id="req1"><ProfileRequest></ProfileRequest></Request>`
	csiXML := `<cXMLSignedInfo Id="cXMLSignedInfo" payloadID="sig-1@buyer" signatureVersion="1.0"></cXMLSignedInfo>`
	spXML := `<xades:SignedProperties xmlns:xades="http://uri.etsi.org/01903/v1.3.2#" Id="sp1"></xades:SignedProperties>`

	digestB64 := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return base64.StdEncoding.EncodeToString(sum[:])
	}
	signedInfoXML := `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
		`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>` +
		`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>` +
		`<ds:Reference URI="#req1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>` + digestB64(reqXML) + `</ds:DigestValue></ds:Reference>` +
		`<ds:Reference URI="#cXMLSignedInfo"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>` + digestB64(csiXML) + `</ds:DigestValue></ds:Reference>` +
		`<ds:Reference URI="#sp1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>` + digestB64(spXML) + `</ds:DigestValue></ds:Reference>` +
		`</ds:SignedInfo>`

	siSum := sha256.Sum256([]byte(signedInfoXML))
	sigRaw, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, siSum[:])
	if err != nil {
		t.Fatalf("SignPKCS1v15: %v", err)
	}
	certB64 := base64.StdEncoding.EncodeToString(cert.Raw)
	sigB64 := base64.StdEncoding.EncodeToString(sigRaw)

	signedDoc := `<?xml version="1.0" encoding="UTF-8"?>` +
		`<cXML payloadID="sig-1@buyer" timestamp="2026-12-23T12:00:00Z" signatureVersion="1.0">` +
		reqXML +
		`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
		signedInfoXML +
		`<ds:SignatureValue>` + sigB64 + `</ds:SignatureValue>` +
		`<ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + certB64 + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo>` +
		`<ds:Object>` + csiXML + `<xades:QualifyingProperties xmlns:xades="http://uri.etsi.org/01903/v1.3.2#">` + spXML + `</xades:QualifyingProperties></ds:Object>` +
		`</ds:Signature></cXML>`

	doc, err := Parse([]byte(signedDoc), ParseOptions{
		TrustedCerts:     []*x509.Certificate{cert},
		RequireSignature: true,
		Now:              now,
	})
	if err != nil {
		t.Fatalf("Parse signed cXML 1.2 XAdES failed: %v", err)
	}
	if doc.Signature == nil || !doc.Signature.Verified || !doc.Signature.Trusted || doc.Signature.SignatureFormat != "cxml-1.2-xades" {
		t.Fatalf("expected verified trusted cxml-1.2-xades signature, got sig=%+v diags=%+v", doc.Signature, doc.Diagnostics)
	}

	// 3. Expired pinned leaf cert must be rejected.
	expDoc, err := Parse([]byte(signedDoc), ParseOptions{
		TrustedCerts: []*x509.Certificate{cert},
		Now:          now.Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("Parse expired failed: %v", err)
	}
	if !testHasDiagCode(expDoc.Diagnostics, "ERR_XMLDSIG_UNTRUSTED") {
		t.Fatalf("expected ERR_XMLDSIG_UNTRUSTED for expired pinned leaf cert, got sig=%+v diags=%+v", expDoc.Signature, expDoc.Diagnostics)
	}

	// 4. Decoy procurement element inside <ds:Object> must be rejected.
	decoyDoc := strings.Replace(signedDoc, `</ds:Object>`, `<OrderRequest/></ds:Object>`, 1)
	ddoc, err := Parse([]byte(decoyDoc), ParseOptions{TrustedCerts: []*x509.Certificate{cert}, Now: now})
	if err != nil {
		t.Fatalf("Parse decoy failed: %v", err)
	}
	if !testHasDiagCode(ddoc.Diagnostics, "ERR_XMLDSIG_XSW") {
		t.Fatalf("expected ERR_XMLDSIG_XSW for decoy element in ds:Object, got %+v", ddoc.Diagnostics)
	}

	// 5. Weak 1024-bit RSA key must be rejected.
	if err := verifyAsymmetricSig(&rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 1023), E: 65537}, "rsa", crypto.SHA256, []byte("x"), []byte("y")); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Fatalf("expected 2048-bit RSA rejection, got %v", err)
	}
}
