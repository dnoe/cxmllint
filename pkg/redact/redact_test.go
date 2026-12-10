package redact_test

import (
	"bytes"
	"encoding/xml"
	"os/exec"
	"strings"
	"testing"

	"github.com/dnoe/cxmllint/pkg/cxml"
	"github.com/dnoe/cxmllint/pkg/redact"
)

func TestRedactPreservesMathAndMasksAllSecrets(t *testing.T) {
	raw := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/InvoiceDetail.dtd">

<cXML payloadID="inv-secret-test" timestamp="2026-12-10T01:00:00Z" xml:lang="en-US">
  <Header>
    <From><Credential domain="NetworkId"><Identity>AN01009998887</Identity></Credential></From>
    <To><Credential domain="DUNS"><Identity>555111222</Identity></Credential></To>
    <Sender>
      <Credential domain="NetworkId"><Identity>AN01009998887</Identity><SharedSecret><Inner>TopSecretBuyerPass123!</Inner></SharedSecret><CredentialMac type="auth">SECRETMAC123</CredentialMac></Credential>
      <UserAgent>Coupa Procurement</UserAgent>
    </Sender>
  </Header>
  <Request deploymentMode="production">
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-77" purpose="standard" operation="new" invoiceDate="2026-12-10">
        <InvoiceDetailHeaderIndicator/>
        <InvoiceDetailLineIndicator isTaxInLine="no" isShippingInLine="no"/>
        <InvoicePartner>
          <Contact role="remitTo">
            <Name xml:lang="en">Jane Doe Supply LLC</Name>
            <PostalAddress><Street>450 Mission St</Street><City>San Francisco</City><State>CA</State><PostalCode>94105</PostalCode><Country isoCountryCode="US">US</Country></PostalAddress>
            <Email>ar-private@janesupply.com</Email>
            <Phone><TelephoneNumber><CountryCode isoCountryCode="US">1</CountryCode><AreaOrCityCode>415</AreaOrCityCode><Number>555-1212</Number><Extension>4242</Extension></TelephoneNumber></Phone>
          </Contact>
        </InvoicePartner>
        <Comments xml:lang="en">Call Alice at 555-0199 regarding wire</Comments>
        <Extrinsic name="UserEmail">alice.buyer@acme.com</Extrinsic>
        <Extrinsic name="Password">hunter2-pw</Extrinsic>
        <Extrinsic name="ApiKey"><NestedKey>sk_live_abc987</NestedKey></Extrinsic>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailOrder>
        <InvoiceDetailOrderInfo><OrderReference orderID="PO-550"/></InvoiceDetailOrderInfo>
        <InvoiceDetailItem invoiceLineNumber="1" quantity="2.5">
          <UnitOfMeasure>EA</UnitOfMeasure>
          <UnitPrice><Money currency="USD">12.35</Money></UnitPrice>
          <InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>PART-9</SupplierPartID></ItemID><Description xml:lang="en">Steel Flange</Description></InvoiceDetailItemReference>
          <SubtotalAmount><Money currency="USD">30.88</Money></SubtotalAmount>
        </InvoiceDetailItem>
      </InvoiceDetailOrder>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="USD">30.88</Money></SubtotalAmount>
        <Tax><Money currency="USD">2.47</Money></Tax>
        <NetAmount><Money currency="USD">33.35</Money></NetAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`)

	origDoc, err := cxml.Parse(raw, cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("orig Parse: %v", err)
	}
	redBytes, summary, err := redact.Redact(raw, "test-salt")
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	redStr := string(redBytes)
	for _, secret := range []string{
		"TopSecretBuyerPass123!",
		"SECRETMAC123",
		"AN01009998887",
		"ar-private@janesupply.com",
		"alice.buyer@acme.com",
		"hunter2-pw",
		"sk_live_abc987",
		"450 Mission St",
		">4242<",
		">CA<",
		"&#xA;",
	} {
		if strings.Contains(redStr, secret) {
			t.Fatalf("redacted XML leaked %q:\n%s", secret, redStr)
		}
	}
	if summary.SharedSecretsMasked < 2 || summary.IdentitiesMasked == 0 || summary.ContactsMasked == 0 || summary.AddressesMasked == 0 {
		t.Fatalf("unexpected redaction summary: %+v", summary)
	}

	// Must be valid well-formed XML under encoding/xml and xmllint if present.
	dec := xml.NewDecoder(bytes.NewReader(redBytes))
	dec.Strict = true
	dec.Entity = map[string]string{}
	for {
		if _, err := dec.Token(); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("redacted XML failed encoding/xml parse: %v\n%s", err, redStr)
		}
	}
	if _, err := exec.LookPath("xmllint"); err == nil {
		cmd := exec.Command("xmllint", "--noout", "-")
		cmd.Stdin = bytes.NewReader(redBytes)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("xmllint --noout failed: %v\n%s\n%s", err, out, redStr)
		}
	}

	redDoc, err := cxml.Parse(redBytes, cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("redacted Parse: %v", err)
	}
	if redDoc.Invoice.Summary.ComputedNetMinor != origDoc.Invoice.Summary.ComputedNetMinor ||
		redDoc.Invoice.Summary.Reconciled != origDoc.Invoice.Summary.Reconciled ||
		len(redDoc.Diagnostics) != len(origDoc.Diagnostics) {
		t.Fatalf("math invariance broken after Redact: orig=(%d,%v,%d) red=(%d,%v,%d)",
			origDoc.Invoice.Summary.ComputedNetMinor, origDoc.Invoice.Summary.Reconciled, len(origDoc.Diagnostics),
			redDoc.Invoice.Summary.ComputedNetMinor, redDoc.Invoice.Summary.Reconciled, len(redDoc.Diagnostics))
	}
}

func TestRedactStripsPunchOutURLTokens(t *testing.T) {
	raw := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd">
<cXML payloadID="po-1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>BUYER1</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>SUPP1</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>BUYER1</Identity><SharedSecret>SEC999</SharedSecret></Credential></Sender>
  </Header>
  <Request deploymentMode="production">
    <PunchOutSetupRequest operation="create">
      <BuyerCookie>COOKIE-RAW-123</BuyerCookie>
      <BrowserFormPost><URL>https://buyer.example.com/punchout?session=SECRET_SESS#frag</URL></BrowserFormPost>
      <SupplierSetup><URL>https://supp.example.com/setup?auth=SECRET_AUTH</URL></SupplierSetup>
    </PunchOutSetupRequest>
  </Request>
</cXML>`)
	red, _, err := redact.Redact(raw, "s")
	if err != nil {
		t.Fatal(err)
	}
	redStr := string(red)
	for _, s := range []string{"SECRET_SESS", "SECRET_AUTH", "frag", "SEC999", "COOKIE-RAW-123"} {
		if strings.Contains(redStr, s) {
			t.Fatalf("redacted PunchOut leaked %q:\n%s", s, redStr)
		}
	}
	if !strings.Contains(redStr, "https://buyer.example.com/punchout") || !strings.Contains(redStr, "https://supp.example.com/setup") {
		t.Fatalf("expected stripped return URLs in output:\n%s", redStr)
	}
}
