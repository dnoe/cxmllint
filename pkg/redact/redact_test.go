package redact_test

import (
	"strings"
	"testing"

	"github.com/dnoe/cxmllint/pkg/cxml"
	"github.com/dnoe/cxmllint/pkg/redact"
)

func TestRedactPreservesMathAndMasksSecrets(t *testing.T) {
	raw := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/InvoiceDetail.dtd">
<cXML payloadID="inv-secret-test" timestamp="2026-12-10T01:00:00Z" xml:lang="en-US">
  <Header>
    <From><Credential domain="NetworkId"><Identity>AN01009998887</Identity></Credential></From>
    <To><Credential domain="DUNS"><Identity>555111222</Identity></Credential></To>
    <Sender>
      <Credential domain="NetworkId"><Identity>AN01009998887</Identity><SharedSecret>TopSecretBuyerPass123!</SharedSecret></Credential>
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
          </Contact>
        </InvoicePartner>
        <Comments xml:lang="en">Call Alice at 555-0199 regarding wire</Comments>
        <Extrinsic name="UserEmail">alice.buyer@acme.com</Extrinsic>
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
	for _, secret := range []string{"TopSecretBuyerPass123!", "AN01009998887", "ar-private@janesupply.com", "alice.buyer@acme.com", "450 Mission St"} {
		if strings.Contains(redStr, secret) {
			t.Fatalf("redacted XML leaked %q", secret)
		}
	}
	if summary.SharedSecretsMasked == 0 || summary.IdentitiesMasked == 0 || summary.ContactsMasked == 0 || summary.AddressesMasked == 0 {
		t.Fatalf("unexpected redaction summary: %+v", summary)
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
