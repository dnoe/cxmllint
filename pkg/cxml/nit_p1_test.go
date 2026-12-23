package cxml_test

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/dnoe/cxmllint/pkg/cxml"
)

func TestNIT_CSZ_PrologHardening(t *testing.T) {
	baseHeader := `<Header><From><Credential domain="NetworkId"><Identity>B</Identity></Credential></From><To><Credential domain="NetworkId"><Identity>S</Identity></Credential></To><Sender><Credential domain="NetworkId"><Identity>B</Identity><SharedSecret>sec</SharedSecret></Credential></Sender></Header>`

	cases := []struct {
		name    string
		xml     string
		wantErr bool
	}{
		{
			name:    "pre_root_garbage_text",
			xml:     `GARBAGE <cXML payloadID="p1" timestamp="2026-12-10T01:00:00Z">` + baseHeader + `<Request><ProfileRequest/></Request></cXML>`,
			wantErr: true,
		},
		{
			name:    "foreign_namespace_root",
			xml:     `<ns:cXML xmlns:ns="urn:evil" payloadID="p1" timestamp="2026-12-10T01:00:00Z">` + baseHeader + `<Request><ProfileRequest/></Request></ns:cXML>`,
			wantErr: true,
		},
		{
			name:    "duplicate_money_child",
			xml:     `<cXML payloadID="p1" timestamp="2026-12-10T01:00:00Z">` + baseHeader + `<Request><OrderRequest><OrderRequestHeader orderID="PO1" orderDate="2026-12-10T01:00:00Z" type="new"><Total><Money currency="USD">10.00</Money><Money currency="EUR">0.00</Money></Total></OrderRequestHeader></OrderRequest></Request></cXML>`,
			wantErr: true,
		},
		{
			name:    "raw_ansi_escape_byte",
			xml:     "<cXML payloadID=\"p1\" timestamp=\"2026-12-10T01:00:00Z\">" + baseHeader + "<Request><ProfileRequest/>\x1b[31m</Request></cXML>",
			wantErr: true,
		},
		{
			name:    "char_ref_zero",
			xml:     `<cXML payloadID="p1&#0;" timestamp="2026-12-10T01:00:00Z">` + baseHeader + `<Request><ProfileRequest/></Request></cXML>`,
			wantErr: true,
		},
		{
			name:    "char_ref_surrogate",
			xml:     `<cXML payloadID="p1&#xD800;" timestamp="2026-12-10T01:00:00Z">` + baseHeader + `<Request><ProfileRequest/></Request></cXML>`,
			wantErr: true,
		},
		{
			name:    "leading_zero_hex_char_ref_valid",
			xml:     `<cXML payloadID="p&#x00000041;" timestamp="2026-12-10T01:00:00Z">` + baseHeader + `<Request><ProfileRequest/></Request></cXML>`,
			wantErr: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := cxml.Parse([]byte(tc.xml), cxml.ParseOptions{})
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
		})
	}
}

func TestNIT_CTA_CredentialMacAndDTDDocType(t *testing.T) {
	xml := `<cXML payloadID="p1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>B</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>S</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>B</Identity><CredentialMac type="FromSenderCredentials" algorithm="HMAC-SHA1-96" creationDate="2026-12-10T02:00:00Z" expirationDate="2026-12-10T01:00:00Z">!!!not-base64!!!</CredentialMac></Credential></Sender>
  </Header>
  <Request><ProfileRequest/></Request>
</cXML>`
	doc, err := cxml.Parse([]byte(xml), cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	found := false
	for _, d := range doc.Diagnostics {
		if d.Code == "ERR_INVALID_CREDENTIAL_MAC" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected ERR_INVALID_CREDENTIAL_MAC diagnostic, got %+v", doc.Diagnostics)
	}

	if cxml.DTDSupportsDocType("Fulfill.dtd", cxml.DocProfileRequest) {
		t.Fatal("Fulfill.dtd should not support ProfileRequest")
	}
	if !cxml.DTDSupportsDocType("cXML.dtd", cxml.DocProfileRequest) {
		t.Fatal("cXML.dtd should support ProfileRequest")
	}
}

func TestNIT_CTA_MIMEMultipartRootSelection(t *testing.T) {
	body := "--bnd\r\n" +
		"Content-Type: text/xml\r\n" +
		"Content-ID: <meta>\r\n\r\n" +
		"<meta>not cxml</meta>\r\n" +
		"--bnd\r\n" +
		"Content-Type: application/cxml\r\n" +
		"Content-ID: <root>\r\n\r\n" +
		`<cXML payloadID="m1" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="NetworkId"><Identity>B</Identity></Credential></From><To><Credential domain="NetworkId"><Identity>S</Identity></Credential></To><Sender><Credential domain="NetworkId"><Identity>B</Identity><SharedSecret>sec</SharedSecret></Credential></Sender></Header><Request><ProfileRequest/></Request></cXML>` + "\r\n" +
		"--bnd--\r\n"
	env, err := cxml.UnpackEnvelope(`multipart/related; boundary="bnd"`, []byte(body))
	if err != nil {
		t.Fatalf("UnpackEnvelope failed: %v", err)
	}
	if !bytes.Contains(env.XMLBytes, []byte("<cXML")) {
		t.Fatalf("expected application/cxml part selected as root, got: %s", string(env.XMLBytes))
	}
	if len(env.Attachments) != 1 {
		t.Fatalf("expected demoted meta xml part in attachments, got %d", len(env.Attachments))
	}
}

func TestNIT_CSY_InvoiceParentLineHeaderOrderAndServiceItem(t *testing.T) {
	// 1. Composite invoice with parentInvoiceLineNumber must not double-count child subtotals.
	invXML := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/InvoiceDetail.dtd">
<cXML payloadID="inv-comp-1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>S</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>B</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>S</Identity><SharedSecret>sec</SharedSecret></Credential></Sender>
  </Header>
  <Request>
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-COMP-1" purpose="standard" operation="new" invoiceDate="2026-12-10T01:00:00Z">
        <InvoiceDetailHeaderIndicator/>
        <InvoiceDetailLineIndicator/>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailOrder>
        <InvoiceDetailOrderInfo><OrderIDInfo orderID="PO-1"/></InvoiceDetailOrderInfo>
        <InvoiceDetailItem invoiceLineNumber="1" quantity="1" itemType="composite">
          <UnitOfMeasure>EA</UnitOfMeasure>
          <UnitPrice><Money currency="USD">100.00</Money></UnitPrice>
          <InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>BUNDLE</SupplierPartID></ItemID><Description xml:lang="en">Bundle</Description></InvoiceDetailItemReference>
          <SubtotalAmount><Money currency="USD">100.00</Money></SubtotalAmount>
        </InvoiceDetailItem>
        <InvoiceDetailItem invoiceLineNumber="2" quantity="1" parentInvoiceLineNumber="1">
          <UnitOfMeasure>EA</UnitOfMeasure>
          <UnitPrice><Money currency="USD">100.00</Money></UnitPrice>
          <InvoiceDetailItemReference lineNumber="2"><ItemID><SupplierPartID>PART</SupplierPartID></ItemID><Description xml:lang="en">Child</Description></InvoiceDetailItemReference>
          <SubtotalAmount><Money currency="USD">100.00</Money></SubtotalAmount>
        </InvoiceDetailItem>
      </InvoiceDetailOrder>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="USD">100.00</Money></SubtotalAmount>
        <NetAmount><Money currency="USD">100.00</Money></NetAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`
	doc, err := cxml.Parse([]byte(invXML), cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse composite invoice failed: %v", err)
	}
	if !doc.Invoice.Summary.Reconciled || doc.Invoice.Summary.ComputedSubtotalMinor != 10000 {
		t.Fatalf("composite invoice failed reconciliation: reconciled=%v computed=%d diags=%+v",
			doc.Invoice.Summary.Reconciled, doc.Invoice.Summary.ComputedSubtotalMinor, doc.Diagnostics)
	}
	out, err := cxml.Marshal(doc)
	if err != nil {
		t.Fatalf("Marshal composite invoice failed: %v", err)
	}
	if !strings.Contains(string(out), `parentInvoiceLineNumber="1"`) {
		t.Fatalf("expected parentInvoiceLineNumber in marshaled XML:\n%s", string(out))
	}

	// 2. Header-only invoice mismatch must fail reconciliation.
	hdrXML := `<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="inv-hdr-1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>S</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>B</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>S</Identity><SharedSecret>sec</SharedSecret></Credential></Sender>
  </Header>
  <Request>
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-HDR-1" purpose="standard" operation="new" invoiceDate="2026-12-10T01:00:00Z">
        <InvoiceDetailHeaderIndicator isHeaderInvoice="yes"/>
        <InvoiceDetailLineIndicator/>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailHeaderOrder>
        <InvoiceDetailOrderInfo><OrderIDInfo orderID="PO-H1"/></InvoiceDetailOrderInfo>
        <InvoiceDetailOrderSummary invoiceLineNumber="1"><SubtotalAmount><Money currency="USD">500.00</Money></SubtotalAmount></InvoiceDetailOrderSummary>
      </InvoiceDetailHeaderOrder>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="USD">99999.00</Money></SubtotalAmount>
        <NetAmount><Money currency="USD">99999.00</Money></NetAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`
	hDoc, err := cxml.Parse([]byte(hdrXML), cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse header invoice failed: %v", err)
	}
	if hDoc.Invoice.Summary.Reconciled {
		t.Fatalf("expected header invoice mismatch to set Reconciled=false, diags=%+v", hDoc.Diagnostics)
	}

	// 3. Lump-sum InvoiceDetailServiceItem (SubtotalAmount only) must reconcile cleanly.
	svcXML := `<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="inv-svc-1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>S</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>B</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>S</Identity><SharedSecret>sec</SharedSecret></Credential></Sender>
  </Header>
  <Request>
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-SVC-1" purpose="standard" operation="new" invoiceDate="2026-12-10T01:00:00Z">
        <InvoiceDetailHeaderIndicator/>
        <InvoiceDetailLineIndicator/>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailOrder>
        <InvoiceDetailOrderInfo><OrderIDInfo orderID="PO-S1"/></InvoiceDetailOrderInfo>
        <InvoiceDetailServiceItem invoiceLineNumber="1">
          <InvoiceDetailServiceItemReference lineNumber="1"><ItemID><SupplierPartID>SVC-1</SupplierPartID></ItemID><Description xml:lang="en">Milestone</Description></InvoiceDetailServiceItemReference>
          <SubtotalAmount><Money currency="USD">250.00</Money></SubtotalAmount>
          <Tax><Money currency="USD">25.00</Money><Description xml:lang="en">VAT incl</Description><TaxDetail category="vat" percentageRate="10" isIncludedInPrice="yes"><TaxAmount><Money currency="USD">25.00</Money></TaxAmount></TaxDetail></Tax>
        </InvoiceDetailServiceItem>
      </InvoiceDetailOrder>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="USD">250.00</Money></SubtotalAmount>
        <Tax><Money currency="USD">25.00</Money><Description xml:lang="en">VAT incl</Description><TaxDetail category="vat" percentageRate="10" isIncludedInPrice="yes"><TaxAmount><Money currency="USD">25.00</Money></TaxAmount></TaxDetail></Tax>
        <NetAmount><Money currency="USD">250.00</Money></NetAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`
	sDoc, err := cxml.Parse([]byte(svcXML), cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse service invoice failed: %v", err)
	}
	if !sDoc.Invoice.Summary.Reconciled || sDoc.Invoice.Summary.ComputedNetMinor != 25000 {
		t.Fatalf("service/inclusive-VAT invoice failed reconciliation: reconciled=%v net=%d diags=%+v",
			sDoc.Invoice.Summary.Reconciled, sDoc.Invoice.Summary.ComputedNetMinor, sDoc.Diagnostics)
	}
}

var _ = io.EOF
