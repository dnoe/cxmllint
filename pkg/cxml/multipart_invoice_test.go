package cxml

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"testing"
	"unicode/utf16"
)

func encodeUTF16LEWithBOM(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, 2+len(u16)*2)
	out[0], out[1] = 0xFF, 0xFE
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(out[2+i*2:], v)
	}
	return out
}

func TestParseEnvelope_UTF16MultipartMissingCIDEmitsError(t *testing.T) {
	rawXML := `<?xml version="1.0" encoding="UTF-16"?>
<cXML payloadID="utf16-cid-1" timestamp="2026-12-24T12:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>AN01000000001</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>AN01000000002</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>AN01000000001</Identity><SharedSecret>sec</SharedSecret></Credential></Sender>
  </Header>
  <Request>
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-UTF16-1" purpose="standard" operation="new" invoiceDate="2026-12-24T12:00:00Z">
        <InvoiceDetailHeaderIndicator isHeaderInvoice="yes"/>
        <InvoiceDetailLineIndicator/>
        <Comments><Attachment><URL>cid:missing-pdf@example.com</URL></Attachment></Comments>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="USD">10.00</Money></SubtotalAmount>
        <GrossAmount><Money currency="USD">10.00</Money></GrossAmount>
        <NetAmount><Money currency="USD">10.00</Money></NetAmount>
        <DueAmount><Money currency="USD">10.00</Money></DueAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", "text/xml; charset=utf-16")
	h.Set("Content-ID", "<root-cxml@example.com>")
	pw, err := mw.CreatePart(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pw.Write(encodeUTF16LEWithBOM(rawXML)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	ct := fmt.Sprintf(`multipart/related; boundary="%s"; type="text/xml"; start="<root-cxml@example.com>"`, mw.Boundary())
	doc, err := ParseEnvelope(ct, buf.Bytes(), ParseOptions{})
	if err != nil {
		t.Fatalf("ParseEnvelope failed: %v", err)
	}
	found := false
	for _, d := range doc.Diagnostics {
		if d.Code == "ERR_MISSING_MIME_ATTACHMENT" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected ERR_MISSING_MIME_ATTACHMENT for UTF-16 multipart cXML, got diagnostics: %+v", doc.Diagnostics)
	}
}

func TestParseEnvelope_DemotedNonCXMLPreservesMetadataForCID(t *testing.T) {
	cxmlDoc := `<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="demote-cid-1" timestamp="2026-12-24T12:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>AN01000000001</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>AN01000000002</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>AN01000000001</Identity><SharedSecret>sec</SharedSecret></Credential></Sender>
  </Header>
  <Request>
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-DEMOTE-1" purpose="standard" operation="new" invoiceDate="2026-12-24T12:00:00Z">
        <InvoiceDetailHeaderIndicator isHeaderInvoice="yes"/>
        <InvoiceDetailLineIndicator/>
        <Comments><Attachment><URL>cid:ubl-att@example.com</URL></Attachment></Comments>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="USD">10.00</Money></SubtotalAmount>
        <GrossAmount><Money currency="USD">10.00</Money></GrossAmount>
        <NetAmount><Money currency="USD">10.00</Money></NetAmount>
        <DueAmount><Money currency="USD">10.00</Money></DueAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)

	// Part 1: non-cXML XML attachment appearing BEFORE the real application/cxml root part.
	h1 := textproto.MIMEHeader{}
	h1.Set("Content-Type", "application/xml; charset=utf-8")
	h1.Set("Content-ID", "<ubl-att@example.com>")
	h1.Set("Content-Disposition", `attachment; filename="ubl-invoice.xml"`)
	p1, err := mw.CreatePart(h1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p1.Write([]byte(`<?xml version="1.0"?><Invoice><ID>UBL-1</ID></Invoice>`)); err != nil {
		t.Fatal(err)
	}

	// Part 2: actual application/cxml root part.
	h2 := textproto.MIMEHeader{}
	h2.Set("Content-Type", "application/cxml; charset=utf-8")
	h2.Set("Content-ID", "<root-cxml@example.com>")
	p2, err := mw.CreatePart(h2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p2.Write([]byte(cxmlDoc)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	ct := fmt.Sprintf(`multipart/related; boundary="%s"`, mw.Boundary())
	doc, err := ParseEnvelope(ct, buf.Bytes(), ParseOptions{})
	if err != nil {
		t.Fatalf("ParseEnvelope failed: %v", err)
	}
	if len(doc.Attachments) != 1 {
		t.Fatalf("expected 1 demoted attachment, got %+v", doc.Attachments)
	}
	att := doc.Attachments[0]
	if att.ContentID != "ubl-att@example.com" || att.Filename != "ubl-invoice.xml" || att.ContentType != "application/xml" {
		t.Fatalf("demoted attachment lost metadata: %+v", att)
	}
	for _, d := range doc.Diagnostics {
		if d.Code == "ERR_MISSING_MIME_ATTACHMENT" {
			t.Fatalf("unexpected ERR_MISSING_MIME_ATTACHMENT for demoted XML attachment: %+v", doc.Diagnostics)
		}
	}
}

func TestParseInvoice_HeaderOrderOverflowNotReconciled(t *testing.T) {
	// Two header order subtotals whose sum overflows int64 (> 92233720368547758.07 USD).
	rawXML := `<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="hdr-ovf-1" timestamp="2026-12-24T12:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>AN01000000001</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>AN01000000002</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>AN01000000001</Identity><SharedSecret>sec</SharedSecret></Credential></Sender>
  </Header>
  <Request>
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-OVF-1" purpose="standard" operation="new" invoiceDate="2026-12-24T12:00:00Z">
        <InvoiceDetailHeaderIndicator isHeaderInvoice="yes"/>
        <InvoiceDetailLineIndicator/>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailHeaderOrder>
        <InvoiceDetailOrderInfo><OrderReference orderID="PO-1"><DocumentReference payloadID="po1"/></OrderReference></InvoiceDetailOrderInfo>
        <InvoiceDetailOrderSummary invoiceLineNumber="1">
          <SubtotalAmount><Money currency="USD">60000000000000000.00</Money></SubtotalAmount>
        </InvoiceDetailOrderSummary>
      </InvoiceDetailHeaderOrder>
      <InvoiceDetailHeaderOrder>
        <InvoiceDetailOrderInfo><OrderReference orderID="PO-2"><DocumentReference payloadID="po2"/></OrderReference></InvoiceDetailOrderInfo>
        <InvoiceDetailOrderSummary invoiceLineNumber="2">
          <SubtotalAmount><Money currency="USD">60000000000000000.00</Money></SubtotalAmount>
        </InvoiceDetailOrderSummary>
      </InvoiceDetailHeaderOrder>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="USD">0.00</Money></SubtotalAmount>
        <GrossAmount><Money currency="USD">0.00</Money></GrossAmount>
        <NetAmount><Money currency="USD">0.00</Money></NetAmount>
        <DueAmount><Money currency="USD">0.00</Money></DueAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`

	doc, err := Parse([]byte(rawXML), ParseOptions{})
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if doc.Invoice == nil || doc.Invoice.Summary.Reconciled {
		t.Fatalf("expected Invoice.Summary.Reconciled=false on overflowing HeaderOrder subtotals")
	}
	foundOverflow := false
	for _, d := range doc.Diagnostics {
		if d.Code == "ERR_AMOUNT_OVERFLOW" {
			foundOverflow = true
			break
		}
	}
	if !foundOverflow {
		t.Fatalf("expected ERR_AMOUNT_OVERFLOW diagnostic, got: %+v", doc.Diagnostics)
	}
}

func TestParseInvoice_MixedAndInlineIncludedInPriceTax(t *testing.T) {
	// Case 1: Summary Tax mixes inclusive VAT ($10.00) + exclusive local tax ($2.00) = $12.00 total tax.
	// Subtotal = $110.00 (already includes $10 VAT). Gross/Net/Due = $110 + $2 = $112.00.
	mixedXML := `<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="tax-mix-1" timestamp="2026-12-24T12:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>AN01000000001</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>AN01000000002</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>AN01000000001</Identity><SharedSecret>sec</SharedSecret></Credential></Sender>
  </Header>
  <Request>
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-MIX-1" purpose="standard" operation="new" invoiceDate="2026-12-24T12:00:00Z">
        <InvoiceDetailHeaderIndicator/>
        <InvoiceDetailLineIndicator/>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailOrder>
        <InvoiceDetailOrderInfo><OrderReference orderID="PO-MIX-1"><DocumentReference payloadID="po-mix"/></OrderReference></InvoiceDetailOrderInfo>
        <InvoiceDetailItem invoiceLineNumber="1" quantity="1">
          <UnitOfMeasure>EA</UnitOfMeasure>
          <UnitPrice><Money currency="EUR">110.00</Money></UnitPrice>
          <InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>SKU-1</SupplierPartID></ItemID><Description xml:lang="en">Widget</Description></InvoiceDetailItemReference>
          <SubtotalAmount><Money currency="EUR">110.00</Money></SubtotalAmount>
          <Tax>
            <Money currency="EUR">12.00</Money>
            <Description xml:lang="en">Mixed Tax</Description>
            <TaxDetail category="vat" percentageRate="10" isIncludedInPrice="yes"><TaxableAmount><Money currency="EUR">100.00</Money></TaxableAmount><TaxAmount><Money currency="EUR">10.00</Money></TaxAmount></TaxDetail>
            <TaxDetail category="sales" percentageRate="2" isIncludedInPrice="no"><TaxableAmount><Money currency="EUR">100.00</Money></TaxableAmount><TaxAmount><Money currency="EUR">2.00</Money></TaxAmount></TaxDetail>
          </Tax>
          <GrossAmount><Money currency="EUR">112.00</Money></GrossAmount>
          <NetAmount><Money currency="EUR">112.00</Money></NetAmount>
        </InvoiceDetailItem>
      </InvoiceDetailOrder>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="EUR">110.00</Money></SubtotalAmount>
        <Tax>
          <Money currency="EUR">12.00</Money>
          <Description xml:lang="en">Mixed Tax</Description>
          <TaxDetail category="vat" percentageRate="10" isIncludedInPrice="yes"><TaxableAmount><Money currency="EUR">100.00</Money></TaxableAmount><TaxAmount><Money currency="EUR">10.00</Money></TaxAmount></TaxDetail>
          <TaxDetail category="sales" percentageRate="2" isIncludedInPrice="no"><TaxableAmount><Money currency="EUR">100.00</Money></TaxableAmount><TaxAmount><Money currency="EUR">2.00</Money></TaxAmount></TaxDetail>
        </Tax>
        <GrossAmount><Money currency="EUR">112.00</Money></GrossAmount>
        <NetAmount><Money currency="EUR">112.00</Money></NetAmount>
        <DueAmount><Money currency="EUR">112.00</Money></DueAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`

	doc1, err := Parse([]byte(mixedXML), ParseOptions{})
	if err != nil {
		t.Fatalf("Parse mixed tax failed: %v", err)
	}
	if doc1.Invoice == nil || !doc1.Invoice.Summary.Reconciled || len(doc1.Diagnostics) != 0 {
		t.Fatalf("expected mixed inclusive/exclusive tax to reconcile cleanly, reconciled=%v diags=%+v", doc1.Invoice != nil && doc1.Invoice.Summary.Reconciled, doc1.Diagnostics)
	}

	// Case 2: isTaxInLine="yes" with line-level isIncludedInPrice="yes" and NO Summary.Tax.
	inlineXML := `<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="tax-inline-1" timestamp="2026-12-24T12:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>AN01000000001</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>AN01000000002</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>AN01000000001</Identity><SharedSecret>sec</SharedSecret></Credential></Sender>
  </Header>
  <Request>
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-INLINE-1" purpose="standard" operation="new" invoiceDate="2026-12-24T12:00:00Z">
        <InvoiceDetailHeaderIndicator/>
        <InvoiceDetailLineIndicator isTaxInLine="yes"/>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailOrder>
        <InvoiceDetailOrderInfo><OrderReference orderID="PO-INL-1"><DocumentReference payloadID="po-inl"/></OrderReference></InvoiceDetailOrderInfo>
        <InvoiceDetailItem invoiceLineNumber="1" quantity="1">
          <UnitOfMeasure>EA</UnitOfMeasure>
          <UnitPrice><Money currency="EUR">110.00</Money></UnitPrice>
          <InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>SKU-2</SupplierPartID></ItemID><Description xml:lang="en">Widget</Description></InvoiceDetailItemReference>
          <SubtotalAmount><Money currency="EUR">110.00</Money></SubtotalAmount>
          <Tax>
            <Money currency="EUR">10.00</Money>
            <Description xml:lang="en">VAT Included</Description>
            <TaxDetail category="vat" percentageRate="10" isIncludedInPrice="yes"><TaxableAmount><Money currency="EUR">100.00</Money></TaxableAmount><TaxAmount><Money currency="EUR">10.00</Money></TaxAmount></TaxDetail>
          </Tax>
          <GrossAmount><Money currency="EUR">110.00</Money></GrossAmount>
          <NetAmount><Money currency="EUR">110.00</Money></NetAmount>
        </InvoiceDetailItem>
      </InvoiceDetailOrder>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="EUR">110.00</Money></SubtotalAmount>
        <GrossAmount><Money currency="EUR">110.00</Money></GrossAmount>
        <NetAmount><Money currency="EUR">110.00</Money></NetAmount>
        <DueAmount><Money currency="EUR">110.00</Money></DueAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`

	doc2, err := Parse([]byte(inlineXML), ParseOptions{})
	if err != nil {
		t.Fatalf("Parse inline included tax failed: %v", err)
	}
	if doc2.Invoice == nil || !doc2.Invoice.Summary.Reconciled || len(doc2.Diagnostics) != 0 {
		t.Fatalf("expected inline included tax without Summary.Tax to reconcile cleanly, reconciled=%v diags=%+v", doc2.Invoice != nil && doc2.Invoice.Summary.Reconciled, doc2.Diagnostics)
	}
}
