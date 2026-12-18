package cxml_test

import (
	"strings"
	"testing"

	"github.com/dnoe/cxmllint/pkg/cxml"
)

func TestAuditDTDModuleMismatchAndLineIndicatorWarnings(t *testing.T) {
	invWrongDTD := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd">
<cXML payloadID="inv-bad-dtd" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>SUPP</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>BUYER</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>SUPP</Identity></Credential><UserAgent>Test</UserAgent></Sender>
  </Header>
  <Request deploymentMode="production">
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-1" purpose="standard" operation="new" invoiceDate="2026-12-10">
        <InvoiceDetailHeaderIndicator/>
        <InvoiceDetailLineIndicator isTaxInLine="no"/>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailOrder>
        <InvoiceDetailOrderInfo><OrderReference orderID="PO-1"><DocumentReference payloadID="po-1"/></OrderReference></InvoiceDetailOrderInfo>
        <InvoiceDetailItem invoiceLineNumber="1" quantity="1">
          <UnitOfMeasure>EA</UnitOfMeasure>
          <UnitPrice><Money currency="USD">10.00</Money></UnitPrice>
          <InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>S1</SupplierPartID></ItemID><Description xml:lang="en-US">Part</Description></InvoiceDetailItemReference>
          <SubtotalAmount><Money currency="USD">10.00</Money></SubtotalAmount>
        </InvoiceDetailItem>
      </InvoiceDetailOrder>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="USD">10.00</Money></SubtotalAmount>
        <Tax><Money currency="USD">0.00</Money><Description xml:lang="en-US">Tax</Description></Tax>
        <NetAmount><Money currency="USD">10.00</Money></NetAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`

	doc, err := cxml.Parse([]byte(invWrongDTD), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var sawDTD, sawLineInd bool
	for _, d := range doc.Diagnostics {
		if d.Code == "ERR_DTD_DOCTYPE_MISMATCH" && d.Severity == "error" {
			sawDTD = true
		}
		if d.Code == "WARN_DTD_LINE_INDICATOR" && d.Severity == "warning" {
			sawLineInd = true
		}
	}
	if !sawDTD {
		t.Fatalf("expected ERR_DTD_DOCTYPE_MISMATCH, got %+v", doc.Diagnostics)
	}
	if !sawLineInd {
		t.Fatalf("expected WARN_DTD_LINE_INDICATOR, got %+v", doc.Diagnostics)
	}

	marshaled, err := cxml.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(marshaled), "1.2.061/InvoiceDetail.dtd") {
		t.Fatalf("Marshal did not normalize DTDFile to InvoiceDetail.dtd:\n%s", string(marshaled))
	}

	// ConfirmationRequest under cXML.dtd must fail ERR_DTD_DOCTYPE_MISMATCH and marshal as Fulfill.dtd
	confWrongDTD := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd">
<cXML payloadID="conf-bad-dtd" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="DUNS"><Identity>SUPP</Identity></Credential></From>
    <To><Credential domain="DUNS"><Identity>BUYER</Identity></Credential></To>
    <Sender><Credential domain="DUNS"><Identity>SUPP</Identity></Credential><UserAgent>Test</UserAgent></Sender>
  </Header>
  <Request deploymentMode="production">
    <ConfirmationRequest>
      <ConfirmationHeader confirmID="C1" noticeDate="2026-12-10T01:00:00Z" type="accept"/>
      <OrderReference orderID="PO-1"><DocumentReference payloadID="po-1"/></OrderReference>
    </ConfirmationRequest>
  </Request>
</cXML>`
	cDoc, err := cxml.Parse([]byte(confWrongDTD), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sawDTD = false
	for _, d := range cDoc.Diagnostics {
		if d.Code == "ERR_DTD_DOCTYPE_MISMATCH" {
			sawDTD = true
		}
	}
	if !sawDTD {
		t.Fatalf("expected ERR_DTD_DOCTYPE_MISMATCH on ConfirmationRequest with cXML.dtd, got %+v", cDoc.Diagnostics)
	}
	cMarshaled, err := cxml.Marshal(cDoc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cMarshaled), "1.2.061/Fulfill.dtd") {
		t.Fatalf("Marshal did not normalize ConfirmationRequest DTDFile to Fulfill.dtd:\n%s", string(cMarshaled))
	}
}

func TestMarshalAlwaysEmitsUserAgentAndBillTo(t *testing.T) {
	doc := &cxml.Document{
		PayloadID: "ord-min-1",
		Timestamp: "2026-12-10T01:00:00Z",
		DocType:   cxml.DocOrderRequest,
		Header: cxml.Header{
			FromCredentials:   []cxml.Credential{{Domain: "NetworkId", Identity: "BUYER"}},
			ToCredentials:     []cxml.Credential{{Domain: "NetworkId", Identity: "SUPP"}},
			SenderCredentials: []cxml.Credential{{Domain: "NetworkId", Identity: "BUYER"}},
		},
		Order: &cxml.Order{
			OrderID:          "PO-MIN-1",
			OrderDate:        "2026-12-10T01:00:00Z",
			Currency:         "USD",
			HasReportedTotal: true,
			ReportedTotalMin: 1000,
			ComputedTotalMin: 1000,
			Items: []cxml.OrderItem{{
				LineNumber:     1,
				QuantityE4:     10000,
				UnitPriceE4:    100000,
				Currency:       "USD",
				SupplierPartID: "PART-1",
				Description:    "Widget",
				UnitOfMeasure:  "EA",
			}},
		},
	}
	b, err := cxml.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "<UserAgent>") {
		t.Fatalf("expected Marshal to always emit <UserAgent>:\n%s", s)
	}
	if !strings.Contains(s, "<BillTo>") {
		t.Fatalf("expected Marshal to always emit <BillTo> on OrderRequest:\n%s", s)
	}
}
