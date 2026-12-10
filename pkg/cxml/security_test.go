package cxml_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/dnoe/cxmllint/pkg/cxml"
)

func TestPIHiddenDOCTYPEBypassBlocked(t *testing.T) {
	bypasses := []struct {
		name string
		raw  string
	}{
		{
			name: "PI_comment_opener",
			raw:  `<?x <!--?><!DOCTYPE cXML SYSTEM "http://attacker.example/x.dtd"><!-- --><cXML payloadID="1" timestamp="t"><Request><ProfileRequest/></Request></cXML>`,
		},
		{
			name: "PI_cdata_opener",
			raw:  `<?x <![CDATA[?><!DOCTYPE cXML SYSTEM "http://attacker.example/x.dtd"><!-- ]]> --><cXML payloadID="2" timestamp="t"><Request><ProfileRequest/></Request></cXML>`,
		},
		{
			name: "pre_root_cdata",
			raw:  `<![CDATA[<!DOCTYPE cXML SYSTEM "http://attacker.example/x.dtd">]]><cXML payloadID="3" timestamp="t"><Request><ProfileRequest/></Request></cXML>`,
		},
	}

	for _, tc := range bypasses {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := cxml.InspectProlog([]byte(tc.raw)); !errors.Is(err, cxml.ErrDTDProhibited) {
				t.Fatalf("InspectProlog err = %v, want ErrDTDProhibited", err)
			}
			if _, err := cxml.Parse([]byte(tc.raw), cxml.ParseOptions{}); !errors.Is(err, cxml.ErrDTDProhibited) {
				t.Fatalf("Parse err = %v, want ErrDTDProhibited", err)
			}
		})
	}
}

func TestMoneyOverflow2Pow64TrapRejected(t *testing.T) {
	qE4, err := cxml.ParseDecimalE4("429496729.6")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cxml.MultiplyQtyPriceMinorChecked(qE4, qE4, 2, cxml.RoundingHalfUp); !errors.Is(err, cxml.ErrAmountOverflow) {
		t.Fatalf("MultiplyQtyPriceMinorChecked err = %v, want ErrAmountOverflow", err)
	}

	raw := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/InvoiceDetail.dtd">
<cXML payloadID="ovf-1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>BUYER</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>SUPP</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>BUYER</Identity></Credential></Sender>
  </Header>
  <Request deploymentMode="production">
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-OVF" purpose="standard" operation="new" invoiceDate="2026-12-10">
        <InvoiceDetailHeaderIndicator/>
        <InvoiceDetailLineIndicator isTaxInLine="no" isShippingInLine="no"/>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailOrder>
        <InvoiceDetailOrderInfo><OrderReference orderID="PO-OVF"/></InvoiceDetailOrderInfo>
        <InvoiceDetailItem invoiceLineNumber="1" quantity="429496729.6">
          <UnitOfMeasure>EA</UnitOfMeasure>
          <UnitPrice><Money currency="USD">429496729.6</Money></UnitPrice>
          <InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>OVF</SupplierPartID></ItemID><Description xml:lang="en">Trap</Description></InvoiceDetailItemReference>
          <SubtotalAmount><Money currency="USD">0.00</Money></SubtotalAmount>
        </InvoiceDetailItem>
      </InvoiceDetailOrder>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="USD">0.00</Money></SubtotalAmount>
        <NetAmount><Money currency="USD">0.00</Money></NetAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`

	doc, err := cxml.Parse([]byte(raw), cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse unexpected error: %v", err)
	}
	if doc.Invoice.Summary.Reconciled {
		t.Fatalf("expected Reconciled=false on overflowing invoice")
	}
	var sawOvf bool
	for _, d := range doc.Diagnostics {
		if d.Code == "ERR_AMOUNT_OVERFLOW" && d.Severity == "error" {
			sawOvf = true
		}
	}
	if !sawOvf {
		t.Fatalf("expected ERR_AMOUNT_OVERFLOW diagnostic, got %+v", doc.Diagnostics)
	}
}

func TestTwoLargeLinesSumOverflowRejected(t *testing.T) {
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd">
<cXML payloadID="ovf-sum" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>BUYER</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>SUPP</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>BUYER</Identity></Credential></Sender>
  </Header>
  <Request deploymentMode="production">
    <OrderRequest>
      <OrderRequestHeader orderID="PO-BIG" orderDate="2026-12-10" type="new" orderType="regular">
        <Total><Money currency="USD">0.00</Money></Total>
      </OrderRequestHeader>
      <ItemOut quantity="600" lineNumber="1">
        <ItemID><SupplierPartID>A</SupplierPartID></ItemID>
        <ItemDetail><UnitPrice><Money currency="USD">90000000000000.00</Money></UnitPrice><Description xml:lang="en">A</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail>
      </ItemOut>
      <ItemOut quantity="600" lineNumber="2">
        <ItemID><SupplierPartID>B</SupplierPartID></ItemID>
        <ItemDetail><UnitPrice><Money currency="USD">90000000000000.00</Money></UnitPrice><Description xml:lang="en">B</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail>
      </ItemOut>
    </OrderRequest>
  </Request>
</cXML>`
	doc, err := cxml.Parse([]byte(raw), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if doc.Order.Reconciled {
		t.Fatalf("expected Reconciled=false on overflowing sum")
	}
	var sawOvf bool
	for _, d := range doc.Diagnostics {
		if d.Code == "ERR_AMOUNT_OVERFLOW" {
			sawOvf = true
		}
	}
	if !sawOvf {
		t.Fatalf("expected ERR_AMOUNT_OVERFLOW diagnostic, got %+v", doc.Diagnostics)
	}
}

func TestMultiPOInvoiceRoundTripAndFidelity(t *testing.T) {
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/InvoiceDetail.dtd">
<cXML payloadID="multi-po-1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>BUYER</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>SUPP</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>SUPP</Identity><SharedSecret>secret-never-json</SharedSecret></Credential></Sender>
  </Header>
  <Request deploymentMode="production">
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-MULTI" purpose="standard" operation="new" invoiceDate="2026-12-10">
        <InvoiceDetailHeaderIndicator/>
        <InvoiceDetailLineIndicator isTaxInLine="no" isShippingInLine="no"/>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailOrder>
        <InvoiceDetailOrderInfo><OrderReference orderID="PO-ALPHA"/></InvoiceDetailOrderInfo>
        <InvoiceDetailItem invoiceLineNumber="1" quantity="2">
          <UnitOfMeasure>EA</UnitOfMeasure>
          <UnitPrice><Money currency="CLF">10.0000</Money></UnitPrice>
          <InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>PART-A</SupplierPartID></ItemID><Description xml:lang="en">Alpha</Description></InvoiceDetailItemReference>
          <SubtotalAmount><Money currency="CLF">20.0000</Money></SubtotalAmount>
        </InvoiceDetailItem>
      </InvoiceDetailOrder>
      <InvoiceDetailOrder>
        <InvoiceDetailOrderInfo><OrderReference orderID="PO-BETA"/></InvoiceDetailOrderInfo>
        <InvoiceDetailItem invoiceLineNumber="2" quantity="3">
          <UnitOfMeasure>EA</UnitOfMeasure>
          <UnitPrice><Money currency="CLF">5.0000</Money></UnitPrice>
          <InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>PART-B</SupplierPartID></ItemID><Description xml:lang="en">Beta</Description></InvoiceDetailItemReference>
          <SubtotalAmount><Money currency="CLF">15.0000</Money></SubtotalAmount>
        </InvoiceDetailItem>
      </InvoiceDetailOrder>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="CLF">35.0000</Money></SubtotalAmount>
        <Tax>
          <Money currency="CLF">0.0000</Money>
          <Description xml:lang="en">Tax</Description>
          <TaxDetail category="sales" percentageRate="not-a-rate"><TaxAmount><Money currency="CLF">0.0000</Money></TaxAmount></TaxDetail>
        </Tax>
        <NetAmount><Money currency="CLF">35.0000</Money></NetAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`

	doc, err := cxml.Parse([]byte(raw), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if doc.Invoice.Summary.MinorUnitScale != 4 {
		t.Fatalf("CLF minor_unit_scale = %d, want 4", doc.Invoice.Summary.MinorUnitScale)
	}
	if cxml.CurrencyScale("UYW") != 4 {
		t.Fatalf("UYW scale = %d, want 4", cxml.CurrencyScale("UYW"))
	}
	if len(doc.Invoice.Orders) != 2 || doc.Invoice.Orders[0].OrderID != "PO-ALPHA" || doc.Invoice.Orders[1].OrderID != "PO-BETA" {
		t.Fatalf("Orders = %+v, want PO-ALPHA and PO-BETA", doc.Invoice.Orders)
	}
	var sawBadRate bool
	for _, d := range doc.Diagnostics {
		if d.Code == "ERR_INVALID_DECIMAL" && d.Field == "TaxDetail.percentageRate" {
			sawBadRate = true
		}
	}
	if !sawBadRate {
		t.Fatalf("expected ERR_INVALID_DECIMAL for bad percentageRate, got %+v", doc.Diagnostics)
	}

	// Verify SharedSecret is omitted from JSON serialization of Document!
	jsonBytes, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(jsonBytes, []byte("secret-never-json")) {
		t.Fatalf("json.Marshal(doc) leaked SharedSecret: %s", jsonBytes)
	}

	// Round-trip preserves both InvoiceDetailOrder blocks.
	marshaled, err := cxml.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := cxml.Parse(marshaled, cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rt.Invoice.Orders) != 2 || rt.Invoice.Orders[1].OrderID != "PO-BETA" || rt.Invoice.Orders[1].Items[0].SupplierPartID != "PART-B" {
		t.Fatalf("round-trip Orders = %+v", rt.Invoice.Orders)
	}
}

func TestMarshalPreservesZeroAndBadReportedTotal(t *testing.T) {
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd">
<cXML payloadID="ord-zero" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>B</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>S</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>B</Identity></Credential></Sender>
  </Header>
  <Request deploymentMode="production">
    <OrderRequest>
      <OrderRequestHeader orderID="PO-ZERO" orderDate="2026-12-10" type="new" orderType="regular">
        <Total><Money currency="USD">0.00</Money></Total>
      </OrderRequestHeader>
      <ItemOut quantity="2" lineNumber="1">
        <ItemID><SupplierPartID>SKU-1</SupplierPartID></ItemID>
        <ItemDetail><UnitPrice><Money currency="USD">25.00</Money></UnitPrice><Description xml:lang="en">Item</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail>
      </ItemOut>
    </OrderRequest>
  </Request>
</cXML>`
	doc, err := cxml.Parse([]byte(raw), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if doc.Order.Reconciled {
		t.Fatalf("expected Reconciled=false when reported=0.00 and computed=50.00")
	}
	out, err := cxml.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := cxml.Parse(out, cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rt.Order.Reconciled || rt.Order.ReportedTotalMin != 0 {
		t.Fatalf("Marshal rewrote zero reported total: got reconciled=%v reported=%d", rt.Order.Reconciled, rt.Order.ReportedTotalMin)
	}
}

func TestMIMEHeaderInjectionPrevented(t *testing.T) {
	_, body, err := cxml.MarshalMultipartRelated([]byte(seedOrderXML), []cxml.MultipartPart{
		{
			ContentID:   "att1",
			Filename:    "evil\"\r\nX-Injected: pwned\r\n.pdf",
			ContentType: "application/pdf",
			Body:        []byte("%PDF-1.4\n"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "\nX-Injected") || strings.Contains(string(body), "\rX-Injected") || strings.Contains(string(body), `filename="evil"`) {
		t.Fatalf("MIME header injection succeeded:\n%s", body)
	}
	if _, _, err := cxml.MarshalMultipartRelated([]byte(seedOrderXML), []cxml.MultipartPart{
		{
			ContentID:   "att1",
			Filename:    "ok.pdf",
			ContentType: "application/pdf\r\nX-Evil: 1",
			Body:        []byte("x"),
		},
	}); err == nil {
		t.Fatalf("expected error on CRLF in Content-Type")
	}
}

func TestInspectPrologUTF8ShrinkNoPanic(t *testing.T) {
	// U+0130 ('İ', 2 UTF-8 bytes) and U+212A ('K', 3 UTF-8 bytes) shrink to 1 byte under bytes.ToLower.
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="tr-1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>BUYER</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>SUPP</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>BUYER</Identity></Credential></Sender>
  </Header>
  <Request deploymentMode="production">
    <OrderRequest>
      <OrderRequestHeader orderID="PO-İSTANBUL-K1" orderDate="2026-12-10" type="new" orderType="regular">
        <Total><Money currency="USD">10.00</Money></Total>
      </OrderRequestHeader>
      <ItemOut quantity="1" lineNumber="1">
        <ItemID><SupplierPartID>SKU-1</SupplierPartID></ItemID>
        <ItemDetail><UnitPrice><Money currency="USD">10.00</Money></UnitPrice><Description xml:lang="en">İstanbul Kelvin İİİİİİ</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail>
      </ItemOut>
    </OrderRequest>
  </Request>
</cXML>`
	if _, err := cxml.InspectProlog([]byte(raw)); err != nil {
		t.Fatalf("InspectProlog panicked or failed on UTF-8 shrink chars: %v", err)
	}
	if _, err := cxml.Parse([]byte(raw), cxml.ParseOptions{}); err != nil {
		t.Fatalf("Parse failed on UTF-8 shrink chars: %v", err)
	}

	// Comment/PI containing İ before DOCTYPE must still detect DOCTYPE without offset desync.
	dtdBypass := `<!-- İstanbul K İİİ --><!DOCTYPE cXML SYSTEM "http://attacker.example/evil.dtd"><cXML payloadID="tr-2" timestamp="t"><Request><ProfileRequest/></Request></cXML>`
	if _, err := cxml.InspectProlog([]byte(dtdBypass)); !errors.Is(err, cxml.ErrDTDProhibited) {
		t.Fatalf("expected ErrDTDProhibited after UTF-8 shrink comment, got %v", err)
	}
}

func TestInvalidStatusCodeDiagnostic(t *testing.T) {
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="st-bad" timestamp="2026-12-10T01:00:00Z">
  <Response>
    <Status code="not-a-number" text="Oops"/>
  </Response>
</cXML>`
	doc, err := cxml.Parse([]byte(raw), cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse unexpected err: %v", err)
	}
	var found bool
	for _, d := range doc.Diagnostics {
		if d.Code == "ERR_INVALID_STATUS_CODE" && d.Severity == "error" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected ERR_INVALID_STATUS_CODE diagnostic, got %+v", doc.Diagnostics)
	}
}
