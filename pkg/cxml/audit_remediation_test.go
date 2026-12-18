package cxml_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"mime/multipart"
	"strings"
	"testing"

	"github.com/dnoe/cxmllint/pkg/cxml"
)

func TestSecurityMultiRootAndDuplicateHeaderSenderRejected(t *testing.T) {
	cases := []struct {
		name string
		xml  string
	}{
		{
			name: "double_root",
			xml:  `<cXML payloadID="1" timestamp="2026-12-10T01:00:00Z"><Request><ProfileRequest/></Request></cXML><cXML payloadID="2" timestamp="2026-12-10T01:00:00Z"><Request><ProfileRequest/></Request></cXML>`,
		},
		{
			name: "trailing_text",
			xml:  `<cXML payloadID="1" timestamp="2026-12-10T01:00:00Z"><Request><ProfileRequest/></Request></cXML>trailing`,
		},
		{
			name: "duplicate_header",
			xml:  `<cXML payloadID="1" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><To><Credential domain="D"><Identity>B</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender></Header><Header><Sender><Credential domain="D"><Identity>EVIL</Identity></Credential></Sender></Header><Request><ProfileRequest/></Request></cXML>`,
		},
		{
			name: "duplicate_sender",
			xml:  `<cXML payloadID="1" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><To><Credential domain="D"><Identity>B</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender><Sender><Credential domain="D"><Identity>EVIL</Identity></Credential></Sender></Header><Request><ProfileRequest/></Request></cXML>`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := cxml.Parse([]byte(tc.xml), cxml.ParseOptions{})
			if !errors.Is(err, cxml.ErrMalformedXML) {
				t.Fatalf("expected ErrMalformedXML, got %v", err)
			}
		})
	}
}

func TestHTTPMultipartBase64DecodedBeforeHash(t *testing.T) {
	rawPDF := []byte("%PDF-1.4\nhello decoded binary\n")
	sum := sha256.Sum256(rawPDF)
	wantHash := hex.EncodeToString(sum[:])

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	p1, _ := mw.CreatePart(map[string][]string{
		"Content-Type": {"text/xml; charset=utf-8"},
		"Content-ID":   {"<root@cxml>"},
	})
	_, _ = p1.Write([]byte(`<cXML payloadID="p1" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><To><Credential domain="D"><Identity>B</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender></Header><Request><ProfileRequest/></Request></cXML>`))

	p2, _ := mw.CreatePart(map[string][]string{
		"Content-Type":              {"application/pdf"},
		"Content-Transfer-Encoding": {"base64"},
		"Content-Disposition":       {`attachment; filename="inv.pdf"`},
	})
	_, _ = p2.Write([]byte(base64.StdEncoding.EncodeToString(rawPDF)))
	_ = mw.Close()

	ct := `multipart/related; boundary="` + mw.Boundary() + `"; type="text/xml"; start="<root@cxml>"`
	doc, err := cxml.ParseEnvelope(ct, buf.Bytes(), cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("ParseEnvelope: %v", err)
	}
	if len(doc.Attachments) != 1 || doc.Attachments[0].SHA256 != wantHash || doc.Attachments[0].SizeBytes != int64(len(rawPDF)) {
		t.Fatalf("attachment=%+v, want sha=%s size=%d", doc.Attachments, wantHash, len(rawPDF))
	}
}

func TestPriceBasisQuantityEightDecimalAndIdempotentAudit(t *testing.T) {
	raw := `<?xml version="1.0" encoding="ISO-8859-1"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd">
<cXML payloadID="pbq-1" timestamp="2026-12-10T01:00:00Z" xml:lang="de-DE">
  <Header>
    <From><Credential domain="DUNS" type="buyer"><Identity>111</Identity></Credential></From>
    <To><Credential domain="DUNS"><Identity>222</Identity></Credential></To>
    <Sender><Credential domain="DUNS"><Identity>111</Identity></Credential><UserAgent>ERP</UserAgent></Sender>
  </Header>
  <Request deploymentMode="production">
    <OrderRequest>
      <OrderRequestHeader orderID="PO-PBQ-1" orderDate="2026-12-10" type="new" orderType="regular" orderVersion="3">
        <Total><Money currency="USD">12.50</Money></Total>
      </OrderRequestHeader>
      <ItemOut quantity="200" lineNumber="1">
        <ItemID><SupplierPartID>SCREW-100</SupplierPartID></ItemID>
        <ItemDetail>
          <UnitPrice><Money currency="USD">5.00</Money></UnitPrice>
          <Description xml:lang="de">Schrauben für Brücke</Description>
          <UnitOfMeasure>EA</UnitOfMeasure>
          <PriceBasisQuantity quantity="100" conversionFactor="1"><UnitOfMeasure>EA</UnitOfMeasure></PriceBasisQuantity>
        </ItemDetail>
      </ItemOut>
      <ItemOut quantity="2000" lineNumber="2">
        <ItemID><SupplierPartID>RIVET-R8</SupplierPartID></ItemID>
        <ItemDetail>
          <UnitPrice><Money currency="USD">0.00125</Money></UnitPrice>
          <Description xml:lang="en">Micro Rivet</Description>
          <UnitOfMeasure>EA</UnitOfMeasure>
        </ItemDetail>
      </ItemOut>
    </OrderRequest>
  </Request>
</cXML>`
	// Encode German characters as ISO-8859-1 bytes cleanly
	latin1 := make([]byte, 0, len(raw))
	for _, r := range raw {
		latin1 = append(latin1, byte(r))
	}
	doc, err := cxml.Parse(latin1, cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse ISO-8859-1 failed: %v", err)
	}
	for _, d := range doc.Diagnostics {
		if d.Severity == "error" {
			t.Fatalf("unexpected error diag: %+v", d)
		}
	}
	if !doc.Order.Reconciled || doc.Order.ComputedTotalMin != 1250 {
		t.Fatalf("Order reconciled=%v total=%d, want true / 1250", doc.Order.Reconciled, doc.Order.ComputedTotalMin)
	}
	if doc.Order.OrderVersion != "3" || doc.Header.FromCredentials[0].Type != "buyer" {
		t.Fatalf("metadata lost: OrderVersion=%q CredType=%q", doc.Order.OrderVersion, doc.Header.FromCredentials[0].Type)
	}
	if doc.Order.Items[1].UnitPrice != "0.00125" {
		t.Fatalf("UnitPrice=%q, want 0.00125", doc.Order.Items[1].UnitPrice)
	}
	if !strings.Contains(doc.Order.Items[0].Description, "Brücke") {
		t.Fatalf("expected ISO-8859-1 ü decoded cleanly, got %q", doc.Order.Items[0].Description)
	}

	// Re-running Audit must be idempotent.
	doc.Diagnostics = append(doc.Diagnostics, cxml.Diagnostic{Severity: "error", Code: "TEST_CUSTOM", Message: "temp"})
	d1 := cxml.Audit(doc, cxml.AuditOptions{})
	d2 := cxml.Audit(doc, cxml.AuditOptions{})
	if len(d1) != len(d2) {
		t.Fatalf("Audit not idempotent: len %d vs %d", len(d1), len(d2))
	}

	// Round-trip marshal keeps PriceBasisQuantity and 8dp price valid.
	outXML, err := cxml.Marshal(doc)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	rt, err := cxml.Parse(outXML, cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("re-parse: %v", err)
	}
	if !rt.Order.Reconciled || rt.Order.ComputedTotalMin != 1250 {
		t.Fatalf("round-trip order mismatch: reconciled=%v total=%d", rt.Order.Reconciled, rt.Order.ComputedTotalMin)
	}
}

func TestInvoiceLineShippingDiscountServiceAndHeaderOrders(t *testing.T) {
	// 1. Line-level shipping + handling + percentage discount + InvoiceDetailServiceItem + lineLevelCreditMemo + OrderIDInfo/MasterAgreement
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/InvoiceDetail.dtd">
<cXML payloadID="inv-complex" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="D"><Identity>SUPP</Identity></Credential></From>
    <To><Credential domain="D"><Identity>BUYER</Identity></Credential></To>
    <Sender><Credential domain="D"><Identity>SUPP</Identity></Credential><UserAgent>Billing</UserAgent></Sender>
  </Header>
  <Request>
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-SVC-1" purpose="lineLevelCreditMemo" operation="new" invoiceDate="2026-12-10" isInformationOnly="yes">
        <InvoiceDetailHeaderIndicator/>
        <InvoiceDetailLineIndicator isTaxInLine="yes" isShippingInLine="yes"/>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailOrder>
        <InvoiceDetailOrderInfo>
          <OrderIDInfo orderID="PO-INFO-99" orderDate="2026-12-01"/>
          <MasterAgreementReference agreementID="MSA-2026"/>
        </InvoiceDetailOrderInfo>
        <InvoiceDetailServiceItem invoiceLineNumber="1" quantity="-2">
          <UnitOfMeasure>EA</UnitOfMeasure>
          <UnitPrice><Money currency="USD">50.00</Money></UnitPrice>
          <InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>CONSULT</SupplierPartID></ItemID><Description xml:lang="en">Consulting Return</Description></InvoiceDetailItemReference>
          <SubtotalAmount><Money currency="USD">-100.00</Money></SubtotalAmount>
          <Tax><Money currency="USD">-8.00</Money><Description xml:lang="en">Tax</Description></Tax>
          <InvoiceDetailLineShipping><Money currency="USD">-5.00</Money></InvoiceDetailLineShipping>
          <InvoiceDetailLineSpecialHandling><Money currency="USD">-2.00</Money></InvoiceDetailLineSpecialHandling>
          <InvoiceDetailDiscount percentageRate="10"><Money currency="USD">-10.00</Money></InvoiceDetailDiscount>
          <GrossAmount><Money currency="USD">-115.00</Money></GrossAmount>
          <NetAmount><Money currency="USD">-105.00</Money></NetAmount>
        </InvoiceDetailServiceItem>
      </InvoiceDetailOrder>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="USD">-100.00</Money></SubtotalAmount>
        <Tax><Money currency="USD">-8.00</Money><Description xml:lang="en">VAT</Description></Tax>
        <GrossAmount><Money currency="USD">-113.00</Money></GrossAmount>
        <InvoiceDetailDiscount><Money currency="USD">-10.00</Money></InvoiceDetailDiscount>
        <NetAmount><Money currency="USD">-103.00</Money></NetAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`
	doc, err := cxml.Parse([]byte(raw), cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	for _, d := range doc.Diagnostics {
		if d.Severity == "error" {
			t.Fatalf("unexpected error diag: %+v", d)
		}
	}
	if doc.Invoice.OrderID != "PO-INFO-99" || doc.Invoice.AgreementID != "MSA-2026" || !doc.Invoice.IsInformationOnly {
		t.Fatalf("unexpected invoice order/agreement metadata: %+v", doc.Invoice)
	}
	if len(doc.Invoice.Items) != 1 || !doc.Invoice.Items[0].IsServiceItem {
		t.Fatalf("expected 1 service item, got %+v", doc.Invoice.Items)
	}
	outXML, err := cxml.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(outXML), "InvoiceDetail.dtd") {
		t.Fatalf("expected InvoiceDetail.dtd in marshalled XML:\n%s", outXML)
	}
	// Check GrossAmount before InvoiceDetailDiscount in summary
	sXML := string(outXML)
	sumStart := strings.Index(sXML, "<InvoiceDetailSummary>")
	sumPart := sXML[sumStart:]
	if strings.Index(sumPart, "<GrossAmount>") > strings.Index(sumPart, "<InvoiceDetailDiscount>") {
		t.Fatalf("expected <GrossAmount> before <InvoiceDetailDiscount> in summary:\n%s", sumPart)
	}

	// 2. Header-level invoice (<InvoiceDetailHeaderOrder>)
	hdrInv := strings.Replace(raw, `<InvoiceDetailOrder>`, `<InvoiceDetailHeaderOrder>`, 1)
	hdrInv = hdrInv[:strings.Index(hdrInv, `<InvoiceDetailServiceItem`)] + `</InvoiceDetailHeaderOrder><InvoiceDetailSummary><SubtotalAmount><Money currency="USD">100.00</Money></SubtotalAmount><Tax><Money currency="USD">0.00</Money></Tax><NetAmount><Money currency="USD">100.00</Money></NetAmount></InvoiceDetailSummary></InvoiceDetailRequest></Request></cXML>`
	docHdr, err := cxml.Parse([]byte(hdrInv), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !docHdr.Invoice.IsHeaderLevel || !docHdr.Invoice.Summary.Reconciled || docHdr.Invoice.OrderID != "PO-INFO-99" {
		t.Fatalf("header invoice failed: %+v diags=%+v", docHdr.Invoice, docHdr.Diagnostics)
	}
}

func TestUnsupportedPayloadMultiPortionMultiStatusCompositePunchOut(t *testing.T) {
	// Unmodelled CopyRequest and ProductActivityMessage -> DocUnsupported + warning
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{`<cXML payloadID="u1" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><To><Credential domain="D"><Identity>B</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender></Header><Request><CopyRequest><CopyRequestHeader/></CopyRequest></Request></cXML>`, "CopyRequest"},
		{`<cXML payloadID="u2" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><To><Credential domain="D"><Identity>B</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender></Header><Message><ProductActivityMessage/></Message></cXML>`, "ProductActivityMessage"},
	} {
		doc, err := cxml.Parse([]byte(tc.raw), cxml.ParseOptions{})
		if err != nil {
			t.Fatalf("%s unexpected error: %v", tc.want, err)
		}
		if doc.DocType != cxml.DocUnsupported || doc.RawDocType != tc.want {
			t.Fatalf("got DocType=%q RawDocType=%q, want Unsupported/%q", doc.DocType, doc.RawDocType, tc.want)
		}
	}

	// Multi-portion ShipNotice
	asnXML := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/Fulfill.dtd">
<cXML payloadID="asn-multi" timestamp="2026-12-10T01:00:00Z">
  <Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><To><Credential domain="D"><Identity>B</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender></Header>
  <Request>
    <ShipNoticeRequest>
      <ShipNoticeHeader shipmentID="ASN-M" noticeDate="2026-12-10"/>
      <ShipControl><CarrierIdentifier domain="SCAC">FDXE</CarrierIdentifier><ShipmentIdentifier>TRK1</ShipmentIdentifier></ShipControl>
      <ShipNoticePortion><OrderReference orderID="PO-1"/><ShipNoticeItem lineNumber="1" quantity="2"><UnitOfMeasure>EA</UnitOfMeasure></ShipNoticeItem></ShipNoticePortion>
      <ShipNoticePortion><OrderReference orderID="PO-2"/><ShipNoticeItem lineNumber="1" quantity="3"><UnitOfMeasure>EA</UnitOfMeasure></ShipNoticeItem></ShipNoticePortion>
    </ShipNoticeRequest>
  </Request>
</cXML>`
	asn, err := cxml.Parse([]byte(asnXML), cxml.ParseOptions{})
	if err != nil || len(asn.ShipNotice.Portions) != 2 || asn.ShipNotice.Items[0].OrderID != "PO-1" || asn.ShipNotice.Items[1].OrderID != "PO-2" {
		t.Fatalf("multi-portion ASN failed: err=%v sn=%+v", err, asn)
	}

	// Multi-status Confirmation
	confXML := `<cXML payloadID="c1" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><To><Credential domain="D"><Identity>B</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender></Header><Request><ConfirmationRequest><ConfirmationHeader confirmID="CF1" noticeDate="2026-12-10" type="detail" operation="new"/><OrderReference orderID="PO1"/><ConfirmationItem quantity="8" lineNumber="1"><UnitOfMeasure>EA</UnitOfMeasure><ConfirmationStatus type="accept" quantity="5"><UnitOfMeasure>EA</UnitOfMeasure></ConfirmationStatus><ConfirmationStatus type="backordered" quantity="3"><UnitOfMeasure>EA</UnitOfMeasure></ConfirmationStatus></ConfirmationItem></ConfirmationRequest></Request></cXML>`
	conf, err := cxml.Parse([]byte(confXML), cxml.ParseOptions{})
	if err != nil || len(conf.Confirmation.Items[0].Statuses) != 2 {
		t.Fatalf("multi-status Confirmation failed: err=%v conf=%+v", err, conf)
	}

	// Composite PunchOutOrderMessage avoids double-counting parent + child items
	poXML := `<cXML payloadID="po1" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><To><Credential domain="D"><Identity>B</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender></Header><Message><PunchOutOrderMessage><BuyerCookie>C1</BuyerCookie><PunchOutOrderMessageHeader operationAllowed="create"><Total><Money currency="USD">100.00</Money></Total></PunchOutOrderMessageHeader><ItemIn quantity="1" lineNumber="10" itemType="composite"><ItemID><SupplierPartID>BUNDLE</SupplierPartID></ItemID><ItemDetail><UnitPrice><Money currency="USD">100.00</Money></UnitPrice><Description xml:lang="en">Bundle</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail></ItemIn><ItemIn quantity="1" lineNumber="11" parentLineNumber="10"><ItemID><SupplierPartID>PARTA</SupplierPartID></ItemID><ItemDetail><UnitPrice><Money currency="USD">60.00</Money></UnitPrice><Description xml:lang="en">Part A</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail></ItemIn><ItemIn quantity="1" lineNumber="12" parentLineNumber="10"><ItemID><SupplierPartID>PARTB</SupplierPartID></ItemID><ItemDetail><UnitPrice><Money currency="USD">40.00</Money></UnitPrice><Description xml:lang="en">Part B</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail></ItemIn></PunchOutOrderMessage></Message></cXML>`
	poDoc, err := cxml.Parse([]byte(poXML), cxml.ParseOptions{})
	if err != nil || !poDoc.PunchOutOrder.Reconciled || poDoc.PunchOutOrder.ComputedTotalMin != 10000 {
		t.Fatalf("composite PunchOut failed: err=%v po=%+v", err, poDoc)
	}
	if poDoc.PunchOutOrder.Items[0].LineNumber != 10 {
		t.Fatalf("expected ItemIn@lineNumber=10 preserved, got %d", poDoc.PunchOutOrder.Items[0].LineNumber)
	}

	// CurrencyScale UYI == 0
	if cxml.CurrencyScale("UYI") != 0 {
		t.Fatalf("CurrencyScale(UYI)=%d, want 0", cxml.CurrencyScale("UYI"))
	}

	// PunchOutSetup Marshal order: Contact before SupplierSetup
	setupDoc := &cxml.Document{
		PayloadID: "ps1", Timestamp: "2026-12-10T01:00:00Z", DocType: cxml.DocPunchOutSetupRequest,
		PunchOutSetup: &cxml.PunchOutSetup{
			BuyerCookie:        "CK",
			BrowserFormPostURL: "https://buyer.example/post",
			SupplierSetupURL:   "https://supp.example/setup",
			Contacts:           []cxml.Contact{{Role: "endUser", Name: "Jane", Address: &cxml.Address{Country: "Germany"}}},
		},
	}
	setupOut, err := cxml.Marshal(setupDoc)
	if err != nil {
		t.Fatal(err)
	}
	s := string(setupOut)
	if strings.Index(s, "<Contact") > strings.Index(s, "<SupplierSetup") {
		t.Fatalf("expected <Contact before <SupplierSetup:\n%s", s)
	}
	if strings.Contains(s, `isoCountryCode="Germany"`) {
		t.Fatalf("expected free-text country not stuffed into isoCountryCode:\n%s", s)
	}
}
