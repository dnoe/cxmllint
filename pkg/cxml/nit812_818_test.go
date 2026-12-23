package cxml_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/dnoe/cxmllint/pkg/cxml"
)

func TestNIT812_DuplicateSingletonElementsRejected(t *testing.T) {
	cases := []struct {
		name string
		xml  string
	}{
		{
			name: "duplicate_Request",
			xml:  `<cXML payloadID="p1" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><To><Credential domain="D"><Identity>B</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender></Header><Request><ProfileRequest/></Request><Request><ProfileRequest/></Request></cXML>`,
		},
		{
			name: "Request_plus_Message",
			xml:  `<cXML payloadID="p1" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><To><Credential domain="D"><Identity>B</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender></Header><Request><ProfileRequest/></Request><Message><PunchOutOrderMessage><BuyerCookie>C</BuyerCookie><PunchOutOrderMessageHeader><Total><Money currency="USD">0.00</Money></Total></PunchOutOrderMessageHeader></PunchOutOrderMessage></Message></cXML>`,
		},
		{
			name: "Header_plus_Response",
			xml:  `<cXML payloadID="p1" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><To><Credential domain="D"><Identity>B</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender></Header><Response><Status code="200" text="OK"/></Response></cXML>`,
		},
		{
			name: "duplicate_From",
			xml:  `<cXML payloadID="p1" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><From><Credential domain="D"><Identity>B</Identity></Credential></From><To><Credential domain="D"><Identity>C</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender></Header><Request><ProfileRequest/></Request></cXML>`,
		},
		{
			name: "duplicate_To",
			xml:  `<cXML payloadID="p1" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><To><Credential domain="D"><Identity>B</Identity></Credential></To><To><Credential domain="D"><Identity>C</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender></Header><Request><ProfileRequest/></Request></cXML>`,
		},
		{
			name: "duplicate_Identity_in_Credential",
			xml:  `<cXML payloadID="p1" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity><Identity>B</Identity></Credential></From><To><Credential domain="D"><Identity>C</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender></Header><Request><ProfileRequest/></Request></cXML>`,
		},
		{
			name: "SharedSecret_and_CredentialMac_in_Credential",
			xml:  `<cXML payloadID="p1" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><To><Credential domain="D"><Identity>C</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity><SharedSecret>sec</SharedSecret><CredentialMac type="auth">mac</CredentialMac></Credential></Sender></Header><Request><ProfileRequest/></Request></cXML>`,
		},
		{
			name: "duplicate_OrderRequestHeader",
			xml:  `<cXML payloadID="p1" timestamp="2026-12-10T01:00:00Z"><Request><OrderRequest><OrderRequestHeader orderID="PO1" orderDate="2026-12-10"><Total><Money currency="USD">10.00</Money></Total></OrderRequestHeader><OrderRequestHeader orderID="PO2" orderDate="2026-12-10"><Total><Money currency="USD">10.00</Money></Total></OrderRequestHeader></OrderRequest></Request></cXML>`,
		},
		{
			name: "duplicate_Total_in_OrderRequestHeader",
			xml:  `<cXML payloadID="p1" timestamp="2026-12-10T01:00:00Z"><Request><OrderRequest><OrderRequestHeader orderID="PO1" orderDate="2026-12-10"><Total><Money currency="USD">10.00</Money></Total><Total><Money currency="USD">20.00</Money></Total></OrderRequestHeader></OrderRequest></Request></cXML>`,
		},
		{
			name: "duplicate_InvoiceDetailSummary",
			xml:  `<cXML payloadID="p1" timestamp="2026-12-10T01:00:00Z"><Request><InvoiceDetailRequest><InvoiceDetailRequestHeader invoiceID="I1" invoiceDate="2026-12-10"><InvoiceDetailHeaderIndicator/><InvoiceDetailLineIndicator/></InvoiceDetailRequestHeader><InvoiceDetailOrder><InvoiceDetailOrderInfo><OrderReference orderID="P1"/></InvoiceDetailOrderInfo><InvoiceDetailItem invoiceLineNumber="1" quantity="1"><UnitOfMeasure>EA</UnitOfMeasure><UnitPrice><Money currency="USD">10.00</Money></UnitPrice><InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>S1</SupplierPartID></ItemID><Description>D</Description></InvoiceDetailItemReference><SubtotalAmount><Money currency="USD">10.00</Money></SubtotalAmount></InvoiceDetailItem></InvoiceDetailOrder><InvoiceDetailSummary><SubtotalAmount><Money currency="USD">10.00</Money></SubtotalAmount><NetAmount><Money currency="USD">10.00</Money></NetAmount></InvoiceDetailSummary><InvoiceDetailSummary><SubtotalAmount><Money currency="USD">10.00</Money></SubtotalAmount><NetAmount><Money currency="USD">10.00</Money></NetAmount></InvoiceDetailSummary></InvoiceDetailRequest></Request></cXML>`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := cxml.Parse([]byte(tc.xml), cxml.ParseOptions{})
			if !errors.Is(err, cxml.ErrMalformedXML) {
				t.Fatalf("expected ErrMalformedXML for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestNIT818_CurrenciesCompositeLineTaxAuditsAndRoundTrips(t *testing.T) {
	// 1. Sub-element currency mismatches emit ERR_CURRENCY_MISMATCH
	ordMismatch := `<cXML payloadID="o1" timestamp="2026-12-10T01:00:00Z"><Request><OrderRequest><OrderRequestHeader orderID="PO1" orderDate="2026-12-10"><Total><Money currency="USD">110.00</Money></Total><Shipping><Money currency="JPY">100</Money></Shipping><Tax><Money currency="EUR">10.00</Money></Tax></OrderRequestHeader><ItemOut quantity="1" lineNumber="1"><ItemID><SupplierPartID>P1</SupplierPartID></ItemID><ItemDetail><UnitPrice><Money currency="USD">100.00</Money></UnitPrice><Description>W</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail></ItemOut></OrderRequest></Request></cXML>`
	dOrd, err := cxml.Parse([]byte(ordMismatch), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagCode(dOrd.Diagnostics, "ERR_CURRENCY_MISMATCH") {
		t.Fatalf("expected ERR_CURRENCY_MISMATCH on OrderRequestHeader Shipping/Tax, got %+v", dOrd.Diagnostics)
	}

	invMismatch := `<cXML payloadID="i1" timestamp="2026-12-10T01:00:00Z"><Request><InvoiceDetailRequest><InvoiceDetailRequestHeader invoiceID="INV1" invoiceDate="2026-12-10"><InvoiceDetailHeaderIndicator/><InvoiceDetailLineIndicator isTaxInLine="yes" isShippingInLine="yes"/></InvoiceDetailRequestHeader><InvoiceDetailOrder><InvoiceDetailOrderInfo><OrderReference orderID="P1"/></InvoiceDetailOrderInfo><InvoiceDetailItem invoiceLineNumber="1" quantity="1"><UnitOfMeasure>EA</UnitOfMeasure><UnitPrice><Money currency="USD">100.00</Money></UnitPrice><InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>P1</SupplierPartID></ItemID><Description>W</Description></InvoiceDetailItemReference><SubtotalAmount><Money currency="EUR">100.00</Money></SubtotalAmount><Tax><Money currency="JPY">500</Money></Tax><InvoiceDetailLineShipping><Money currency="GBP">5.00</Money></InvoiceDetailLineShipping><GrossAmount><Money currency="CAD">105.00</Money></GrossAmount><NetAmount><Money currency="AUD">105.00</Money></NetAmount></InvoiceDetailItem></InvoiceDetailOrder><InvoiceDetailSummary><SubtotalAmount><Money currency="USD">100.00</Money></SubtotalAmount><Tax><Money currency="EUR">5.00</Money></Tax><ShippingAmount><Money currency="JPY">500</Money></ShippingAmount><NetAmount><Money currency="GBP">105.00</Money></NetAmount></InvoiceDetailSummary></InvoiceDetailRequest></Request></cXML>`
	dInv, err := cxml.Parse([]byte(invMismatch), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagCode(dInv.Diagnostics, "ERR_CURRENCY_MISMATCH") {
		t.Fatalf("expected ERR_CURRENCY_MISMATCH on InvoiceDetailItem/Summary sub-elements, got %+v", dInv.Diagnostics)
	}

	// 2. OrderRequest composite bundle + line-level shipping/tax + zero quantity check
	compOrd := `<cXML payloadID="o2" timestamp="2026-12-10T01:00:00Z"><Request><OrderRequest><OrderRequestHeader orderID="PO2" orderDate="2026-12-10"><Total><Money currency="USD">115.00</Money></Total></OrderRequestHeader><ItemOut quantity="1" lineNumber="1" itemType="composite"><ItemID><SupplierPartID>B1</SupplierPartID></ItemID><ItemDetail><UnitPrice><Money currency="USD">100.00</Money></UnitPrice><Description>Bundle</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail></ItemOut><ItemOut quantity="1" lineNumber="2" parentLineNumber="1"><ItemID><SupplierPartID>C1</SupplierPartID></ItemID><ItemDetail><UnitPrice><Money currency="USD">60.00</Money></UnitPrice><Description>Child1</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail><Shipping><Money currency="USD">10.00</Money></Shipping></ItemOut><ItemOut quantity="1" lineNumber="3" parentLineNumber="1"><ItemID><SupplierPartID>C2</SupplierPartID></ItemID><ItemDetail><UnitPrice><Money currency="USD">40.00</Money></UnitPrice><Description>Child2</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail><Tax><Money currency="USD">5.00</Money></Tax></ItemOut></OrderRequest></Request></cXML>`
	dComp, err := cxml.Parse([]byte(compOrd), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !dComp.Order.Reconciled || dComp.Order.ComputedSubMin != 10000 || dComp.Order.ComputedTotalMin != 10000 {
		t.Fatalf("composite OrderRequest failed: %+v diags=%+v", dComp.Order, dComp.Diagnostics)
	}
	zeroQtyOrd := strings.Replace(compOrd, `quantity="1" lineNumber="2"`, `quantity="0" lineNumber="2"`, 1)
	dZero, err := cxml.Parse([]byte(zeroQtyOrd), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagCode(dZero.Diagnostics, "ERR_NEGATIVE_QUANTITY") {
		t.Fatalf("expected ERR_NEGATIVE_QUANTITY on zero-quantity OrderRequest ItemOut, got %+v", dZero.Diagnostics)
	}

	// 3. ConfirmationRequest & ShipNoticeRequest audits
	badConf := `<cXML payloadID="c1" timestamp="2026-12-10T01:00:00Z"><Request><ConfirmationRequest><ConfirmationHeader confirmID="" noticeDate="" type=""/><OrderReference orderID="PO1"/><ConfirmationItem quantity="5" lineNumber="1"><UnitOfMeasure>EA</UnitOfMeasure></ConfirmationItem><ConfirmationItem quantity="5" lineNumber="2"><UnitOfMeasure>EA</UnitOfMeasure><ConfirmationStatus type="accept" quantity="3"><UnitOfMeasure>EA</UnitOfMeasure></ConfirmationStatus></ConfirmationItem></ConfirmationRequest></Request></cXML>`
	dConf, err := cxml.Parse([]byte(badConf), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ERR_MISSING_CONFIRMATION_TYPE", "ERR_MISSING_NOTICE_DATE", "ERR_MISSING_CONFIRMATION_STATUS", "ERR_CONFIRMATION_QTY_MISMATCH"} {
		if !hasDiagCode(dConf.Diagnostics, want) {
			t.Fatalf("expected %s on invalid ConfirmationRequest, got %+v", want, dConf.Diagnostics)
		}
	}

	badASN := `<cXML payloadID="a1" timestamp="2026-12-10T01:00:00Z"><Request><ShipNoticeRequest><ShipNoticeHeader shipmentID="" noticeDate="2026-12-10"/><ShipNoticePortion><OrderReference orderID="PO1"/><ShipNoticeItem lineNumber="1" quantity="0"><UnitOfMeasure>EA</UnitOfMeasure></ShipNoticeItem></ShipNoticePortion></ShipNoticeRequest></Request></cXML>`
	dASN, err := cxml.Parse([]byte(badASN), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ERR_MISSING_SHIPMENT_ID", "ERR_NEGATIVE_QUANTITY"} {
		if !hasDiagCode(dASN.Diagnostics, want) {
			t.Fatalf("expected %s on invalid ShipNoticeRequest, got %+v", want, dASN.Diagnostics)
		}
	}

	// 4. Round-trip preserves ShipNotice PayloadRef, StatusUpdate InvoiceStatus/PaymentStatus, Address/Contact Phone
	asnRT := `<cXML payloadID="asn-rt" timestamp="2026-12-10T01:00:00Z"><Header><From><Credential domain="D"><Identity>A</Identity></Credential></From><To><Credential domain="D"><Identity>B</Identity></Credential></To><Sender><Credential domain="D"><Identity>A</Identity></Credential></Sender></Header><Request><ShipNoticeRequest><ShipNoticeHeader shipmentID="ASN-1" noticeDate="2026-12-10"/><ShipNoticePortion><OrderReference orderID="PO-1"><DocumentReference payloadID="po-payload-99"/></OrderReference><ShipNoticeItem lineNumber="1" quantity="2"><UnitOfMeasure>EA</UnitOfMeasure></ShipNoticeItem></ShipNoticePortion></ShipNoticeRequest></Request></cXML>`
	docASN, err := cxml.Parse([]byte(asnRT), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if docASN.ShipNotice.PayloadRef != "po-payload-99" {
		t.Fatalf("expected PayloadRef preserved, got %q", docASN.ShipNotice.PayloadRef)
	}
	marshaledASN, err := cxml.Marshal(docASN)
	if err != nil {
		t.Fatal(err)
	}
	docASN2, err := cxml.Parse(marshaledASN, cxml.ParseOptions{})
	if err != nil || docASN2.ShipNotice.PayloadRef != "po-payload-99" {
		t.Fatalf("ASN PayloadRef round-trip failed: err=%v ref=%q", err, docASN2.ShipNotice.PayloadRef)
	}

	suDoc := &cxml.Document{
		PayloadID: "su-1", Timestamp: "2026-12-10T01:00:00Z", DocType: cxml.DocStatusUpdateRequest,
		StatusUpdate: &cxml.StatusUpdate{
			DocumentPayloadID: "inv-1", Code: 200, Text: "OK",
			InvoiceStatusType: "paid", PaymentStatusType: "settled",
		},
	}
	suXML, err := cxml.Marshal(suDoc)
	if err != nil {
		t.Fatal(err)
	}
	suRT, err := cxml.Parse(suXML, cxml.ParseOptions{})
	if err != nil || suRT.StatusUpdate.InvoiceStatusType != "paid" || suRT.StatusUpdate.PaymentStatusType != "settled" {
		t.Fatalf("StatusUpdate round-trip failed: err=%v su=%+v", err, suRT.StatusUpdate)
	}

	ordPhone := &cxml.Document{
		PayloadID: "op-1", Timestamp: "2026-12-10T01:00:00Z", DocType: cxml.DocOrderRequest,
		Order: &cxml.Order{
			OrderID: "PO-PH", OrderDate: "2026-12-10", Currency: "USD", HasReportedTotal: true, ReportedTotalMin: 1000,
			ShipTo:   &cxml.Address{Name: "WH", Country: "US", Phone: "+1-415-555-1212"},
			Contacts: []cxml.Contact{{Role: "buyer", Name: "Jane", Phone: "+1-212-555-0100"}},
			Items: []cxml.OrderItem{{
				LineNumber: 1, QuantityE4: 10000, UnitPriceE4: 100000, UnitOfMeasure: "EA",
				SupplierPartID: "P1", Description: "D", Currency: "USD",
			}},
		},
	}
	ordPhoneXML, err := cxml.Marshal(ordPhone)
	if err != nil {
		t.Fatal(err)
	}
	ordPhoneRT, err := cxml.Parse(ordPhoneXML, cxml.ParseOptions{})
	if err != nil || ordPhoneRT.Order.ShipTo.Phone != "+1-415-555-1212" || ordPhoneRT.Order.Contacts[0].Phone != "+1-212-555-0100" {
		t.Fatalf("Phone round-trip failed: err=%v shipTo=%+v contacts=%+v", err, ordPhoneRT.Order.ShipTo, ordPhoneRT.Order.Contacts)
	}
}

func TestNIT815_816_817_UnitPriceE8LineIndicatorsAndCreditMemo(t *testing.T) {
	// NIT-815: UnitPriceE8 serialized as unit_price_e8
	it := cxml.OrderItem{UnitPriceE8: 125000, UnitPriceE4: 12, UnitPrice: "0.00125"}
	b, err := json.Marshal(it)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"unit_price_e8":125000`) {
		t.Fatalf("expected unit_price_e8 in JSON, got %s", b)
	}

	// NIT-816: false is*InLine ignores line charges in summary; true is*InLine rolls up and reconciles
	headerOnlyTaxInv := `<cXML payloadID="ih1" timestamp="2026-12-10T01:00:00Z"><Request><InvoiceDetailRequest><InvoiceDetailRequestHeader invoiceID="IH1" invoiceDate="2026-12-10"><InvoiceDetailHeaderIndicator/><InvoiceDetailLineIndicator/></InvoiceDetailRequestHeader><InvoiceDetailOrder><InvoiceDetailOrderInfo><OrderReference orderID="P1"/></InvoiceDetailOrderInfo><InvoiceDetailItem invoiceLineNumber="1" quantity="1"><UnitOfMeasure>EA</UnitOfMeasure><UnitPrice><Money currency="USD">100.00</Money></UnitPrice><InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>S1</SupplierPartID></ItemID><Description>D</Description></InvoiceDetailItemReference><SubtotalAmount><Money currency="USD">100.00</Money></SubtotalAmount><Tax><Money currency="USD">0.00</Money></Tax><InvoiceDetailLineShipping><Money currency="USD">9.00</Money></InvoiceDetailLineShipping></InvoiceDetailItem></InvoiceDetailOrder><InvoiceDetailSummary><SubtotalAmount><Money currency="USD">100.00</Money></SubtotalAmount><Tax><Money currency="USD">8.00</Money></Tax><NetAmount><Money currency="USD">108.00</Money></NetAmount></InvoiceDetailSummary></InvoiceDetailRequest></Request></cXML>`
	dHeaderTax, err := cxml.Parse([]byte(headerOnlyTaxInv), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !dHeaderTax.Invoice.Summary.Reconciled || hasDiagCode(dHeaderTax.Diagnostics, "ERR_SUMMARY_TAX_MISMATCH") {
		t.Fatalf("header-tax invoice with $0 line tax and isShippingInLine=false should reconcile cleanly, got %+v diags=%+v", dHeaderTax.Invoice.Summary, dHeaderTax.Diagnostics)
	}

	// TaxDetail mismatch in pkg/cxml/audit.go
	badTaxDetail := `<cXML payloadID="td1" timestamp="2026-12-10T01:00:00Z"><Request><InvoiceDetailRequest><InvoiceDetailRequestHeader invoiceID="TD1" invoiceDate="2026-12-10"><InvoiceDetailHeaderIndicator/><InvoiceDetailLineIndicator isTaxInLine="yes"/></InvoiceDetailRequestHeader><InvoiceDetailOrder><InvoiceDetailOrderInfo><OrderReference orderID="P1"/></InvoiceDetailOrderInfo><InvoiceDetailItem invoiceLineNumber="1" quantity="1"><UnitOfMeasure>EA</UnitOfMeasure><UnitPrice><Money currency="USD">100.00</Money></UnitPrice><InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>S1</SupplierPartID></ItemID><Description>D</Description></InvoiceDetailItemReference><SubtotalAmount><Money currency="USD">100.00</Money></SubtotalAmount><Tax><Money currency="USD">8.00</Money><TaxDetail category="sales"><TaxAmount><Money currency="USD">5.00</Money></TaxAmount></TaxDetail></Tax></InvoiceDetailItem></InvoiceDetailOrder><InvoiceDetailSummary><SubtotalAmount><Money currency="USD">100.00</Money></SubtotalAmount><Tax><Money currency="USD">8.00</Money></Tax><NetAmount><Money currency="USD">108.00</Money></NetAmount></InvoiceDetailSummary></InvoiceDetailRequest></Request></cXML>`
	dTD, err := cxml.Parse([]byte(badTaxDetail), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagCode(dTD.Diagnostics, "ERR_LINE_TAX_MISMATCH") {
		t.Fatalf("expected ERR_LINE_TAX_MISMATCH in pkg/cxml Audit, got %+v", dTD.Diagnostics)
	}

	// NIT-817: AllowPositiveCreditMemo allows positive Coupa credit memos, default rejects
	posCredit := `<cXML payloadID="cm1" timestamp="2026-12-10T01:00:00Z"><Request><InvoiceDetailRequest><InvoiceDetailRequestHeader invoiceID="CM1" purpose="creditMemo" invoiceDate="2026-12-10"><InvoiceDetailHeaderIndicator/><InvoiceDetailLineIndicator/></InvoiceDetailRequestHeader><InvoiceDetailOrder><InvoiceDetailOrderInfo><OrderReference orderID="P1"/></InvoiceDetailOrderInfo><InvoiceDetailItem invoiceLineNumber="1" quantity="1"><UnitOfMeasure>EA</UnitOfMeasure><UnitPrice><Money currency="USD">50.00</Money></UnitPrice><InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>S1</SupplierPartID></ItemID><Description>D</Description></InvoiceDetailItemReference><SubtotalAmount><Money currency="USD">50.00</Money></SubtotalAmount></InvoiceDetailItem></InvoiceDetailOrder><InvoiceDetailSummary><SubtotalAmount><Money currency="USD">50.00</Money></SubtotalAmount><Tax><Money currency="USD">0.00</Money></Tax><NetAmount><Money currency="USD">50.00</Money></NetAmount></InvoiceDetailSummary></InvoiceDetailRequest></Request></cXML>`
	dStd, err := cxml.Parse([]byte(posCredit), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagCode(dStd.Diagnostics, "ERR_CREDIT_MEMO_POSITIVE_SUBTOTAL") {
		t.Fatalf("expected ERR_CREDIT_MEMO_POSITIVE_SUBTOTAL by default, got %+v", dStd.Diagnostics)
	}
	dCoupa, err := cxml.Parse([]byte(posCredit), cxml.ParseOptions{AllowPositiveCreditMemo: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagCode(dCoupa.Diagnostics, "ERR_CREDIT_MEMO_POSITIVE_SUBTOTAL") {
		t.Fatalf("expected positive credit memo allowed when AllowPositiveCreditMemo=true, got %+v", dCoupa.Diagnostics)
	}
}
