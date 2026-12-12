package cxml_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/dnoe/cxmllint/pkg/cxml"
)

func TestInspectPrologMixedCasePUBLICModularAndCommentsCDATA(t *testing.T) {
	// 1. Mixed-case xml.cXML.org + PUBLIC DOCTYPE + comments/CDATA mentioning <!ENTITY.
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML PUBLIC "-//cXML//DTD cXML 1.2.061//EN" "http://xml.cXML.org/schemas/cXML/1.2.061/cXML.dtd">
<!-- Documentation note: never use <!ENTITY foo SYSTEM "..."> here -->
<cXML payloadID="pub-1" timestamp="2026-12-10T01:30:00.123-0800">
  <Header>
    <From><Credential domain="NetworkId"><Identity>AN01000001234</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>AN01000009999</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>AN01000001234</Identity><SharedSecret>sec</SharedSecret></Credential></Sender>
  </Header>
  <Request deploymentMode="production">
    <OrderRequest>
      <OrderRequestHeader orderID="PO-PUB-1" orderDate="2026-12-10" type="new">
        <Total><Money currency="USD">10.00</Money></Total>
        <Comments xml:lang="en"><![CDATA[Literal text mentioning <!ENTITY bar> and <!ELEMENT baz> safely]]></Comments>
      </OrderRequestHeader>
      <ItemOut quantity="1" lineNumber="1">
        <ItemID><SupplierPartID>SKU-1</SupplierPartID></ItemID>
        <ItemDetail>
          <UnitPrice><Money currency="USD">10.00</Money></UnitPrice>
          <Description xml:lang="en">Widget</Description>
          <UnitOfMeasure>EA</UnitOfMeasure>
        </ItemDetail>
      </ItemOut>
    </OrderRequest>
  </Request>
</cXML>`
	doc, err := cxml.Parse([]byte(raw), cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("expected mixed-case PUBLIC DOCTYPE with CDATA <!ENTITY> to parse cleanly: %v", err)
	}
	if doc.DTDVersion != "1.2.061" || doc.DTDFile != "cXML.dtd" {
		t.Fatalf("unexpected DTD metadata: version=%q file=%q", doc.DTDVersion, doc.DTDFile)
	}
	for _, d := range doc.Diagnostics {
		if d.Severity == "error" || d.Code == "WARN_INVALID_TIMESTAMP" {
			t.Fatalf("unexpected diagnostic for fractional-second -0800 timestamp: %+v", d)
		}
	}

	// 2. Modular cXML DTD (Quote.dtd) should parse to WARN_UNSUPPORTED_DOC_TYPE instead of ErrDTDProhibited.
	quoteXML := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cXML.org/schemas/cXML/1.2.061/Quote.dtd">
<cXML payloadID="q-1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="DUNS"><Identity>B1</Identity></Credential></From>
    <To><Credential domain="DUNS"><Identity>S1</Identity></Credential></To>
    <Sender><Credential domain="DUNS"><Identity>B1</Identity><SharedSecret>sec</SharedSecret></Credential></Sender>
  </Header>
  <Request><QuoteRequest/></Request>
</cXML>`
	qDoc, err := cxml.Parse([]byte(quoteXML), cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("Quote.dtd should be permitted at DTD layer: %v", err)
	}
	if qDoc.DocType != cxml.DocUnsupported || qDoc.DTDFile != "Quote.dtd" {
		t.Fatalf("unexpected Quote doc metadata: docType=%q dtdFile=%q", qDoc.DocType, qDoc.DTDFile)
	}
	foundWarn := false
	for _, d := range qDoc.Diagnostics {
		if d.Code == "WARN_UNSUPPORTED_DOC_TYPE" {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected WARN_UNSUPPORTED_DOC_TYPE, got %+v", qDoc.Diagnostics)
	}

	// 3. Real <!ENTITY outside comments/CDATA must still fail closed.
	evilXML := `<?xml version="1.0"?><!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd"><!ENTITY xxe "bad"><cXML/>`
	if _, err := cxml.InspectProlog([]byte(evilXML)); err == nil {
		t.Fatal("expected ErrDTDProhibited for literal <!ENTITY")
	}
}

func TestTimestampAndVersionPreservation(t *testing.T) {
	bareDateXML := `<?xml version="1.0" encoding="UTF-8"?>
<cXML version="1.2.050" payloadID="ts-1" timestamp="2026-12-10">
  <Header>
    <From><Credential domain="DUNS"><Identity>1</Identity></Credential></From>
    <To><Credential domain="DUNS"><Identity>2</Identity></Credential></To>
    <Sender><Credential domain="DUNS"><Identity>1</Identity><SharedSecret>s</SharedSecret></Credential></Sender>
  </Header>
  <Request><ProfileRequest/></Request>
</cXML>`
	doc, err := cxml.Parse([]byte(bareDateXML), cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if doc.DTDVersion != "1.2.050" {
		t.Fatalf("DTDVersion=%q, want 1.2.050 preserved from <cXML version=...>", doc.DTDVersion)
	}
	hasTSWarn := false
	for _, d := range doc.Diagnostics {
		if d.Code == "WARN_INVALID_TIMESTAMP" {
			hasTSWarn = true
		}
	}
	if !hasTSWarn {
		t.Fatalf("expected WARN_INVALID_TIMESTAMP for bare date timestamp, got %+v", doc.Diagnostics)
	}
}

func TestDeleteOperationsAndCreditMemoSignChecks(t *testing.T) {
	// 1. OrderRequest type="delete" with zero items & original Total
	delNoItems := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd">
<cXML payloadID="del-1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>B</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>S</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>B</Identity><SharedSecret>s</SharedSecret></Credential></Sender>
  </Header>
  <Request deploymentMode="production">
    <OrderRequest>
      <OrderRequestHeader orderID="PO-DEL-1" orderDate="2026-12-10" type="delete">
        <Total><Money currency="USD">500.00</Money></Total>
      </OrderRequestHeader>
    </OrderRequest>
  </Request>
</cXML>`
	d1, err := cxml.Parse([]byte(delNoItems), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !d1.Order.Reconciled || len(d1.Diagnostics) != 0 {
		t.Fatalf("expected delete PO with 0 items to reconcile cleanly, reconciled=%v diags=%+v", d1.Order.Reconciled, d1.Diagnostics)
	}

	// 2. OrderRequest type="delete" with 0.00 Total & original reference ItemOut
	delZeroTotal := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd">
<cXML payloadID="del-2" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>B</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>S</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>B</Identity><SharedSecret>s</SharedSecret></Credential></Sender>
  </Header>
  <Request deploymentMode="production">
    <OrderRequest>
      <OrderRequestHeader orderID="PO-DEL-2" orderDate="2026-12-10" type="delete">
        <Total><Money currency="USD">0.00</Money></Total>
      </OrderRequestHeader>
      <ItemOut quantity="2" lineNumber="1">
        <ItemID><SupplierPartID>SKU-1</SupplierPartID></ItemID>
        <ItemDetail><UnitPrice><Money currency="USD">50.00</Money></UnitPrice><Description xml:lang="en">X</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail>
      </ItemOut>
    </OrderRequest>
  </Request>
</cXML>`
	d2, err := cxml.Parse([]byte(delZeroTotal), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !d2.Order.Reconciled || len(d2.Diagnostics) != 0 {
		t.Fatalf("expected delete PO with 0.00 total to reconcile cleanly, reconciled=%v diags=%+v", d2.Order.Reconciled, d2.Diagnostics)
	}

	// 3. InvoiceDetailRequest operation="delete" with 0 items
	delInv := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/InvoiceDetail.dtd">
<cXML payloadID="del-inv-1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>S</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>B</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>S</Identity><SharedSecret>s</SharedSecret></Credential></Sender>
  </Header>
  <Request deploymentMode="production">
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-DEL-1" purpose="standard" operation="delete" invoiceDate="2026-12-10T01:00:00Z">
        <InvoiceDetailHeaderIndicator/>
        <InvoiceDetailLineIndicator/>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="USD">100.00</Money></SubtotalAmount>
        <Tax><Money currency="USD">0.00</Money></Tax>
        <NetAmount><Money currency="USD">100.00</Money></NetAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`
	d3, err := cxml.Parse([]byte(delInv), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !d3.Invoice.Summary.Reconciled || len(d3.Diagnostics) != 0 {
		t.Fatalf("expected delete invoice with 0 items to reconcile cleanly, reconciled=%v diags=%+v", d3.Invoice.Summary.Reconciled, d3.Diagnostics)
	}

	// 4. Double-negative credit memo (qty=-2, price=-25.00 => +50.00) must be flagged.
	doubleNeg := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/InvoiceDetail.dtd">
<cXML payloadID="cm-bad" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>S</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>B</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>S</Identity><SharedSecret>s</SharedSecret></Credential></Sender>
  </Header>
  <Request deploymentMode="production">
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="CM-BAD" purpose="creditMemo" operation="new" invoiceDate="2026-12-10T01:00:00Z">
        <InvoiceDetailHeaderIndicator/>
        <InvoiceDetailLineIndicator/>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailOrder>
        <InvoiceDetailOrderInfo><OrderReference orderID="PO-1"/></InvoiceDetailOrderInfo>
        <InvoiceDetailItem invoiceLineNumber="1" quantity="-2">
          <UnitOfMeasure>EA</UnitOfMeasure>
          <UnitPrice><Money currency="USD">-25.00</Money></UnitPrice>
          <InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>A</SupplierPartID></ItemID><Description xml:lang="en">A</Description></InvoiceDetailItemReference>
          <SubtotalAmount><Money currency="USD">50.00</Money></SubtotalAmount>
        </InvoiceDetailItem>
      </InvoiceDetailOrder>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="USD">50.00</Money></SubtotalAmount>
        <Tax><Money currency="USD">0.00</Money></Tax>
        <NetAmount><Money currency="USD">50.00</Money></NetAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`
	d4, err := cxml.Parse([]byte(doubleNeg), cxml.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]bool{}
	for _, d := range d4.Diagnostics {
		codes[d.Code] = true
	}
	if !codes["ERR_DOUBLE_NEGATIVE_CREDIT"] || !codes["ERR_CREDIT_MEMO_POSITIVE_SUBTOTAL"] {
		t.Fatalf("expected ERR_DOUBLE_NEGATIVE_CREDIT and ERR_CREDIT_MEMO_POSITIVE_SUBTOTAL, got %+v", d4.Diagnostics)
	}
}

func TestMarshalPunchOutCXMLBase64AndMIMECIDValidation(t *testing.T) {
	// 1. cXML-base64 form encoding name accepted.
	htmlDoc, fields, err := cxml.MarshalPunchOutFormHTML("https://buyer.example.com/return", "cXML-base64", []byte("<cXML/>"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["cXML-base64"]; !ok {
		t.Fatalf("expected cXML-base64 field, got %+v", fields)
	}
	if !strings.Contains(htmlDoc, `accept-charset="UTF-8"`) || !strings.Contains(htmlDoc, `name="cXML-base64"`) {
		t.Fatalf("unexpected punchout HTML form:\n%s", htmlDoc)
	}

	// 2. MarshalMultipartRelated includes Content-Transfer-Encoding and round-trips encoded attachment.
	invWithCID := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/InvoiceDetail.dtd">
<cXML payloadID="cid-1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>S</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>B</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>S</Identity><SharedSecret>s</SharedSecret></Credential></Sender>
  </Header>
  <Request deploymentMode="production">
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-CID" purpose="standard" operation="new" invoiceDate="2026-12-10T01:00:00Z">
        <InvoiceDetailHeaderIndicator/>
        <InvoiceDetailLineIndicator/>
        <Extrinsic name="InvoicePDF"><URL>cid:invoice%202026.pdf</URL></Extrinsic>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailOrder>
        <InvoiceDetailOrderInfo><OrderReference orderID="PO-1"/></InvoiceDetailOrderInfo>
        <InvoiceDetailItem invoiceLineNumber="1" quantity="1">
          <UnitOfMeasure>EA</UnitOfMeasure>
          <UnitPrice><Money currency="USD">10.00</Money></UnitPrice>
          <InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>A</SupplierPartID></ItemID><Description xml:lang="en">A</Description></InvoiceDetailItemReference>
          <SubtotalAmount><Money currency="USD">10.00</Money></SubtotalAmount>
        </InvoiceDetailItem>
      </InvoiceDetailOrder>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="USD">10.00</Money></SubtotalAmount>
        <Tax><Money currency="USD">0.00</Money></Tax>
        <NetAmount><Money currency="USD">10.00</Money></NetAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`
	ct, body, err := cxml.MarshalMultipartRelated([]byte(invWithCID), []cxml.MultipartPart{{
		ContentID:   "invoice 2026.pdf",
		Filename:    "invoice 2026.pdf",
		ContentType: "application/pdf",
		Body:        []byte("%PDF-1.4\nhello"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, []byte("Content-Transfer-Encoding: base64")) {
		t.Fatalf("expected Content-Transfer-Encoding: base64 header in multipart body")
	}
	doc, err := cxml.ParseEnvelope(ct, body, cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("ParseEnvelope valid cid failed: %v", err)
	}
	for _, d := range doc.Diagnostics {
		if d.Severity == "error" {
			t.Fatalf("unexpected error diagnostic on matching cid: %+v", d)
		}
	}

	// 3. Space-padded base64 attachment & missing cid: detection.
	invMissingCID := strings.ReplaceAll(invWithCID, "cid:invoice%202026.pdf", "cid:missing-doc.pdf")
	b64Spaced := "  " + base64.StdEncoding.EncodeToString([]byte("%PDF-1.4\npayload"))[:12] + "  \r\n  " +
		base64.StdEncoding.EncodeToString([]byte("%PDF-1.4\npayload"))[12:] + "\r\n"
	rawMultipart := "--bnd123\r\n" +
		"Content-Type: text/xml; charset=utf-8\r\n" +
		"Content-ID: <root@test>\r\n\r\n" +
		invMissingCID + "\r\n" +
		"--bnd123\r\n" +
		"Content-Type: application/pdf\r\n" +
		"Content-Transfer-Encoding: base64\r\n" +
		"Content-ID: <actual.pdf>\r\n\r\n" +
		b64Spaced + "\r\n--bnd123--\r\n"
	docMissing, err := cxml.ParseEnvelope(`multipart/related; boundary="bnd123"; start="cid:root@test"`, []byte(rawMultipart), cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("ParseEnvelope spaced base64 failed: %v", err)
	}
	foundMissingCID := false
	for _, d := range docMissing.Diagnostics {
		if d.Code == "ERR_MISSING_MIME_ATTACHMENT" {
			foundMissingCID = true
		}
	}
	if !foundMissingCID {
		t.Fatalf("expected ERR_MISSING_MIME_ATTACHMENT for missing cid:, got %+v", docMissing.Diagnostics)
	}
}

func TestUTF16PrologDecoding(t *testing.T) {
	utf8XML := `<?xml version="1.0" encoding="UTF-16"?>
<cXML payloadID="u16-1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="DUNS"><Identity>1</Identity></Credential></From>
    <To><Credential domain="DUNS"><Identity>2</Identity></Credential></To>
    <Sender><Credential domain="DUNS"><Identity>1</Identity><SharedSecret>s</SharedSecret></Credential></Sender>
  </Header>
  <Request><ProfileRequest/></Request>
</cXML>`
	u16 := utf16.Encode([]rune(utf8XML))
	var le bytes.Buffer
	le.Write([]byte{0xFF, 0xFE})
	for _, u := range u16 {
		_ = binary.Write(&le, binary.LittleEndian, u)
	}
	doc, err := cxml.Parse(le.Bytes(), cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse UTF-16 LE BOM failed: %v", err)
	}
	if doc.PayloadID != "u16-1" || doc.DocType != cxml.DocProfileRequest {
		t.Fatalf("unexpected parsed UTF-16 doc: %+v", doc)
	}
}

func TestInspectPrologRejectsNULInSkippedSpans(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "nul_in_pi",
			raw:  "<?xml version=\"1.0\"\x00?><cXML payloadID=\"1\" timestamp=\"2026-12-10T01:00:00Z\"><Request><ProfileRequest/></Request></cXML>",
		},
		{
			name: "nul_in_comment",
			raw:  "<!-- hello \x00 world --><cXML payloadID=\"1\" timestamp=\"2026-12-10T01:00:00Z\"><Request><ProfileRequest/></Request></cXML>",
		},
		{
			name: "nul_in_cdata",
			raw:  "<cXML payloadID=\"1\" timestamp=\"2026-12-10T01:00:00Z\"><Request><Comments><![CDATA[abc\x00def]]></Comments></Request></cXML>",
		},
		{
			name: "nul_in_doctype",
			raw:  "<!DOCTYPE cXML SYSTEM \"http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd\x00\"><cXML payloadID=\"1\" timestamp=\"2026-12-10T01:00:00Z\"><Request><ProfileRequest/></Request></cXML>",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := cxml.InspectProlog([]byte(tc.raw)); !errors.Is(err, cxml.ErrMalformedXML) {
				t.Fatalf("InspectProlog(%s) err = %v, want ErrMalformedXML", tc.name, err)
			}
		})
	}
}

func build10MiBMultipartEnvelope(t testing.TB) (string, []byte, string) {
	t.Helper()
	const attSize = 10 << 20
	att := bytes.Repeat([]byte{0x5A, 0xA5, 0x3C, 0xC3}, attSize/4)
	wantSum := sha256.Sum256(att)
	wantHex := hex.EncodeToString(wantSum[:])

	const bnd = "nit660-10mib-boundary"
	var body bytes.Buffer
	body.Grow(attSize + 2048)
	body.WriteString("--" + bnd + "\r\n")
	body.WriteString("Content-Type: text/xml; charset=utf-8\r\n")
	body.WriteString("Content-ID: <root@test>\r\n\r\n")
	body.WriteString(seedOrderXML)
	body.WriteString("\r\n--" + bnd + "\r\n")
	body.WriteString("Content-Type: application/pdf\r\n")
	body.WriteString("Content-ID: <big.pdf>\r\n")
	body.WriteString("Content-Disposition: attachment; filename=\"big.pdf\"\r\n\r\n")
	body.Write(att)
	body.WriteString("\r\n--" + bnd + "--\r\n")

	ct := fmt.Sprintf(`multipart/related; boundary=%q; type="text/xml"; start="<root@test>"`, bnd)
	return ct, body.Bytes(), wantHex
}

func TestUnpackEnvelope10MiBBinaryAttachmentLowAllocs(t *testing.T) {
	ct, body, wantHex := build10MiBMultipartEnvelope(t)

	// Warm up once, then measure heap allocations for UnpackEnvelope.
	env, err := cxml.UnpackEnvelope(ct, body)
	if err != nil {
		t.Fatalf("UnpackEnvelope: %v", err)
	}
	if len(env.Attachments) != 1 {
		t.Fatalf("attachments=%d, want 1", len(env.Attachments))
	}
	if env.Attachments[0].SizeBytes != 10<<20 || env.Attachments[0].SHA256 != wantHex {
		t.Fatalf("attachment mismatch: %+v want sha256=%s", env.Attachments[0], wantHex)
	}

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	const iters = 5
	for i := 0; i < iters; i++ {
		e, uErr := cxml.UnpackEnvelope(ct, body)
		if uErr != nil {
			t.Fatal(uErr)
		}
		if e.Attachments[0].SHA256 != wantHex {
			t.Fatal("sha256 mismatch")
		}
	}
	runtime.ReadMemStats(&after)
	allocPerCall := (after.TotalAlloc - before.TotalAlloc) / iters
	if allocPerCall >= 1<<20 {
		t.Fatalf("UnpackEnvelope allocated %d bytes/call for 10 MiB binary attachment, want < %d (1 MiB)", allocPerCall, 1<<20)
	}
	t.Logf("UnpackEnvelope 10 MiB attachment allocated %d bytes/call", allocPerCall)
}

func BenchmarkInspectProlog(b *testing.B) {
	raw := []byte(seedInvoiceXML)
	b.ReportAllocs()
	b.SetBytes(int64(len(raw)))
	for i := 0; i < b.N; i++ {
		if _, err := cxml.InspectProlog(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUnpackEnvelope10MiBAttachment(b *testing.B) {
	ct, body, _ := build10MiBMultipartEnvelope(b)
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cxml.UnpackEnvelope(ct, body); err != nil {
			b.Fatal(err)
		}
	}
}
