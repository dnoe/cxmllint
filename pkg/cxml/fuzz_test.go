package cxml_test

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"math/big"
	"strings"
	"testing"

	"github.com/dnoe/cxmllint/pkg/cxml"
	"github.com/dnoe/cxmllint/pkg/redact"
)

const seedOrderXML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd">
<cXML payloadID="ord-1@ariba" timestamp="2026-12-10T01:00:00Z" xml:lang="en-US">
  <Header>
    <From><Credential domain="NetworkId"><Identity>AN01000001234</Identity></Credential></From>
    <To><Credential domain="DUNS"><Identity>123456789</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>AN01000001234</Identity><SharedSecret>super-secret-token-xyz</SharedSecret></Credential><UserAgent>Ariba Buyer</UserAgent></Sender>
  </Header>
  <Request deploymentMode="production">
    <OrderRequest>
      <OrderRequestHeader orderID="PO-9981" orderDate="2026-12-10" type="new" orderType="regular">
        <Total><Money currency="USD">125.50</Money></Total>
        <Shipping><Money currency="USD">10.00</Money></Shipping>
        <Tax><Money currency="USD">5.50</Money></Tax>
      </OrderRequestHeader>
      <ItemOut quantity="2.5" lineNumber="1">
        <ItemID><SupplierPartID>SKU-100</SupplierPartID></ItemID>
        <ItemDetail>
          <UnitPrice><Money currency="USD">44.00</Money></UnitPrice>
          <Description xml:lang="en">Precision Bearing</Description>
          <UnitOfMeasure>EA</UnitOfMeasure>
          <Classification domain="UNSPSC">31171500</Classification>
        </ItemDetail>
      </ItemOut>
    </OrderRequest>
  </Request>
</cXML>`

const seedInvoiceXML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/InvoiceDetail.dtd">
<cXML payloadID="inv-1@coupa" timestamp="2026-12-10T01:05:00Z" xml:lang="en-US">
  <Header>
    <From><Credential domain="DUNS"><Identity>987654321</Identity></Credential></From>
    <To><Credential domain="DUNS"><Identity>123456789</Identity></Credential></To>
    <Sender><Credential domain="DUNS"><Identity>987654321</Identity><SharedSecret>inv-secret-999</SharedSecret></Credential></Sender>
  </Header>
  <Request deploymentMode="production">
    <InvoiceDetailRequest>
      <InvoiceDetailRequestHeader invoiceID="INV-401" purpose="standard" operation="new" invoiceDate="2026-12-10">
        <InvoiceDetailHeaderIndicator/>
        <InvoiceDetailLineIndicator isTaxInLine="no" isShippingInLine="no"/>
      </InvoiceDetailRequestHeader>
      <InvoiceDetailOrder>
        <InvoiceDetailOrderInfo><OrderReference orderID="PO-9981"/></InvoiceDetailOrderInfo>
        <InvoiceDetailItem invoiceLineNumber="1" quantity="3">
          <UnitOfMeasure>EA</UnitOfMeasure>
          <UnitPrice><Money currency="USD">19.99</Money></UnitPrice>
          <InvoiceDetailItemReference lineNumber="1"><ItemID><SupplierPartID>SKU-100</SupplierPartID></ItemID><Description xml:lang="en">Widget</Description></InvoiceDetailItemReference>
          <SubtotalAmount><Money currency="USD">59.97</Money></SubtotalAmount>
        </InvoiceDetailItem>
      </InvoiceDetailOrder>
      <InvoiceDetailSummary>
        <SubtotalAmount><Money currency="USD">59.97</Money></SubtotalAmount>
        <Tax><Money currency="USD">4.80</Money></Tax>
        <NetAmount><Money currency="USD">64.77</Money></NetAmount>
      </InvoiceDetailSummary>
    </InvoiceDetailRequest>
  </Request>
</cXML>`

const seedPunchOutSetupXML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd">
<cXML payloadID="po-setup-1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>AN01000001234</Identity></Credential></From>
    <To><Credential domain="DUNS"><Identity>123456789</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>AN01000001234</Identity><SharedSecret>punch-secret</SharedSecret></Credential></Sender>
  </Header>
  <Request deploymentMode="test">
    <PunchOutSetupRequest operation="create">
      <BuyerCookie>cookie-abc-123</BuyerCookie>
      <BrowserFormPost><URL>https://buyer.example.com/punchout/return</URL></BrowserFormPost>
    </PunchOutSetupRequest>
  </Request>
</cXML>`

func FuzzInspectProlog(f *testing.F) {
	f.Add([]byte(seedOrderXML))
	f.Add([]byte(seedInvoiceXML))
	f.Add([]byte(`<!DOCTYPE cXML [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]><cXML>&xxe;</cXML>`))
	f.Add([]byte(`<!DOCTYPE foo SYSTEM "http://evil.invalid/a.dtd"><foo/>`))
	f.Add([]byte(`<cXML payloadID="1" timestamp="t"><Request><ProfileRequest/></Request></cXML>`))
	f.Add([]byte(`<?x <!--?><!DOCTYPE cXML SYSTEM "http://attacker.example/x.dtd"><!-- --><cXML payloadID="1" timestamp="t"><Request><ProfileRequest/></Request></cXML>`))
	f.Add([]byte(`<?x <![CDATA[?><!DOCTYPE cXML SYSTEM "http://attacker.example/x.dtd"><!-- ]]> --><cXML payloadID="1" timestamp="t"><Request><ProfileRequest/></Request></cXML>`))

	f.Fuzz(func(t *testing.T, data []byte) {
		info, err := cxml.InspectProlog(data)
		lower := bytes.ToLower(data)
		if bytes.Contains(lower, []byte("<!entity")) ||
			bytes.Contains(lower, []byte("<!element")) ||
			bytes.Contains(lower, []byte("<!attlist")) ||
			bytes.Contains(lower, []byte("<!notation")) {
			if err == nil {
				t.Fatalf("InspectProlog accepted forbidden DTD declaration in %q", data)
			}
			if !errors.Is(err, cxml.ErrDTDProhibited) && !errors.Is(err, cxml.ErrTooLarge) && !errors.Is(err, cxml.ErrMalformedXML) {
				t.Fatalf("expected ErrDTDProhibited/ErrMalformedXML, got %v", err)
			}
		}
		if err == nil {
			if len(info.Cleaned) == 0 {
				t.Fatalf("InspectProlog returned nil error with empty Cleaned bytes")
			}
			dec := xml.NewDecoder(bytes.NewReader(info.Cleaned))
			dec.Strict = true
			dec.Entity = map[string]string{}
			directives := 0
			for {
				tok, tErr := dec.Token()
				if tErr == io.EOF {
					break
				}
				if tErr != nil {
					t.Fatalf("encoding/xml failed on InspectProlog-approved Cleaned bytes: %v", tErr)
				}
				if d, ok := tok.(xml.Directive); ok {
					directives++
					if directives > 1 {
						t.Fatalf("InspectProlog allowed multiple XML directives")
					}
					ds := strings.ToLower(string(d))
					if !strings.Contains(ds, "doctype cxml system") || !strings.Contains(ds, "xml.cxml.org/schemas/cxml/") {
						t.Fatalf("InspectProlog allowed non-canonical directive: %q", string(d))
					}
				}
			}
		}
	})
}

func FuzzParseAndRoundTrip(f *testing.F) {
	f.Add([]byte(seedOrderXML))
	f.Add([]byte(seedInvoiceXML))
	f.Add([]byte(seedPunchOutSetupXML))
	f.Add([]byte(`<?xml version="1.0"?><cXML payloadID="r1" timestamp="2026-12-10T00:00:00Z"><Response><Status code="200" text="OK"/></Response></cXML>`))
	f.Add([]byte(`<!DOCTYPE cXML [ <!ENTITY boom "a"> ]><cXML/>`))

	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := cxml.Parse(data, cxml.ParseOptions{Rounding: cxml.RoundingHalfUp})
		if err != nil {
			return
		}
		// Must never panic on Marshal and round-trip parse must preserve core type and int64 math.
		out, mErr := cxml.Marshal(doc)
		if mErr != nil {
			return
		}
		doc2, err2 := cxml.Parse(out, cxml.ParseOptions{Rounding: cxml.RoundingHalfUp})
		if err2 != nil {
			t.Fatalf("round-trip Parse failed after Marshal: %v\nmarshaled:\n%s", err2, out)
		}
		if doc2.DocType != doc.DocType {
			t.Fatalf("round-trip DocType mismatch: got %q want %q", doc2.DocType, doc.DocType)
		}
		if doc.Invoice != nil && doc2.Invoice != nil {
			if doc.Invoice.Currency != doc2.Invoice.Currency ||
				len(doc.Invoice.Items) != len(doc2.Invoice.Items) ||
				doc.Invoice.Summary.ComputedNetMinor != doc2.Invoice.Summary.ComputedNetMinor {
				t.Fatalf("round-trip Invoice mismatch: orig=%+v round=%+v", doc.Invoice.Summary, doc2.Invoice.Summary)
			}
		}
		if doc.Order != nil && doc2.Order != nil {
			if doc.Order.Currency != doc2.Order.Currency ||
				len(doc.Order.Items) != len(doc2.Order.Items) ||
				doc.Order.ComputedTotalMin != doc2.Order.ComputedTotalMin {
				t.Fatalf("round-trip Order mismatch: orig=%d round=%d", doc.Order.ComputedTotalMin, doc2.Order.ComputedTotalMin)
			}
		}

		// Redact must never panic and must mask any non-trivial SharedSecret (>8 chars, non-placeholder).
		redacted, _, rErr := redact.Redact(data, "fuzz-salt")
		if rErr == nil {
			for _, sc := range doc.Header.SenderCredentials {
				sec := strings.TrimSpace(sc.SharedSecret)
				if len(sec) >= 8 && sec != "REDACTED-SECRET" && !strings.Contains(sec, "REDACTED") {
					var esc bytes.Buffer
					_ = xml.EscapeText(&esc, []byte(sec))
					if bytes.Contains(redacted, esc.Bytes()) {
						t.Fatalf("redacted output leaked SharedSecret %q", sec)
					}
				}
			}
		}
	})
}

func FuzzUnpackMultipartRelated(f *testing.F) {
	ct, body, err := cxml.MarshalMultipartRelated([]byte(seedInvoiceXML), []cxml.MultipartPart{
		{ContentID: "inv.pdf", Filename: "invoice.pdf", ContentType: "application/pdf", Body: []byte("%PDF-1.4\n")},
	})
	if err == nil {
		f.Add(ct, body)
	}
	f.Add("text/xml", []byte(seedOrderXML))
	f.Add("multipart/related; boundary=abc", []byte("--abc\r\nContent-Type: text/xml\r\n\r\n<cXML/>\r\n--abc--\r\n"))

	f.Fuzz(func(t *testing.T, contentType string, payload []byte) {
		env, err := cxml.UnpackEnvelope(contentType, payload)
		if err != nil {
			return
		}
		if len(env.Attachments) > cxml.MaxMIMEParts {
			t.Fatalf("attachments %d exceeded MaxMIMEParts", len(env.Attachments))
		}
	})
}

func FuzzParseDecimalAndMoney(f *testing.F) {
	f.Add("0", "USD")
	f.Add("19.99", "USD")
	f.Add("-1250.50", "EUR")
	f.Add("15000", "JPY")
	f.Add("42.125", "KWD")
	f.Add("0.0001", "USD")
	f.Add("999999999999999999999999", "USD")
	f.Add("1.23e4", "USD")

	f.Fuzz(func(t *testing.T, raw, cur string) {
		if e4, err := cxml.ParseDecimalE4(raw); err == nil {
			formatted := cxml.FormatE4(e4)
			e4Round, err2 := cxml.ParseDecimalE4(formatted)
			if err2 != nil || e4Round != e4 {
				t.Fatalf("e4 round-trip mismatch for %q -> %q: %d vs %d (%v)", raw, formatted, e4, e4Round, err2)
			}
		}
		if min, err := cxml.ParseMoneyMinor(raw, cur); err == nil {
			formatted := cxml.FormatMinor(min, cur)
			minRound, err2 := cxml.ParseMoneyMinor(formatted, cur)
			if err2 != nil || minRound != min {
				t.Fatalf("money round-trip mismatch for %q (%s) -> %q: %d vs %d (%v)", raw, cur, formatted, min, minRound, err2)
			}
		}
		if qE4, errQ := cxml.ParseDecimalE4(raw); errQ == nil {
			scale := cxml.CurrencyScale(cur)
			for _, mode := range []cxml.RoundingMode{cxml.RoundingHalfUp, cxml.RoundingHalfEven} {
				got, errM := cxml.MultiplyQtyPriceMinorChecked(qE4, qE4, scale, mode)
				want, wantErr := bigOracleMultiply(qE4, qE4, scale, mode)
				if wantErr != (errM != nil) {
					t.Fatalf("MultiplyQtyPriceMinorChecked(%d,%d,%d,%s) err=%v wantErr=%v", qE4, qE4, scale, mode, errM, wantErr)
				}
				if errM == nil && got != want {
					t.Fatalf("MultiplyQtyPriceMinorChecked(%d,%d,%d,%s)=%d want=%d", qE4, qE4, scale, mode, got, want)
				}
			}
		}
	})
}

func bigOracleMultiply(qE4, pE4 int64, scale int, mode cxml.RoundingMode) (int64, bool) {
	if qE4 == 0 || pE4 == 0 {
		return 0, false
	}
	neg := (qE4 < 0) != (pE4 < 0)
	var aq, ap uint64
	if qE4 < 0 {
		aq = uint64(-qE4)
	} else {
		aq = uint64(qE4)
	}
	if pE4 < 0 {
		ap = uint64(-pE4)
	} else {
		ap = uint64(pE4)
	}
	num := new(big.Int).Mul(new(big.Int).SetUint64(aq), new(big.Int).SetUint64(ap))
	pow := big.NewInt(1)
	for i := 0; i < scale; i++ {
		pow.Mul(pow, big.NewInt(10))
	}
	num.Mul(num, pow)
	div := big.NewInt(100_000_000)
	q, rem := new(big.Int).QuoRem(num, div, new(big.Int))
	twice := new(big.Int).Mul(rem, big.NewInt(2))
	cmp := twice.Cmp(div)
	roundUp := false
	if mode == cxml.RoundingHalfEven {
		isOdd := new(big.Int).And(q, big.NewInt(1)).Int64() != 0
		roundUp = cmp > 0 || (cmp == 0 && isOdd)
	} else {
		roundUp = cmp >= 0
	}
	if roundUp {
		q.Add(q, big.NewInt(1))
	}
	if neg {
		q.Neg(q)
	}
	if !q.IsInt64() {
		return 0, true
	}
	return q.Int64(), false
}
