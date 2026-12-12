package redact_test

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"os/exec"
	"strings"
	"testing"
	"unicode/utf16"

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

func TestRedactPreservesDTDCharsetAndSplits(t *testing.T) {
	// ISO-8859-1 InvoiceDetail.dtd + inline XML comment splitting <SharedSecret>
	latin1Prefix := "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n" +
		"<!DOCTYPE cXML SYSTEM \"http://xml.cxml.org/schemas/cXML/1.2.061/InvoiceDetail.dtd\">\n" +
		"<cXML payloadID=\"iso-1\" timestamp=\"2026-12-10T01:00:00Z\">\n" +
		"  <Header>\n" +
		"    <From><Credential domain=\"NetworkId\"><Identity>AN01000001234</Identity></Credential></From>\n" +
		"    <To><Credential domain=\"NetworkId\"><Identity>AN01000009999</Identity></Credential></To>\n" +
		"    <Sender><Credential domain=\"NetworkId\"><Identity>AN01000001234</Identity><SharedSecret>sec<!--c-->ret</SharedSecret></Credential></Sender>\n" +
		"  </Header>\n" +
		"  <Request deploymentMode=\"production\">\n" +
		"    <InvoiceDetailRequest>\n" +
		"      <InvoiceDetailRequestHeader invoiceID=\"INV-ISO\" purpose=\"standard\" operation=\"new\" invoiceDate=\"2026-12-10\">\n" +
		"        <InvoiceDetailHeaderIndicator/>\n" +
		"        <InvoiceDetailLineIndicator/>\n" +
		"      </InvoiceDetailRequestHeader>\n" +
		"      <InvoiceDetailOrder>\n" +
		"        <InvoiceDetailOrderInfo><OrderReference orderID=\"PO-1\"/></InvoiceDetailOrderInfo>\n" +
		"        <InvoiceDetailItem invoiceLineNumber=\"1\" quantity=\"1\">\n" +
		"          <UnitOfMeasure>EA</UnitOfMeasure>\n" +
		"          <UnitPrice><Money currency=\"USD\">10.00</Money></UnitPrice>\n" +
		"          <InvoiceDetailItemReference lineNumber=\"1\"><ItemID><SupplierPartID>P1</SupplierPartID></ItemID><Description xml:lang=\"en\">Caf"
	latin1Suffix := " Beans</Description></InvoiceDetailItemReference>\n" +
		"          <SubtotalAmount><Money currency=\"USD\">10.00</Money></SubtotalAmount>\n" +
		"        </InvoiceDetailItem>\n" +
		"      </InvoiceDetailOrder>\n" +
		"      <InvoiceDetailSummary>\n" +
		"        <SubtotalAmount><Money currency=\"USD\">10.00</Money></SubtotalAmount>\n" +
		"        <Tax><Money currency=\"USD\">0.00</Money></Tax>\n" +
		"        <NetAmount><Money currency=\"USD\">10.00</Money></NetAmount>\n" +
		"      </InvoiceDetailSummary>\n" +
		"    </InvoiceDetailRequest>\n" +
		"  </Request>\n" +
		"</cXML>\n"
	raw := append([]byte(latin1Prefix), 0xE9) // 'é' in ISO-8859-1
	raw = append(raw, []byte(latin1Suffix)...)

	red, sum, err := redact.Redact(raw, "salt1")
	if err != nil {
		t.Fatalf("Redact ISO-8859-1 failed: %v", err)
	}
	s := string(red)
	if !strings.Contains(s, "InvoiceDetail.dtd") {
		t.Fatalf("expected preserved InvoiceDetail.dtd, got:\n%s", s)
	}
	if !strings.Contains(s, "Café Beans") {
		t.Fatalf("expected decoded ISO-8859-1 description, got:\n%s", s)
	}
	if sum.SharedSecretsMasked != 1 {
		t.Fatalf("SharedSecretsMasked=%d, want 1 (split comment should coalesce)", sum.SharedSecretsMasked)
	}
	if strings.Contains(s, "REDACTED-SECRETREDACTED-SECRET") {
		t.Fatalf("double-redacted split secret:\n%s", s)
	}

	// UTF-16 LE BOM InvoiceDetail.dtd redaction preserves DOCTYPE and masks SharedSecret.
	utf16Src := "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n" +
		"<!DOCTYPE cXML SYSTEM \"http://xml.cxml.org/schemas/cXML/1.2.061/InvoiceDetail.dtd\">\n" +
		"<cXML payloadID=\"u16-r\" timestamp=\"2026-12-10T01:00:00Z\">\n" +
		"  <Header>\n" +
		"    <From><Credential domain=\"NetworkId\"><Identity>AN01000001234</Identity></Credential></From>\n" +
		"    <To><Credential domain=\"NetworkId\"><Identity>AN01000009999</Identity></Credential></To>\n" +
		"    <Sender><Credential domain=\"NetworkId\"><Identity>AN01000001234</Identity><SharedSecret>UTF16SECRET!</SharedSecret></Credential></Sender>\n" +
		"  </Header>\n" +
		"  <Request><ProfileRequest/></Request>\n" +
		"</cXML>\n"
	u16Units := utf16.Encode([]rune(utf16Src))
	var u16Buf bytes.Buffer
	u16Buf.Write([]byte{0xFF, 0xFE})
	for _, u := range u16Units {
		_ = binary.Write(&u16Buf, binary.LittleEndian, u)
	}
	red16, sum16, err := redact.Redact(u16Buf.Bytes(), "salt-u16")
	if err != nil {
		t.Fatalf("Redact UTF-16 LE BOM failed: %v", err)
	}
	s16 := string(red16)
	if !strings.Contains(s16, "InvoiceDetail.dtd") || strings.Contains(s16, "UTF16SECRET!") || sum16.SharedSecretsMasked != 1 {
		t.Fatalf("unexpected UTF-16 Redact result: sum=%+v xml:\n%s", sum16, s16)
	}
}
