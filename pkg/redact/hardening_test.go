package redact

import (
	"strings"
	"testing"
)

func TestRedact_ExtendedSecretsAndBearerExtrinsic(t *testing.T) {
	raw := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="p1" timestamp="2026-12-28T00:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>BUYER-1</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>SUPP-1</Identity></Credential></To>
    <Sender>
      <Credential domain="NetworkId"><Identity>BUYER-1</Identity><CredentialMac type="FromCredentialMac">SECRET_MAC_VAL</CredentialMac></Credential>
      <UserAgent>ERP</UserAgent>
    </Sender>
  </Header>
  <Request>
    <OrderRequest>
      <OrderRequestHeader orderID="PO-1" orderDate="2026-12-28">
        <Total><Money currency="USD">10.00</Money></Total>
        <ShipTo>
          <Address>
            <Name xml:lang="en">Alice</Name>
            <PostalAddress>
              <Street>123 Main St</Street>
              <City>Pittsburgh</City>
              <State>PA</State>
              <PostalCode>15222</PostalCode>
              <Country isoCountryCode="US">US</Country>
            </PostalAddress>
            <Phone>
              <TelephoneNumber>
                <CountryCode isoCountryCode="US">1</CountryCode>
                <AreaOrCityCode>412</AreaOrCityCode>
                <Number>555-1234</Number>
                <Extension>99</Extension>
              </TelephoneNumber>
            </Phone>
          </Address>
        </ShipTo>
        <Extrinsic name="AuthorizationBearer">eyJhbGciOiJIUzI1NiJ9.secret</Extrinsic>
        <Extrinsic name="note">Keep me <!-- split --> safe</Extrinsic>
        <Extrinsic name="cardNumber">4111-1111-1111-1111</Extrinsic>
        <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
          <SignedInfo><Reference><DigestValue>DIGEST_SECRET_VALUE</DigestValue></Reference></SignedInfo>
          <SignatureValue>SIG_SECRET_VALUE</SignatureValue>
          <KeyInfo><X509Data><X509Certificate>CERT_SECRET_VALUE</X509Certificate></X509Data></KeyInfo>
        </Signature>
      </OrderRequestHeader>
      <ItemOut quantity="1" lineNumber="1">
        <ItemID><SupplierPartID>SKU1</SupplierPartID></ItemID>
        <ItemDetail><UnitPrice><Money currency="USD">10.00</Money></UnitPrice><Description xml:lang="en">Widget</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail>
      </ItemOut>
    </OrderRequest>
  </Request>
</cXML>`)

	out, _, err := Redact(raw, "unit-test-salt")
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	s := string(out)
	for _, secret := range []string{
		"SECRET_MAC_VAL",
		"Pittsburgh",
		"412",
		"555-1234",
		"eyJhbGciOiJIUzI1NiJ9.secret",
		"4111-1111-1111-1111",
		"DIGEST_SECRET_VALUE",
		"SIG_SECRET_VALUE",
		"CERT_SECRET_VALUE",
	} {
		if strings.Contains(s, secret) {
			t.Fatalf("redacted output leaked %q:\n%s", secret, s)
		}
	}
	if !strings.Contains(s, "10.00") || !strings.Contains(s, "SKU1") {
		t.Fatalf("redacted output dropped non-sensitive order data:\n%s", s)
	}
}
