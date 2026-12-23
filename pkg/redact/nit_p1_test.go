package redact_test

import (
	"strings"
	"testing"

	"github.com/dnoe/cxmllint/pkg/redact"
)

func TestNIT_CSZ_RedactPCardMunicipalityAndSessionURL(t *testing.T) {
	raw := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<cXML payloadID="r1" timestamp="2026-12-10T01:00:00Z">
  <Header>
    <From><Credential domain="NetworkId"><Identity>BUYER</Identity></Credential></From>
    <To><Credential domain="NetworkId"><Identity>SUPP</Identity></Credential></To>
    <Sender><Credential domain="NetworkId"><Identity>BUYER</Identity><SharedSecret>SEC1</SharedSecret></Credential></Sender>
  </Header>
  <Request>
    <PunchOutSetupRequest operation="create">
      <BuyerCookie>BC123</BuyerCookie>
      <BrowserFormPost><URL>https://shop.example.com/punchout/sess_9f8a7b6c5d4e?tok=xyz</URL></BrowserFormPost>
      <Contact role="buyer" addressID="CONTACT-ADDR-99">
        <Name xml:lang="en">Jane</Name>
        <PostalAddress>
          <Street>1 Main St</Street>
          <City>Pittsburgh</City>
          <Municipality>Allegheny</Municipality>
          <Country isoCountryCode="US">US</Country>
        </PostalAddress>
      </Contact>
      <Extrinsic name="note">line1
	line2</Extrinsic>
    </PunchOutSetupRequest>
  </Request>
</cXML>`)
	red, _, err := redact.Redact(raw, "salt1")
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	s := string(red)
	for _, leak := range []string{"sess_9f8a7b6c5d4e", "CONTACT-ADDR-99", "Allegheny", "&#xA;", "&#x9;"} {
		if strings.Contains(s, leak) {
			t.Fatalf("redacted output leaked %q:\n%s", leak, s)
		}
	}
}
