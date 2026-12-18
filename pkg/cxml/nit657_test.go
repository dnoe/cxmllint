package cxml_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dnoe/cxmllint/pkg/cxml"
)

func TestCredentialUnmarshalSecretAndMarshalRedacts(t *testing.T) {
	rawJSON := `{
		"domain": "NetworkId",
		"type": "marketplace",
		"identity": "AN01000001234",
		"shared_secret": "outbound-top-secret",
		"credential_mac": {
			"type": "FromSenderCredentials",
			"algorithm": "HMAC-SHA256-128",
			"creation_date": "2026-12-10T01:00:00Z",
			"expiration_date": "2026-12-10T02:00:00Z",
			"value": "YWJjZA=="
		}
	}`
	var cred cxml.Credential
	if err := json.Unmarshal([]byte(rawJSON), &cred); err != nil {
		t.Fatalf("UnmarshalJSON: %v", err)
	}
	if cred.SharedSecret != "outbound-top-secret" {
		t.Fatalf("SharedSecret=%q, want outbound-top-secret", cred.SharedSecret)
	}
	if cred.CredentialMac == nil || cred.CredentialMac.Value != "YWJjZA==" || cred.CredentialMac.Algorithm != "HMAC-SHA256-128" {
		t.Fatalf("CredentialMac=%+v", cred.CredentialMac)
	}

	out, err := json.Marshal(cred)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if bytes.Contains(out, []byte("outbound-top-secret")) || bytes.Contains(out, []byte("YWJjZA==")) || bytes.Contains(out, []byte("shared_secret")) || bytes.Contains(out, []byte("credential_mac")) {
		t.Fatalf("json.Marshal leaked credential secret/mac: %s", out)
	}
}

func TestCredentialMacAlgorithmsValidationAndRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	created := now.Add(-1 * time.Minute).Format(time.RFC3339)
	expires := now.Add(15 * time.Minute).Format(time.RFC3339)

	for _, alg := range []string{"HMAC-SHA1-96", "HMAC-SHA256-128", "HMAC-SHA256"} {
		t.Run(alg, func(t *testing.T) {
			macVal, err := cxml.ComputeCredentialMac(alg, "ariba-secret-1", "NetworkId", "AN01000001234", "AribaNetworkUserId", "sysadmin@ariba.com", created, expires)
			if err != nil {
				t.Fatalf("ComputeCredentialMac(%s): %v", alg, err)
			}
			mac := &cxml.CredentialMac{
				Type:           "FromSenderCredentials",
				Algorithm:      alg,
				CreationDate:   created,
				ExpirationDate: expires,
				Value:          macVal,
			}
			// Verify case/whitespace normalization per cXML spec.
			if err := cxml.VerifyCredentialMac(mac, "ariba-secret-1", "networkid", " an01000001234 ", "aribanetworkuserid", "SYSADMIN@ARIBA.COM", now); err != nil {
				t.Fatalf("VerifyCredentialMac: %v", err)
			}
			// Wrong secret -> error.
			if err := cxml.VerifyCredentialMac(mac, "wrong-secret", "NetworkId", "AN01000001234", "AribaNetworkUserId", "sysadmin@ariba.com", now); !errors.Is(err, cxml.ErrInvalidCredentialMac) {
				t.Fatalf("wrong secret err=%v, want ErrInvalidCredentialMac", err)
			}
			// Wrong identity -> error.
			if err := cxml.VerifyCredentialMac(mac, "ariba-secret-1", "NetworkId", "AN09999999999", "AribaNetworkUserId", "sysadmin@ariba.com", now); !errors.Is(err, cxml.ErrInvalidCredentialMac) {
				t.Fatalf("wrong from identity err=%v, want ErrInvalidCredentialMac", err)
			}
			// Expired -> error.
			if err := cxml.VerifyCredentialMac(mac, "ariba-secret-1", "NetworkId", "AN01000001234", "AribaNetworkUserId", "sysadmin@ariba.com", now.Add(16*time.Minute)); !errors.Is(err, cxml.ErrInvalidCredentialMac) {
				t.Fatalf("expired mac err=%v, want ErrInvalidCredentialMac", err)
			}
			// Future creationDate (> +5m) -> error.
			futureCreated := now.Add(6 * time.Minute).Format(time.RFC3339)
			futureVal, _ := cxml.ComputeCredentialMac(alg, "ariba-secret-1", "NetworkId", "AN01000001234", "AribaNetworkUserId", "sysadmin@ariba.com", futureCreated, expires)
			futureMac := &cxml.CredentialMac{Type: "FromSenderCredentials", Algorithm: alg, CreationDate: futureCreated, ExpirationDate: expires, Value: futureVal}
			if err := cxml.VerifyCredentialMac(futureMac, "ariba-secret-1", "NetworkId", "AN01000001234", "AribaNetworkUserId", "sysadmin@ariba.com", now); !errors.Is(err, cxml.ErrInvalidCredentialMac) {
				t.Fatalf("future creationDate err=%v, want ErrInvalidCredentialMac", err)
			}

			// XML Parse -> Marshal -> Parse round-trip preserves CredentialMac.
			doc := &cxml.Document{
				PayloadID: "mac-rt-1",
				Timestamp: created,
				DocType:   cxml.DocProfileRequest,
				Header: cxml.Header{
					FromCredentials:   []cxml.Credential{{Domain: "NetworkId", Identity: "AN01000001234"}},
					ToCredentials:     []cxml.Credential{{Domain: "NetworkId", Identity: "AN01000005678"}},
					SenderCredentials: []cxml.Credential{{Domain: "AribaNetworkUserId", Identity: "sysadmin@ariba.com", CredentialMac: mac}},
					UserAgent:         "Ariba SN",
				},
			}
			xmlBytes, err := cxml.Marshal(doc)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if !strings.Contains(string(xmlBytes), "<CredentialMac") {
				t.Fatalf("missing <CredentialMac> in marshaled XML:\n%s", xmlBytes)
			}
			rt, err := cxml.Parse(xmlBytes, cxml.ParseOptions{})
			if err != nil {
				t.Fatalf("Parse round-trip: %v", err)
			}
			if len(rt.Header.SenderCredentials) != 1 || rt.Header.SenderCredentials[0].CredentialMac == nil || rt.Header.SenderCredentials[0].CredentialMac.Value != macVal {
				t.Fatalf("round-trip SenderCredentials=%+v", rt.Header.SenderCredentials)
			}
		})
	}

	if _, err := cxml.ComputeCredentialMac("HMAC-SHA1-96", "sec", "NetworkId", "BAD\x00ID", "NetworkId", "S", created, expires); !errors.Is(err, cxml.ErrInvalidCredentialMac) {
		t.Fatalf("null byte err=%v, want ErrInvalidCredentialMac", err)
	}
	if _, err := cxml.ComputeCredentialMac("", "sec", "NetworkId", "A", "NetworkId", "B", created, expires); !errors.Is(err, cxml.ErrInvalidCredentialMac) {
		t.Fatalf("empty algorithm err=%v, want ErrInvalidCredentialMac", err)
	}
	if _, err := cxml.ComputeCredentialMac("HMAC-MD5-96", "sec", "NetworkId", "A", "NetworkId", "B", created, expires); !errors.Is(err, cxml.ErrInvalidCredentialMac) {
		t.Fatalf("HMAC-MD5-96 err=%v, want ErrInvalidCredentialMac", err)
	}
	if _, err := cxml.ComputeCredentialMac("HMAC-SHA256", "sec", "", "A", "NetworkId", "B", created, expires); !errors.Is(err, cxml.ErrInvalidCredentialMac) {
		t.Fatalf("blank domain err=%v, want ErrInvalidCredentialMac", err)
	}
	noTZMac := &cxml.CredentialMac{
		Type:           "FromSenderCredentials",
		Algorithm:      "HMAC-SHA256",
		CreationDate:   "2026-12-10T11:59:00",
		ExpirationDate: expires,
		Value:          "AAAA",
	}
	if err := cxml.VerifyCredentialMac(noTZMac, "sec", "NetworkId", "A", "NetworkId", "B", now); !errors.Is(err, cxml.ErrInvalidCredentialMac) {
		t.Fatalf("timezoneless creationDate err=%v, want ErrInvalidCredentialMac", err)
	}
}

func TestMarshalProfileResponseAndSixDTDComplianceFixes(t *testing.T) {
	// 1. ProfileResponse round-trip
	profBytes := cxml.MarshalProfileResponse("prof-1", "2026-12-10T01:00:00Z", "2026-12-10T01:00:00Z", []cxml.ProfileTransaction{
		{RequestName: "OrderRequest", URL: "https://api.cxmlhook.dev/v1/inbound/tnt_1/cxml"},
		{RequestName: "PunchOutSetupRequest", URL: "https://api.cxmlhook.dev/v1/inbound/tnt_1/cxml", Options: map[string]string{"attachments": "yes"}},
	})
	profDoc, err := cxml.Parse(profBytes, cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse ProfileResponse: %v", err)
	}
	if profDoc.Response == nil || profDoc.Response.EffectiveAt != "2026-12-10T01:00:00Z" || len(profDoc.Response.Transactions) != 2 {
		t.Fatalf("ProfileResponse parsed=%+v", profDoc.Response)
	}

	hdr := cxml.Header{
		FromCredentials:   []cxml.Credential{{Domain: "NetworkId", Identity: "AN01000001234"}},
		ToCredentials:     []cxml.Credential{{Domain: "NetworkId", Identity: "AN01000005678"}},
		SenderCredentials: []cxml.Credential{{Domain: "NetworkId", Identity: "AN01000001234", SharedSecret: "sec-1"}},
		UserAgent:         "nit657-test",
	}

	// 2. OrderRequest: <Extrinsic> inside </ItemDetail>, mandatory <Classification>, PriceBasisQuantity preserves item UOM ("BX")
	ordXML, err := cxml.Marshal(&cxml.Document{
		PayloadID:  "ord-dtd-1",
		Timestamp:  "2026-12-10T01:00:00Z",
		DTDVersion: "1.2.063",
		DocType:    cxml.DocOrderRequest,
		Header:     hdr,
		Order: &cxml.Order{
			OrderID:          "PO-100",
			OrderDate:        "2026-12-10T01:00:00Z",
			Currency:         "USD",
			HasReportedTotal: true,
			ReportedTotalMin: 5000,
			BillTo:           &cxml.Address{Name: "Buyer Billing", Street: []string{"100 Main St"}, City: "Pittsburgh", State: "PA", Postal: "15213", Country: "US"},
			ShipTo:           &cxml.Address{Name: "Buyer Receiving", Street: []string{"200 Dock Rd"}, City: "Pittsburgh", State: "PA", Postal: "15213", Country: "US"},
			Items: []cxml.OrderItem{{
				LineNumber:           1,
				QuantityE4:           100000,
				UnitPriceE4:          50000,
				PriceBasisQuantityE4: 100000,
				ConversionFactorE4:   10000,
				Currency:             "USD",
				SupplierPartID:       "BOX-1",
				Description:          "Widgets",
				UnitOfMeasure:        "BX",
				Extrinsics:           map[string]string{"Color": "Blue"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("Marshal OrderRequest: %v", err)
	}
	ordStr := string(ordXML)
	if !strings.Contains(ordStr, `<Classification domain="UNSPSC"></Classification>`) {
		t.Fatalf("expected mandatory <Classification> in OrderRequest:\n%s", ordStr)
	}
	if !strings.Contains(ordStr, `<PriceBasisQuantity quantity="10" conversionFactor="1"><UnitOfMeasure>BX</UnitOfMeasure></PriceBasisQuantity>`) {
		t.Fatalf("expected preserved BX UOM in PriceBasisQuantity:\n%s", ordStr)
	}
	if strings.Index(ordStr, `<Extrinsic name="Color">Blue</Extrinsic>`) > strings.Index(ordStr, `</ItemDetail>`) {
		t.Fatalf("expected ItemOut <Extrinsic> inside </ItemDetail>:\n%s", ordStr)
	}

	// 3. PunchOutOrderMessage: <Extrinsic> inside </ItemDetail> + mandatory <Classification>
	poXML, err := cxml.Marshal(&cxml.Document{
		PayloadID:  "po-dtd-1",
		Timestamp:  "2026-12-10T01:00:00Z",
		DTDVersion: "1.2.063",
		DocType:    cxml.DocPunchOutOrderMessage,
		Header:     hdr,
		PunchOutOrder: &cxml.PunchOutOrder{
			BuyerCookie:      "cookie-1",
			OperationAllowed: "create",
			Currency:         "USD",
			HasReportedTotal: true,
			ReportedTotalMin: 1000,
			Items: []cxml.PunchOutOrderItem{{
				LineNumber:     1,
				QuantityE4:     10000,
				UnitPriceE4:    100000,
				Currency:       "USD",
				SupplierPartID: "SKU-PO",
				Description:    "Cart Item",
				UnitOfMeasure:  "EA",
				Extrinsics:     map[string]string{"CartTag": "1"},
			}},
		},
	})
	if err != nil {
		t.Fatalf("Marshal PunchOutOrderMessage: %v", err)
	}
	poStr := string(poXML)
	if strings.Index(poStr, `<Extrinsic name="CartTag">1</Extrinsic>`) > strings.Index(poStr, `</ItemDetail>`) {
		t.Fatalf("expected ItemIn <Extrinsic> inside </ItemDetail>:\n%s", poStr)
	}
	if !strings.Contains(poStr, `<Classification domain="UNSPSC">`) {
		t.Fatalf("expected mandatory <Classification> in PunchOutOrderMessage:\n%s", poStr)
	}

	// 4. InvoiceDetailRequest: LineSpecialHandling (<Description>) before LineShipping (<InvoiceDetailShipping>),
	// GrossAmount before InvoiceDetailDiscount, and InvoiceDetailServiceItemReference inside InvoiceDetailServiceItem.
	invXML, err := cxml.Marshal(&cxml.Document{
		PayloadID:  "inv-dtd-1",
		Timestamp:  "2026-12-10T01:00:00Z",
		DTDVersion: "1.2.063",
		DocType:    cxml.DocInvoiceDetailRequest,
		Header:     hdr,
		Invoice: &cxml.Invoice{
			InvoiceID:        "INV-1",
			InvoiceDate:      "2026-12-10T01:00:00Z",
			Purpose:          "standard",
			Operation:        "new",
			Currency:         "USD",
			OrderID:          "PO-100",
			IsTaxInLine:      true,
			IsShippingInLine: true,
			Items: []cxml.InvoiceItem{
				{
					InvoiceLineNumber:        1,
					QuantityE4:               10000,
					UnitOfMeasure:            "KG",
					UnitPriceE4:              1000000,
					PriceBasisQuantityE4:     10000,
					ConversionFactorE4:       10000,
					Currency:                 "USD",
					SupplierPartID:           "MAT-1",
					Description:              "Steel",
					ReportedSubtotalMinor:    10000,
					HasTax:                   true,
					TaxMinor:                 800,
					LineSpecialHandlingMinor: 300,
					LineShippingMinor:        500,
					LineDiscountMinor:        200,
					HasGross:                 true,
					ReportedGrossMinor:       11600,
					HasNet:                   true,
					ReportedNetMinor:         11400,
				},
				{
					InvoiceLineNumber:     2,
					IsServiceItem:         true,
					QuantityE4:            20000,
					UnitOfMeasure:         "HUR",
					UnitPriceE4:           500000,
					Currency:              "USD",
					SupplierPartID:        "SVC-1",
					Description:           "Consulting",
					ReportedSubtotalMinor: 10000,
					HasGross:              true,
					ReportedGrossMinor:    10000,
					HasNet:                true,
					ReportedNetMinor:      10000,
				},
			},
			Summary: cxml.InvoiceSummary{
				Currency:              "USD",
				ReportedSubtotalMinor: 20000,
				TaxMinor:              800,
				HasNet:                true,
				ReportedNetMinor:      21400,
			},
		},
	})
	if err != nil {
		t.Fatalf("Marshal InvoiceDetailRequest: %v", err)
	}
	invStr := string(invXML)
	if strings.Contains(invStr, `="no"`) {
		t.Fatalf("InvoiceDetailLineIndicator must not emit ='no' attributes:\n%s", invStr)
	}
	shIdx := strings.Index(invStr, "<InvoiceDetailLineSpecialHandling>")
	shipIdx := strings.Index(invStr, "<InvoiceDetailLineShipping>")
	if shIdx < 0 || shipIdx < 0 || shIdx > shipIdx {
		t.Fatalf("expected SpecialHandling before LineShipping:\n%s", invStr)
	}
	if !strings.Contains(invStr, "<InvoiceDetailLineSpecialHandling>\n            <Description") || !strings.Contains(invStr, "<InvoiceDetailShipping>") {
		t.Fatalf("missing DTD-required children in SpecialHandling or LineShipping:\n%s", invStr)
	}
	grossIdx := strings.Index(invStr, "<GrossAmount>")
	discIdx := strings.Index(invStr, "<InvoiceDetailDiscount>")
	if grossIdx < 0 || discIdx < 0 || grossIdx > discIdx {
		t.Fatalf("expected GrossAmount before InvoiceDetailDiscount:\n%s", invStr)
	}
	if !strings.Contains(invStr, "<InvoiceDetailServiceItem ") || !strings.Contains(invStr, "<InvoiceDetailServiceItemReference ") {
		t.Fatalf("expected <InvoiceDetailServiceItemReference> inside <InvoiceDetailServiceItem>:\n%s", invStr)
	}
	if !strings.Contains(invStr, `<PriceBasisQuantity quantity="1" conversionFactor="1"><UnitOfMeasure>KG</UnitOfMeasure></PriceBasisQuantity>`) {
		t.Fatalf("expected KG UOM preserved in InvoiceDetailItem PriceBasisQuantity:\n%s", invStr)
	}
	rtInv, err := cxml.Parse(invXML, cxml.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse InvoiceDetailRequest round-trip: %v", err)
	}
	if len(rtInv.Invoice.Items) != 2 || !rtInv.Invoice.Items[1].IsServiceItem || rtInv.Invoice.Items[1].SupplierPartID != "SVC-1" {
		t.Fatalf("round-trip service item=%+v", rtInv.Invoice.Items)
	}
	if !rtInv.Invoice.Summary.Reconciled || rtInv.Invoice.Summary.ComputedNetMinor != 21400 {
		t.Fatalf("expected reconciled round-trip invoice net=21400, got reconciled=%v net=%d diags=%+v", rtInv.Invoice.Summary.Reconciled, rtInv.Invoice.Summary.ComputedNetMinor, rtInv.Diagnostics)
	}

	// 5. Header-level invoice emits isHeaderInvoice="yes" + InvoiceDetailOrderSummary
	hdrInvXML, err := cxml.Marshal(&cxml.Document{
		PayloadID:  "inv-hdr-1",
		Timestamp:  "2026-12-10T01:00:00Z",
		DTDVersion: "1.2.063",
		DocType:    cxml.DocInvoiceDetailRequest,
		Header:     hdr,
		Invoice: &cxml.Invoice{
			InvoiceID:     "INV-HDR-1",
			InvoiceDate:   "2026-12-10T01:00:00Z",
			Purpose:       "standard",
			Operation:     "new",
			IsHeaderLevel: true,
			Currency:      "USD",
			OrderID:       "PO-100",
			Summary: cxml.InvoiceSummary{
				Currency:              "USD",
				ReportedSubtotalMinor: 5000,
				TaxMinor:              0,
				HasNet:                true,
				ReportedNetMinor:      5000,
			},
		},
	})
	if err != nil {
		t.Fatalf("Marshal header InvoiceDetailRequest: %v", err)
	}
	hdrInvStr := string(hdrInvXML)
	if !strings.Contains(hdrInvStr, `<InvoiceDetailHeaderIndicator isHeaderInvoice="yes"/>`) || !strings.Contains(hdrInvStr, `<InvoiceDetailOrderSummary invoiceLineNumber="1">`) {
		t.Fatalf("expected isHeaderInvoice='yes' and InvoiceDetailOrderSummary:\n%s", hdrInvStr)
	}

	// 6. ShipControl emits CarrierIdentifier even when only TrackingNumber is set, and ShipmentIdentifier when only CarrierIdentifier is set
	snTrackOnly, err := cxml.Marshal(&cxml.Document{
		PayloadID:  "sn-1",
		Timestamp:  "2026-12-10T01:00:00Z",
		DTDVersion: "1.2.063",
		DocType:    cxml.DocShipNoticeRequest,
		Header:     hdr,
		ShipNotice: &cxml.ShipNotice{
			ShipmentID:     "ASN-1",
			NoticeDate:     "2026-12-10T01:00:00Z",
			OrderID:        "PO-100",
			TrackingNumber: "1Z999AA10123456784",
			Items:          []cxml.ShipNoticeItem{{LineNumber: 1, QuantityE4: 10000, UnitOfMeasure: "EA"}},
		},
	})
	if err != nil {
		t.Fatalf("Marshal ShipNotice tracking-only: %v", err)
	}
	if !strings.Contains(string(snTrackOnly), "<CarrierIdentifier ") || !strings.Contains(string(snTrackOnly), "<ShipmentIdentifier>1Z999AA10123456784</ShipmentIdentifier>") {
		t.Fatalf("expected CarrierIdentifier + ShipmentIdentifier in ShipControl:\n%s", snTrackOnly)
	}

	snCarrierOnly, err := cxml.Marshal(&cxml.Document{
		PayloadID:  "sn-2",
		Timestamp:  "2026-12-10T01:00:00Z",
		DTDVersion: "1.2.063",
		DocType:    cxml.DocShipNoticeRequest,
		Header:     hdr,
		ShipNotice: &cxml.ShipNotice{
			ShipmentID:        "ASN-2",
			NoticeDate:        "2026-12-10T01:00:00Z",
			OrderID:           "PO-100",
			CarrierDomain:     "SCAC",
			CarrierIdentifier: "UPSN",
			Items:             []cxml.ShipNoticeItem{{LineNumber: 1, QuantityE4: 10000, UnitOfMeasure: "EA"}},
		},
	})
	if err != nil {
		t.Fatalf("Marshal ShipNotice carrier-only: %v", err)
	}
	if !strings.Contains(string(snCarrierOnly), `<CarrierIdentifier domain="SCAC">UPSN</CarrierIdentifier>`) || !strings.Contains(string(snCarrierOnly), "<ShipmentIdentifier>ASN-2</ShipmentIdentifier>") {
		t.Fatalf("expected CarrierIdentifier + ShipmentIdentifier in carrier-only ShipControl:\n%s", snCarrierOnly)
	}
}
