package oci_test

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/dnoe/cxmllint/pkg/cxml"
	"github.com/dnoe/cxmllint/pkg/oci"
)

func TestOCIOverflowPreservationAndMultiLongText(t *testing.T) {
	items := []oci.CartItem{{
		LineNumber:  1,
		Description: "1234567890123456789012345678901234567890-OVERFLOW-60-CHARS",
		LongText:    "Existing detailed spec",
		QuantityE4:  10000,
		UnitPriceE4: 100000,
		PriceUnit:   1,
		Currency:    "USD",
		Unit:        "EA",
		VendorMat:   "SKU-1",
	}}
	_, fields, diags, err := oci.MarshalCartForm("https://sap.example.com/oci", items, "4.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(diags) != 1 || diags[0].Code != "WARN_OCI_DESC_TRUNCATED_40" {
		t.Fatalf("expected WARN_OCI_DESC_TRUNCATED_40, got %+v", diags)
	}
	lt := fields["NEW_ITEM-LONGTEXT_1:132[]"]
	if !strings.Contains(lt, "OVERFLOW-60-CHARS") || !strings.Contains(lt, "Existing detailed spec") {
		t.Fatalf("expected full description + existing longtext preserved, got %q", lt)
	}

	// OCI 5.0 truncation (>255 runes) must emit WARN_OCI_DESC_TRUNCATED_255.
	items5 := []oci.CartItem{{
		LineNumber:  1,
		Description: strings.Repeat("X", 265),
		QuantityE4:  10000,
		UnitPriceE4: 10000,
	}}
	_, _, diags5, err := oci.MarshalCartForm("https://sap.example.com/oci", items5, "5.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(diags5) != 1 || diags5[0].Code != "WARN_OCI_DESC_TRUNCATED_255" {
		t.Fatalf("expected WARN_OCI_DESC_TRUNCATED_255, got %+v", diags5)
	}

	// Multi-value NEW_ITEM-LONGTEXT_1:132[] joining.
	vals := url.Values{}
	vals.Add("NEW_ITEM-DESCRIPTION[1]", "Bolt")
	vals.Add("NEW_ITEM-QUANTITY[1]", "1")
	vals.Add("NEW_ITEM-PRICE[1]", "2.00")
	vals.Add("NEW_ITEM-LONGTEXT_1:132[]", "Part one")
	vals.Add("NEW_ITEM-LONGTEXT_1:132[]", "Part two")
	parsed, err := oci.ParseCartForm(vals)
	if err != nil {
		t.Fatal(err)
	}
	if parsed[0].LongText != "Part one\nPart two" {
		t.Fatalf("joined LongText = %q, want %q", parsed[0].LongText, "Part one\nPart two")
	}
}

func TestSetupRequestPasswordRedactedInJSON(t *testing.T) {
	req := oci.SetupRequest{
		HookURL:  "https://buyer.example.com/oci/return",
		Username: "buyer1",
		Password: "top-secret-password",
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "top-secret") || strings.Contains(string(b), `"password"`) {
		t.Fatalf("Password leaked in JSON marshal: %s", string(b))
	}

	var decoded oci.SetupRequest
	if err := json.Unmarshal([]byte(`{"hook_url":"https://buyer.example.com/oci/return","password":"p"}`), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Password != "p" || decoded.HookURL != "https://buyer.example.com/oci/return" {
		t.Fatalf("unexpected Unmarshal result: %+v", decoded)
	}
}

func TestHighPrecisionPriceRoundTripAndValidation(t *testing.T) {
	_, priceE8, _, _, err := cxml.ParseUnitPriceFlexible("0.00255")
	if err != nil {
		t.Fatal(err)
	}
	items := []oci.CartItem{{
		LineNumber:  1,
		Description: "Micro Resistor",
		QuantityE4:  100000,
		UnitPriceE8: priceE8,
		UnitPriceE4: priceE8 / 10000,
		Currency:    "USD",
		Unit:        "EA",
		VendorMat:   strings.Repeat("V", 45),
		MatGroup:    "12345678901",
	}}
	htmlDoc, fields, diags, err := oci.MarshalCartForm("https://sap.example.com/oci", items, "4.0")
	if err != nil {
		t.Fatalf("MarshalCartForm unexpected error: %v", err)
	}
	if !strings.Contains(htmlDoc, `enctype="application/x-www-form-urlencoded"`) || !strings.Contains(htmlDoc, `accept-charset="UTF-8"`) {
		t.Fatalf("missing enctype or accept-charset on OCI form:\n%s", htmlDoc)
	}
	if fields["NEW_ITEM-PRICE[1]"] != "0.00255" {
		t.Fatalf("NEW_ITEM-PRICE[1] = %q, want 0.00255", fields["NEW_ITEM-PRICE[1]"])
	}
	var sawVendorTrunc, sawMatTrunc bool
	for _, d := range diags {
		if d.Code == "WARN_OCI_FIELD_TRUNCATED" && d.Field == "NEW_ITEM-VENDORMAT[1]" {
			sawVendorTrunc = true
		}
		if d.Code == "WARN_OCI_FIELD_TRUNCATED" && d.Field == "NEW_ITEM-MATGROUP[1]" {
			sawMatTrunc = true
		}
	}
	if !sawVendorTrunc || !sawMatTrunc {
		t.Fatalf("expected WARN_OCI_FIELD_TRUNCATED for VENDORMAT and MATGROUP, got %+v", diags)
	}

	vals := url.Values{}
	for k, v := range fields {
		vals.Set(k, v)
	}
	parsed, err := oci.ParseCartForm(vals)
	if err != nil {
		t.Fatalf("ParseCartForm failed on 5-decimal price: %v", err)
	}
	if len(parsed) != 1 || parsed[0].UnitPriceE8 != priceE8 || parsed[0].UnitPrice != "0.00255" {
		t.Fatalf("round-trip mismatch: %+v", parsed)
	}
	b, err := json.Marshal(parsed[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"unit_price_e8":255000`) {
		t.Fatalf("expected unit_price_e8 in JSON: %s", string(b))
	}

	// Non-positive quantity and negative price must be rejected in both directions.
	if _, _, _, err := oci.MarshalCartForm("https://sap.example.com/oci", []oci.CartItem{{Description: "X", QuantityE4: 0, UnitPriceE4: 1000}}, "4.0"); err == nil {
		t.Fatalf("expected MarshalCartForm error for zero quantity")
	}
	if _, _, _, err := oci.MarshalCartForm("https://sap.example.com/oci", []oci.CartItem{{Description: "X", QuantityE4: 10000, UnitPriceE8: -1}}, "4.0"); err == nil {
		t.Fatalf("expected MarshalCartForm error for negative UnitPriceE8")
	}
	badQty := url.Values{"NEW_ITEM-DESCRIPTION[1]": {"X"}, "NEW_ITEM-QUANTITY[1]": {"0"}, "NEW_ITEM-PRICE[1]": {"1.00"}}
	if _, err := oci.ParseCartForm(badQty); err == nil {
		t.Fatalf("expected ParseCartForm error for zero quantity")
	}
	badPrice := url.Values{"NEW_ITEM-DESCRIPTION[1]": {"X"}, "NEW_ITEM-QUANTITY[1]": {"1"}, "NEW_ITEM-PRICE[1]": {"-0.0001"}}
	if _, err := oci.ParseCartForm(badPrice); err == nil {
		t.Fatalf("expected ParseCartForm error for negative price")
	}
}
