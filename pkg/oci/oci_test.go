package oci_test

import (
	"net/url"
	"strings"
	"testing"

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
