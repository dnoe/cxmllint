package oci_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/dnoe/cxmllint/pkg/cxml"
	"github.com/dnoe/cxmllint/pkg/oci"
)

func FuzzParseAndMarshalOCI(f *testing.F) {
	f.Add("https://sap.example.com/sap/bc/oci?HOOK=1", "4.0", "Industrial Safety Helmet with Extended Ratchet Suspension and Visor", "2.5", "45.50", "USD", "EA", "SKU-987")
	f.Add("https://sap.example.com/oci", "5.0", "Standard Bolt", "100", "0.2500", "EUR", "PC", "BOLT-M8")
	f.Add("https://sap.example.com/oci", "4.0", "Micro Pin", "10", "0.00255", "USD", "EA", "PIN-5DP")

	f.Fuzz(func(t *testing.T, hookURL, version, desc, qtyStr, priceStr, cur, unit, sku string) {
		vals := url.Values{}
		vals.Set("HOOK_URL", hookURL)
		vals.Set("OCI_VERSION", version)
		_, _ = oci.ParseSetupParams(vals)

		qtyE4, errQ := cxml.ParseDecimalE4(qtyStr)
		priceE4, priceE8, _, _, errP := cxml.ParseUnitPriceFlexible(priceStr)
		if errQ != nil || errP != nil {
			return
		}
		items := []oci.CartItem{{
			LineNumber:  1,
			Description: desc,
			QuantityE4:  qtyE4,
			UnitPriceE8: priceE8,
			UnitPriceE4: priceE4,
			Currency:    cur,
			Unit:        unit,
			VendorMat:   sku,
		}}
		htmlDoc, fields, _, err := oci.MarshalCartForm(hookURL, items, version)
		if err != nil {
			return
		}
		if !strings.Contains(htmlDoc, "<form") {
			t.Fatalf("expected <form in HTML output")
		}
		formVals := url.Values{}
		for k, v := range fields {
			formVals.Set(k, v)
		}
		parsed, err := oci.ParseCartForm(formVals)
		if err != nil {
			t.Fatalf("ParseCartForm failed on MarshalCartForm output: %v", err)
		}
		if len(parsed) != 1 || parsed[0].QuantityE4 != qtyE4 || parsed[0].UnitPriceE8 != priceE8 {
			t.Fatalf("OCI round-trip mismatch: got %+v, want qty=%d priceE8=%d", parsed, qtyE4, priceE8)
		}
	})
}
