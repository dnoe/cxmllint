package oci_test

import (
	"net/url"
	"testing"

	"github.com/dnoe/cxmllint/pkg/oci"
)

func TestNIT_CTA_OCIIndexDiagnostics(t *testing.T) {
	vals := url.Values{
		"NEW_ITEM-DESCRIPTION[0]": {"Zero"},
		"NEW_ITEM-QUANTITY[0]":    {"1"},
		"NEW_ITEM-PRICE[0]":       {"5.00"},
		"NEW_ITEM-DESCRIPTION[1]": {"One"},
		"NEW_ITEM-QUANTITY[1]":    {"1"},
		"NEW_ITEM-PRICE[1]":       {"5.00"},
		"NEW_ITEM-DESCRIPTION[3]": {"Three"},
		"NEW_ITEM-QUANTITY[3]":    {"-1"},
		"NEW_ITEM-PRICE[3]":       {"5.00"},
	}
	items, parseDiags, err := oci.ParseCartFormWithDiagnostics(vals)
	if err == nil {
		t.Fatalf("expected error for negative quantity on [3], got items=%+v", items)
	}
	hasZero := false
	for _, d := range parseDiags {
		if d.Code == "ERR_OCI_ZERO_INDEX" {
			hasZero = true
		}
	}
	if !hasZero {
		t.Fatalf("expected ERR_OCI_ZERO_INDEX diagnostic, got %+v", parseDiags)
	}

	vals["NEW_ITEM-QUANTITY[3]"] = []string{"2"}
	items, parseDiags, err = oci.ParseCartFormWithDiagnostics(vals)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	diags := append(parseDiags, oci.AuditCart(items, "5.0")...)
	hasGap := false
	for _, d := range diags {
		if d.Code == "WARN_OCI_INDEX_GAP" && d.Line == 3 {
			hasGap = true
		}
	}
	if !hasGap {
		t.Fatalf("expected WARN_OCI_INDEX_GAP at line 3, got %+v", diags)
	}
}
