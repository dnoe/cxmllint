package dict_test

import (
	"testing"

	"github.com/dnoe/cxmllint/pkg/dict"
)

func TestExplainAndLookups(t *testing.T) {
	if e, ok := dict.LookupStatusCode("406"); !ok || e.Name != "Not Acceptable" {
		t.Fatalf("unexpected status lookup: %+v, ok=%v", e, ok)
	}
	if e, ok := dict.LookupUOM("c62"); !ok || e.Code != "C62" {
		t.Fatalf("unexpected UOM lookup: %+v, ok=%v", e, ok)
	}
	if e, ok := dict.LookupUNSPSC("43211500"); !ok || e.Name != "Computers" {
		t.Fatalf("unexpected UNSPSC lookup: %+v, ok=%v", e, ok)
	}
	if e, ok := dict.LookupUNSPSC("41999999"); !ok || e.Code != "41999999" {
		t.Fatalf("unexpected segment fallback UNSPSC lookup: %+v, ok=%v", e, ok)
	}
	if got := dict.Explain("CostCenter"); len(got) == 0 {
		t.Fatalf("expected Explain(\"CostCenter\") matches")
	}
}
