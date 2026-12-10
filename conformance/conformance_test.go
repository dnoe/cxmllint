package conformance_test

import (
	"testing"

	"github.com/dnoe/cxmllint/conformance"
)

func TestGoldenSampleConformance(t *testing.T) {
	rep, err := conformance.RunOffline(conformance.Config{})
	if err != nil {
		t.Fatalf("RunOffline: %v", err)
	}
	if rep.Passed < 20 {
		t.Fatalf("expected >= 20 golden fixtures, got passed=%d failed=%d", rep.Passed, rep.Failed)
	}
	for _, r := range rep.Results {
		if r.Status != "pass" {
			t.Errorf("golden fixture %s FAILED: %s", r.Name, r.Message)
		}
	}
}
