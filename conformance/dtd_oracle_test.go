package conformance

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/dnoe/cxmllint/pkg/cxml"
)

func findDTDDir() string {
	candidates := []string{
		os.Getenv("CXML_DTD_DIR"),
		filepath.Join("..", "..", "cxmlhook", "internal", "e2e", "testdata", "schemas", "cxml"),
	}
	for _, dir := range candidates {
		if dir == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, "cXML.dtd")); err == nil {
			return dir
		}
	}
	return ""
}

func validateWithXmllintDTD(t *testing.T, xmllintPath, dtdDir, name string, rawXML []byte) {
	t.Helper()
	prolog, pErr := cxml.InspectProlog(rawXML)
	if pErr != nil {
		t.Fatalf("%s InspectProlog: %v", name, pErr)
	}
	dtdFile := prolog.DTDFile
	if dtdFile == "" {
		t.Fatalf("%s: missing DOCTYPE DTDFile", name)
	}
	dtdPath := filepath.Join(dtdDir, filepath.Base(dtdFile))
	if _, err := os.Stat(dtdPath); err != nil {
		t.Fatalf("%s: missing DTD %s: %v", name, dtdPath, err)
	}
	cmd := exec.Command(xmllintPath, "--noout", "--nonet", "--dtdvalid", dtdPath, "-")
	cmd.Stdin = bytes.NewReader(rawXML)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s failed xmllint (%s): %v\n%s\nXML:\n%s", name, filepath.Base(dtdPath), err, string(out), string(rawXML))
	}
}

func TestConformancePositiveFixturesAndMarshalAgainstOfficialDTDs(t *testing.T) {
	xmllintPath, err := exec.LookPath("xmllint")
	if err != nil {
		t.Skip("xmllint binary not installed")
	}
	dtdDir := findDTDDir()
	if dtdDir == "" {
		t.Skip("official cXML 1.2 DTD directory not available")
	}

	re := regexp.MustCompile(`^(0[1-9]|1[0-6])_.*\.(xml|mime)$`)
	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !re.MatchString(e.Name()) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("testdata", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		xmlBytes := raw
		if strings.HasSuffix(e.Name(), ".mime") {
			doc, parseErr := cxml.ParseEnvelope("multipart/related; boundary=CXMLBOUNDARY2026", raw, cxml.ParseOptions{})
			if parseErr != nil {
				t.Fatalf("%s Parse MIME: %v", e.Name(), parseErr)
			}
			marshaled, mErr := cxml.Marshal(doc)
			if mErr != nil {
				t.Fatalf("%s Marshal MIME: %v", e.Name(), mErr)
			}
			validateWithXmllintDTD(t, xmllintPath, dtdDir, e.Name()+" (marshaled)", marshaled)
			// Also extract raw XML part from multipart body
			idx := bytes.Index(raw, []byte("<?xml"))
			end := bytes.Index(raw, []byte("</cXML>"))
			if idx < 0 || end < 0 {
				t.Fatalf("%s: cannot locate XML part", e.Name())
			}
			xmlBytes = raw[idx : end+len("</cXML>")]
		}
		validateWithXmllintDTD(t, xmllintPath, dtdDir, e.Name(), xmlBytes)

		doc, pErr := cxml.Parse(xmlBytes, cxml.ParseOptions{})
		if pErr != nil {
			t.Fatalf("%s Parse: %v", e.Name(), pErr)
		}
		for _, d := range doc.Diagnostics {
			if d.Code == "ERR_DTD_DOCTYPE_MISMATCH" || d.Code == "WARN_DTD_LINE_INDICATOR" {
				t.Fatalf("%s unexpected DTD diagnostic: %+v", e.Name(), d)
			}
		}
		marshaled, mErr := cxml.Marshal(doc)
		if mErr != nil {
			t.Fatalf("%s Marshal: %v", e.Name(), mErr)
		}
		validateWithXmllintDTD(t, xmllintPath, dtdDir, e.Name()+" (roundtrip)", marshaled)
	}

	// Verify RunBuyerSimulation requests pass xmllint DTD validation.
	var mu sync.Mutex
	var captured [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		captured = append(captured, body)
		mu.Unlock()
		doc, pErr := cxml.Parse(body, cxml.ParseOptions{})
		if pErr != nil {
			http.Error(w, pErr.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		switch doc.DocType {
		case cxml.DocProfileRequest:
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd"><cXML payloadID="r1" timestamp="2026-12-10T01:00:00Z"><Response><Status code="200" text="OK"/><ProfileResponse><Transaction requestName="OrderRequest"><URL>https://example.com/cxml</URL></Transaction></ProfileResponse></Response></cXML>`))
		case cxml.DocPunchOutSetupRequest:
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd"><cXML payloadID="r2" timestamp="2026-12-10T01:00:00Z"><Response><Status code="200" text="OK"/><PunchOutSetupResponse><StartPage><URL>https://example.com/punchout/start</URL></StartPage></PunchOutSetupResponse></Response></cXML>`))
		default:
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd"><cXML payloadID="r3" timestamp="2026-12-10T01:00:00Z"><Response><Status code="200" text="OK"/></Response></cXML>`))
		}
	}))
	defer srv.Close()

	simRes, err := RunBuyerSimulation(SimConfig{
		TargetURL:    srv.URL,
		BuyerID:      "BUYER-SIM",
		SupplierID:   "SUPP-SIM",
		SharedSecret: "sim-secret",
	})
	if err != nil {
		b, _ := json.Marshal(simRes)
		t.Fatalf("RunBuyerSimulation failed: %v (%s)", err, string(b))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(captured) != 3 {
		t.Fatalf("expected 3 captured simulation payloads, got %d", len(captured))
	}
	for i, raw := range captured {
		validateWithXmllintDTD(t, xmllintPath, dtdDir, "sim-step-"+string(rune('1'+i)), raw)
	}
}
