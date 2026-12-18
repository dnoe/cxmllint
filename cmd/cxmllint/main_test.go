package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIAndMCP(t *testing.T) {
	// 1. MCP tools/list includes inputSchema and cxml_check reports valid=false on math mismatch.
	mismatchXML := `<?xml version="1.0" encoding="UTF-8"?>` +
		`<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd">` +
		`<cXML payloadID="p1" timestamp="2026-12-10T00:00:00Z">` +
		`<Header><From><Credential domain="DUNS"><Identity>1</Identity></Credential></From><To><Credential domain="DUNS"><Identity>2</Identity></Credential></To><Sender><Credential domain="DUNS"><Identity>1</Identity><SharedSecret>SECRET-DO-NOT-PRINT</SharedSecret></Credential></Sender></Header>` +
		`<Request><OrderRequest><OrderRequestHeader orderID="PO1" orderDate="2026-12-10"><Total><Money currency="USD">99.99</Money></Total></OrderRequestHeader><ItemOut quantity="1" lineNumber="1"><ItemID><SupplierPartID>A</SupplierPartID></ItemID><ItemDetail><UnitPrice><Money currency="USD">10.00</Money></UnitPrice><Description xml:lang="en">A</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail></ItemOut></OrderRequest></Request></cXML>`

	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mustMarshalJSON(map[string]any{
			"jsonrpc": "2.0",
			"id":      2,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "cxml_check",
				"arguments": map[string]any{"xml": mismatchXML},
			},
		}),
		mustMarshalJSON(map[string]any{
			"jsonrpc": "2.0",
			"id":      3,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "cxml_check",
				"arguments": map[string]any{"xml": "<not-valid"},
			},
		}),
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"mcp"}, strings.NewReader(strings.Join(reqs, "\n")+"\n"), &stdout, &stderr, &http.Client{})
	if code != 0 {
		t.Fatalf("mcp exit=%d stderr=%s", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 MCP responses, got %d:\n%s", len(lines), stdout.String())
	}
	var listResp struct {
		Result struct {
			Tools []struct {
				Name        string         `json:"name"`
				InputSchema map[string]any `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &listResp); err != nil {
		t.Fatal(err)
	}
	for _, tool := range listResp.Result.Tools {
		if len(tool.InputSchema) == 0 {
			t.Fatalf("MCP tool %s missing inputSchema", tool.Name)
		}
	}

	var checkResp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	_ = json.Unmarshal([]byte(lines[1]), &checkResp)
	var checkBody map[string]any
	_ = json.Unmarshal([]byte(checkResp.Result.Content[0].Text), &checkBody)
	if checkBody["valid"] != false {
		t.Fatalf("expected cxml_check valid=false on math mismatch, got %v", checkBody["valid"])
	}

	var errResp struct {
		Result struct {
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	_ = json.Unmarshal([]byte(lines[2]), &errResp)
	if !errResp.Result.IsError {
		t.Fatalf("expected isError=true on malformed cxml_check")
	}

	// 2. check --json never leaks SharedSecret.
	var chkOut, chkErr bytes.Buffer
	_ = run([]string{"check", "--json"}, strings.NewReader(mismatchXML), &chkOut, &chkErr, &http.Client{})
	if strings.Contains(chkOut.String(), "SECRET-DO-NOT-PRINT") {
		t.Fatalf("check --json leaked SharedSecret: %s", chkOut.String())
	}

	// 3. Reject non-HTTPS remote endpoint for API calls.
	t.Setenv("CXMLHOOK_API_KEY", "cxl_test_abc")
	var apiOut, apiErr bytes.Buffer
	apiCode := run([]string{"parse", "--api", "--endpoint", "http://api.cxmlhook.dev"}, strings.NewReader("<cXML/>"), &apiOut, &apiErr, &http.Client{})
	if apiCode != 2 || !strings.Contains(apiErr.String(), "non-HTTPS") {
		t.Fatalf("expected non-HTTPS rejection (code=2), got code=%d stderr=%s", apiCode, apiErr.String())
	}

	// 4. MCP ping and >16 MiB oversized line recovery.
	oversized := strings.Repeat("A", (16<<20)+128)
	mcpIn := "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n" +
		oversized + "\n" +
		"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n"
	var mcpOut, mcpErr bytes.Buffer
	mcpCode := run([]string{"mcp"}, strings.NewReader(mcpIn), &mcpOut, &mcpErr, &http.Client{})
	if mcpCode != 0 {
		t.Fatalf("mcp recovery exit=%d stderr=%s", mcpCode, mcpErr.String())
	}
	mcpLines := strings.Split(strings.TrimSpace(mcpOut.String()), "\n")
	if len(mcpLines) != 3 {
		t.Fatalf("expected 3 MCP responses after oversized line recovery, got %d:\n%s", len(mcpLines), mcpOut.String())
	}
	if !strings.Contains(mcpLines[0], `"id":1`) || !strings.Contains(mcpLines[0], `"result":{}`) {
		t.Fatalf("unexpected ping response: %s", mcpLines[0])
	}
	if !strings.Contains(mcpLines[1], `-32600`) {
		t.Fatalf("expected -32600 oversized error response, got: %s", mcpLines[1])
	}
	if !strings.Contains(mcpLines[2], `"id":2`) || !strings.Contains(mcpLines[2], `"result":{}`) {
		t.Fatalf("expected ping 2 to succeed after oversized frame, got: %s", mcpLines[2])
	}

	// 5. parse --api --content-type forwards multipart Content-Type header.
	var gotCT string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()
	apiOut.Reset()
	apiErr.Reset()
	ctVal := `multipart/related; boundary="b1"`
	apiCode = run([]string{"parse", "--api", "--endpoint", ts.URL, "--content-type", ctVal}, strings.NewReader("--b1--"), &apiOut, &apiErr, ts.Client())
	if apiCode != 0 || gotCT != ctVal {
		t.Fatalf("parse --api --content-type failed: code=%d gotCT=%q stderr=%s", apiCode, gotCT, apiErr.String())
	}

	// 6. redact --content-type unpacks multipart/related envelopes.
	mpBody := "--b1\r\nContent-Type: text/xml; charset=utf-8\r\n\r\n" + mismatchXML + "\r\n--b1--\r\n"
	var redOut, redErr bytes.Buffer
	redCode := run([]string{"redact", "--content-type", ctVal}, strings.NewReader(mpBody), &redOut, &redErr, &http.Client{})
	if redCode != 0 {
		t.Fatalf("redact --content-type failed: code=%d stderr=%s", redCode, redErr.String())
	}
	if strings.Contains(redOut.String(), "SECRET-DO-NOT-PRINT") || !strings.Contains(redOut.String(), "REDACTED-SECRET") {
		t.Fatalf("unexpected multipart redact output:\n%s", redOut.String())
	}
}

func mustMarshalJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestNIT822FlagPermutationMultiFileOCIAndFormatting(t *testing.T) {
	dir := t.TempDir()
	validXMLPath := filepath.Join(dir, "valid.xml")
	badXMLPath := filepath.Join(dir, "bad.xml")
	ociPath := filepath.Join(dir, "cart.oci")
	outRedactPath := filepath.Join(dir, "safe.xml")

	validXML := `<?xml version="1.0" encoding="UTF-8"?>` +
		`<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd">` +
		`<cXML payloadID="ok-1" timestamp="2026-12-10T01:00:00Z">` +
		`<Header><From><Credential domain="DUNS"><Identity>1</Identity></Credential></From><To><Credential domain="DUNS"><Identity>2</Identity></Credential></To><Sender><Credential domain="DUNS"><Identity>1</Identity><SharedSecret>SECRET-VAL</SharedSecret></Credential><UserAgent>Test</UserAgent></Sender></Header>` +
		`<Request><OrderRequest><OrderRequestHeader orderID="PO1" orderDate="2026-12-10"><Total><Money currency="USD">10.00</Money></Total><BillTo><Address><Name xml:lang="en">AP</Name></Address></BillTo></OrderRequestHeader><ItemOut quantity="1" lineNumber="1"><ItemID><SupplierPartID>A</SupplierPartID></ItemID><ItemDetail><UnitPrice><Money currency="USD">10.00</Money></UnitPrice><Description xml:lang="en">A</Description><UnitOfMeasure>EA</UnitOfMeasure></ItemDetail></ItemOut></OrderRequest></Request></cXML>`
	badXML := strings.ReplaceAll(validXML, "<Money currency=\"USD\">10.00</Money></Total>", "<Money currency=\"USD\">99.00</Money></Total>")
	ociRaw := "HOOK_URL=https://sap.example.com/oci\nOCI_VERSION=4.0\nNEW_ITEM-DESCRIPTION[1]=Safety Helmet\nNEW_ITEM-QUANTITY[1]=2\nNEW_ITEM-UNIT[1]=EACH\nNEW_ITEM-PRICE[1]=0.00255\nNEW_ITEM-CURRENCY[1]=USD\n"

	for path, body := range map[string]string{validXMLPath: validXML, badXMLPath: badXML, ociPath: ociRaw} {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Trailing flags: redact file.xml -o out.xml
	var out, errBuf bytes.Buffer
	if code := run([]string{"redact", validXMLPath, "-o", outRedactPath}, strings.NewReader(""), &out, &errBuf, &http.Client{}); code != 0 {
		t.Fatalf("redact trailing -o failed: code=%d stderr=%s", code, errBuf.String())
	}
	redactedBytes, err := os.ReadFile(outRedactPath)
	if err != nil {
		t.Fatalf("expected %s to be written: %v", outRedactPath, err)
	}
	if strings.Contains(string(redactedBytes), "SECRET-VAL") || !strings.Contains(string(redactedBytes), "REDACTED-SECRET") {
		t.Fatalf("unexpected redacted file content:\n%s", string(redactedBytes))
	}

	// 2. Trailing flags: explain HUR --json
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"explain", "HUR", "--json"}, strings.NewReader(""), &out, &errBuf, &http.Client{}); code != 0 {
		t.Fatalf("explain trailing --json failed: code=%d stderr=%s", code, errBuf.String())
	}
	var expJSON map[string]any
	if err := json.Unmarshal(out.Bytes(), &expJSON); err != nil || expJSON["query"] != "HUR" {
		t.Fatalf("unexpected explain JSON: %s (%v)", out.String(), err)
	}

	// 3. Reject multiple positional args in redact/parse
	errBuf.Reset()
	if code := run([]string{"redact", validXMLPath, badXMLPath}, strings.NewReader(""), &out, &errBuf, &http.Client{}); code != 2 {
		t.Fatalf("expected code=2 on extra redact file arg, got %d", code)
	}

	// 4. Multi-file check: valid + bad must exit 1 and check file #2.
	out.Reset()
	errBuf.Reset()
	code := run([]string{"check", validXMLPath, badXMLPath}, strings.NewReader(""), &out, &errBuf, &http.Client{})
	if code != 1 {
		t.Fatalf("multi-file check with bad second file exited %d, want 1", code)
	}
	if strings.Contains(out.String(), "(line 0)") || !strings.Contains(out.String(), "OrderRequestHeader.Total") {
		t.Fatalf("diagnostic formatting did not omit (line 0) or include Field:\n%s", out.String())
	}

	// 5. .oci check (warnings only, 5dp price allowed, item line N shown without XML line=0)
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", ociPath}, strings.NewReader(""), &out, &errBuf, &http.Client{})
	if code != 0 {
		t.Fatalf("oci check exited %d, stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	if !strings.Contains(out.String(), "WARN_OCI_FIELD_TRUNCATED") || !strings.Contains(out.String(), "item line 1") {
		t.Fatalf("expected WARN_OCI_FIELD_TRUNCATED with item line 1 in:\n%s", out.String())
	}
}
