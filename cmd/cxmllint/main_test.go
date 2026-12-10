package main

import (
	"bytes"
	"encoding/json"
	"net/http"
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
}

func mustMarshalJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
