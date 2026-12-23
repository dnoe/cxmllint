package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestNIT_CTB_PermuteFlagsTrailingValueFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := cmdCheck([]string{"order.xml", "--rounding"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2 for trailing value flag, got %d (stderr=%q)", code, stderr.String())
	}
}

func TestNIT_CTB_MCPJSONRPCValidation(t *testing.T) {
	in := `[{"jsonrpc":"2.0","id":1,"method":"ping"}]` + "\n" +
		`{"jsonrpc":"1.0","id":2,"method":"ping"}` + "\n"
	var stdout, stderr bytes.Buffer
	_ = cmdMCP(strings.NewReader(in), &stdout, &stderr)
	out := stdout.String()
	if !strings.Contains(out, "-32600") {
		t.Fatalf("expected -32600 errors for batch and non-2.0 requests, got: %s", out)
	}
}
