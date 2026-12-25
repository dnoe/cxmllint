package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dnoe/cxmllint/conformance"
	"github.com/dnoe/cxmllint/pkg/cxml"
	"github.com/dnoe/cxmllint/pkg/dict"
	"github.com/dnoe/cxmllint/pkg/oci"
	"github.com/dnoe/cxmllint/pkg/redact"
)

var (
	version = "0.1.14"
	commit  = "dev"
)

const defaultAPIEndpoint = "https://api.cxmlhook.dev"

func noRedirectHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, noRedirectHTTPClient()))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, httpClient *http.Client) int {
	if httpClient == nil {
		httpClient = noRedirectHTTPClient()
	}
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "-v", "--version", "version":
		fmt.Fprintf(stdout, "cxmllint %s (%s)\n", version, commit)
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "check":
		return cmdCheck(args[1:], stdin, stdout, stderr)
	case "explain":
		return cmdExplain(args[1:], stdout, stderr)
	case "redact":
		return cmdRedact(args[1:], stdin, stdout, stderr)
	case "sim":
		return cmdSim(args[1:], stdout, stderr, httpClient)
	case "parse":
		return cmdParseAPI(args[1:], stdin, stdout, stderr, httpClient)
	case "generate":
		return cmdGenerateAPI(args[1:], stdin, stdout, stderr, httpClient)
	case "mcp":
		return cmdMCP(stdin, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "cxmllint: unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `cxmllint — Zero-dependency cXML 1.2 & SAP OCI validator, procurement dictionary, secret redactor, virtual buyer & MCP server

Usage:
  cxmllint check [--json] [--rounding half_up|half_even] [--content-type CT] [file...]
  cxmllint explain [--json] <query>
  cxmllint redact [--salt STR] [--content-type CT] [-o out] [file]
  cxmllint sim --url URL [--secret SECRET | --secret-file FILE] [--buyer ID] [--supplier ID] [--return-url URL] [--json]
  cxmllint parse --api [--profile NAME] [--content-type CT] [--endpoint URL] [--spend-cap USD] [file]
  cxmllint generate --api [--profile NAME] [--endpoint URL] [--spend-cap USD] [file.json]
  cxmllint mcp
  cxmllint version

Exit codes:
  0  Valid / success
  1  Structural, exact int64 math, currency, or XML DTD/XXE security error
  2  CLI usage or I/O error
  3  API spend cap reached (429) or invalid/missing API key (401)`)
}

type boolFlagger interface {
	IsBoolFlag() bool
}

func permuteFlags(fs *flag.FlagSet, args []string) []string {
	var flags []string
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			if !strings.Contains(a, "=") {
				name := strings.TrimLeft(a, "-")
				if f := fs.Lookup(name); f != nil {
					if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
						continue
					}
					if i+1 < len(args) {
						next := args[i+1]
						if next == "--" {
							// Keep the flag with no argument so fs.Parse reports missing arg instead of consuming "--".
							continue
						}
						i++
						flags = append(flags, next)
					} else {
						// Trailing value-taking flag with no value: let fs.Parse fail with exit 2 instead of reading stdin.
						pos = nil
						return flags
					}
				}
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func readLimitedReader(r io.Reader, label string) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, cxml.MaxTotalEnvelopeMi+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > cxml.MaxTotalEnvelopeMi {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", cxml.ErrTooLarge, label, cxml.MaxTotalEnvelopeMi)
	}
	return raw, nil
}

func readFileLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimitedReader(f, fmt.Sprintf("file %q", path))
}

func readInput(args []string, stdin io.Reader) ([]byte, error) {
	if len(args) > 1 {
		return nil, fmt.Errorf("expected at most 1 input file, got %d (%s)", len(args), strings.Join(args, ", "))
	}
	if len(args) == 0 || args[0] == "-" {
		return readLimitedReader(stdin, "input")
	}
	return readFileLimited(args[0])
}

func formatDiagnosticLine(d cxml.Diagnostic) string {
	var loc []string
	if d.Line > 0 {
		loc = append(loc, fmt.Sprintf("item line %d", d.Line))
	}
	if f := strings.TrimSpace(d.Field); f != "" {
		loc = append(loc, f)
	}
	suffix := ""
	if len(loc) > 0 {
		suffix = " (" + strings.Join(loc, ", ") + ")"
	}
	return fmt.Sprintf("  [%s] %s%s: %s", strings.ToUpper(d.Severity), d.Code, suffix, d.Message)
}

func isOCIInput(label string, raw []byte) bool {
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(label)), ".oci") {
		return true
	}
	s := strings.TrimSpace(string(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})))
	if s == "" || strings.HasPrefix(s, "<") || strings.HasPrefix(s, "--") {
		return false
	}
	return strings.Contains(s, "HOOK_URL=") || strings.Contains(s, "NEW_ITEM-")
}

func parseOCIKeyValues(raw []byte) url.Values {
	vals := url.Values{}
	s := strings.TrimSpace(string(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})))
	if s == "" {
		return vals
	}
	// If input contains '&' without newlines (or looks like application/x-www-form-urlencoded),
	// decode via url.ParseQuery so percent-encoded brackets (%5B1%5D) and '+' spaces work cleanly.
	if !strings.Contains(s, "\n") && (strings.Contains(s, "&") || strings.Contains(strings.ToUpper(s), "%5B")) {
		if q, err := url.ParseQuery(s); err == nil && len(q) > 0 {
			return q
		}
	}
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if k, v, ok := strings.Cut(t, "="); ok {
			vals.Add(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	return vals
}

func hasOCIKey(vals url.Values, prefix string) bool {
	upperPrefix := strings.ToUpper(prefix)
	for k := range vals {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(k)), upperPrefix) {
			return true
		}
	}
	return false
}

func checkSinglePayload(label string, raw []byte, opts cxml.ParseOptions, contentType string) (int, map[string]any, string, []cxml.Diagnostic, error) {
	if contentType == "" && isOCIInput(label, raw) {
		vals := parseOCIKeyValues(raw)
		hasSetup := hasOCIKey(vals, "HOOK_URL")
		hasCart := hasOCIKey(vals, "NEW_ITEM-")
		var setup *oci.SetupRequest
		var items []oci.CartItem
		var err error
		if hasSetup {
			setup, err = oci.ParseSetupParams(vals)
			if err != nil {
				return 1, map[string]any{"valid": false, "kind": "oci", "error": err.Error()}, "", nil, err
			}
		}
		var parseDiags []cxml.Diagnostic
		if hasCart {
			items, parseDiags, err = oci.ParseCartFormWithDiagnostics(vals)
			if err != nil {
				payload := map[string]any{"valid": false, "kind": "oci", "error": err.Error()}
				if len(parseDiags) > 0 {
					payload["diagnostics"] = parseDiags
				}
				return 1, payload, "", parseDiags, err
			}
		}
		if !hasSetup && !hasCart {
			err = fmt.Errorf("no HOOK_URL or NEW_ITEM-*[n] SAP OCI fields found")
			return 1, map[string]any{"valid": false, "kind": "oci", "error": err.Error()}, "", nil, err
		}
		ver := ""
		if setup != nil {
			ver = setup.OCIVersion
		}
		diags := append(parseDiags, oci.AuditCart(items, ver)...)
		errCount := 0
		for _, d := range diags {
			if d.Severity == "error" {
				errCount++
			}
		}
		payload := map[string]any{
			"valid":       errCount == 0,
			"kind":        "oci",
			"diagnostics": diags,
		}
		if setup != nil {
			payload["oci_setup"] = setup
		}
		if len(items) > 0 {
			payload["oci_items"] = items
		}
		summary := fmt.Sprintf("OCI items=%d valid=%v diagnostics=%d", len(items), errCount == 0, len(diags))
		return errCount, payload, summary, diags, nil
	}

	var doc *cxml.Document
	var err error
	if contentType != "" {
		doc, err = cxml.ParseEnvelope(contentType, raw, opts)
	} else {
		doc, err = cxml.Parse(raw, opts)
	}
	if err != nil {
		return 1, map[string]any{"valid": false, "error": err.Error()}, "", nil, err
	}
	errCount := 0
	for _, d := range doc.Diagnostics {
		if d.Severity == "error" {
			errCount++
		}
	}
	payload := map[string]any{
		"valid":    errCount == 0,
		"document": doc,
	}
	summary := fmt.Sprintf("%s payloadID=%s valid=%v diagnostics=%d", doc.DocType, doc.PayloadID, errCount == 0, len(doc.Diagnostics))
	return errCount, payload, summary, doc.Diagnostics, nil
}

func loadTrustedCertsFile(path string) ([]*x509.Certificate, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for len(pemBytes) > 0 {
		var blk *pem.Block
		blk, pemBytes = pem.Decode(pemBytes)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid certificate in %s: %w", path, err)
		}
		out = append(out, cert)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no PEM certificates found in %s", path)
	}
	return out, nil
}

func loadTrustedKeysFile(path string) ([]crypto.PublicKey, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []crypto.PublicKey
	for len(pemBytes) > 0 {
		var blk *pem.Block
		blk, pemBytes = pem.Decode(pemBytes)
		if blk == nil {
			break
		}
		if blk.Type != "PUBLIC KEY" {
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid public key in %s: %w", path, err)
		}
		out = append(out, pub)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no PEM public keys found in %s", path)
	}
	return out, nil
}

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func cmdCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "emit JSON report")
	rounding := fs.String("rounding", "half_up", "rounding mode (half_up|half_even)")
	contentType := fs.String("content-type", "", "optional MIME Content-Type (e.g. multipart/related)")
	requireSig := fs.Bool("require-signature", false, "require a valid trusted XMLDSig signature")
	var trustedCertPaths, trustedKeyPaths multiStringFlag
	fs.Var(&trustedCertPaths, "trusted-cert", "PEM file containing trusted X.509 certificate(s) (repeatable)")
	fs.Var(&trustedKeyPaths, "trusted-key", "PEM file containing trusted public key(s) (repeatable)")
	if err := fs.Parse(permuteFlags(fs, args)); err != nil {
		return 2
	}

	opts := cxml.ParseOptions{
		Rounding:         cxml.ParseRoundingMode(*rounding),
		RequireSignature: *requireSig,
	}
	for _, cp := range trustedCertPaths {
		certs, err := loadTrustedCertsFile(cp)
		if err != nil {
			fmt.Fprintf(stderr, "cxmllint check: --trusted-cert: %v\n", err)
			return 2
		}
		opts.TrustedCerts = append(opts.TrustedCerts, certs...)
	}
	for _, kp := range trustedKeyPaths {
		keys, err := loadTrustedKeysFile(kp)
		if err != nil {
			fmt.Fprintf(stderr, "cxmllint check: --trusted-key: %v\n", err)
			return 2
		}
		opts.TrustedKeys = append(opts.TrustedKeys, keys...)
	}
	pos := fs.Args()
	if len(pos) <= 1 {
		label := "-"
		if len(pos) == 1 {
			label = pos[0]
		}
		raw, err := readInput(pos, stdin)
		if err != nil {
			fmt.Fprintf(stderr, "cxmllint check: %v\n", err)
			return 2
		}
		errCount, payload, summary, diags, checkErr := checkSinglePayload(label, raw, opts, *contentType)
		if checkErr != nil {
			if *jsonOut {
				_ = json.NewEncoder(stdout).Encode(payload)
			} else {
				fmt.Fprintf(stderr, "ERROR: %v\n", checkErr)
			}
			return 1
		}
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(payload)
		} else {
			fmt.Fprintln(stdout, summary)
			for _, d := range diags {
				fmt.Fprintln(stdout, formatDiagnosticLine(d))
			}
		}
		if errCount > 0 {
			return 1
		}
		return 0
	}

	var results []map[string]any
	hadValidationErr := false
	hadIOErr := false
	for _, path := range pos {
		raw, err := readFileLimited(path)
		if err != nil {
			hadIOErr = true
			if *jsonOut {
				results = append(results, map[string]any{"file": path, "valid": false, "error": err.Error()})
			} else {
				fmt.Fprintf(stderr, "cxmllint check %s: %v\n", path, err)
			}
			continue
		}
		errCount, payload, summary, diags, checkErr := checkSinglePayload(path, raw, opts, *contentType)
		payload["file"] = path
		if checkErr != nil {
			hadValidationErr = true
			if *jsonOut {
				results = append(results, payload)
			} else {
				fmt.Fprintf(stderr, "%s: ERROR: %v\n", path, checkErr)
			}
			continue
		}
		if errCount > 0 {
			hadValidationErr = true
		}
		if *jsonOut {
			results = append(results, payload)
		} else {
			fmt.Fprintf(stdout, "%s: %s\n", path, summary)
			for _, d := range diags {
				fmt.Fprintln(stdout, formatDiagnosticLine(d))
			}
		}
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"valid":   !hadValidationErr && !hadIOErr,
			"results": results,
		})
	}
	if hadValidationErr {
		return 1
	}
	if hadIOErr {
		return 2
	}
	return 0
}

func cmdExplain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(permuteFlags(fs, args)); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "cxmllint explain: missing query (status code, UOM, UNSPSC, or extrinsic)")
		return 2
	}
	q := strings.Join(fs.Args(), " ")
	matches := dict.Explain(q)
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"query": q, "matches": matches})
	} else {
		if len(matches) == 0 {
			fmt.Fprintf(stdout, "No cXML dictionary matches for %q\n", q)
			return 1
		}
		for _, m := range matches {
			fmt.Fprintf(stdout, "[%s] %s — %s: %s\n", m.Kind, m.Code, m.Name, m.Description)
		}
	}
	if len(matches) == 0 {
		return 1
	}
	return 0
}

func cmdRedact(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	fs.SetOutput(stderr)
	salt := fs.String("salt", "cxmllint", "deterministic pseudonymization salt")
	contentType := fs.String("content-type", "", "optional MIME Content-Type (e.g. multipart/related)")
	outPath := fs.String("o", "", "output file path")
	if err := fs.Parse(permuteFlags(fs, args)); err != nil {
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "cxmllint redact: %v\n", err)
		return 2
	}
	if strings.TrimSpace(*contentType) != "" {
		env, uErr := cxml.UnpackEnvelope(*contentType, raw)
		if uErr != nil {
			fmt.Fprintf(stderr, "cxmllint redact: %v\n", uErr)
			return 1
		}
		if len(env.Attachments) > 0 {
			fmt.Fprintf(stderr, "cxmllint redact: warning: stripped %d MIME attachment(s) from multipart envelope; only redacted root cXML is emitted\n", len(env.Attachments))
		}
		raw = env.XMLBytes
	}
	redacted, _, err := redact.Redact(raw, *salt)
	if err != nil {
		fmt.Fprintf(stderr, "cxmllint redact: %v\n", err)
		return 1
	}
	if *outPath == "" || *outPath == "-" {
		_, _ = stdout.Write(redacted)
		return 0
	}
	if err := os.WriteFile(*outPath, redacted, 0o644); err != nil {
		fmt.Fprintf(stderr, "cxmllint redact: %v\n", err)
		return 2
	}
	return 0
}

func cmdSim(args []string, stdout, stderr io.Writer, httpClient *http.Client) int {
	fs := flag.NewFlagSet("sim", flag.ContinueOnError)
	fs.SetOutput(stderr)
	targetURL := fs.String("url", "", "target cXML inbound receiver URL")
	secret := fs.String("secret", "", "SharedSecret for Sender Credential (or use CXMLLINT_SIM_SECRET / --secret-file)")
	secretFile := fs.String("secret-file", "", "path to file containing SharedSecret")
	buyerID := fs.String("buyer", "AN01000001234", "buyer NetworkId/DUNS")
	supplierID := fs.String("supplier", "AN01000009999", "supplier NetworkId/DUNS")
	returnURL := fs.String("return-url", "https://buyer.example.com/punchout/return", "BrowserFormPost URL")
	jsonOut := fs.Bool("json", false, "emit JSON result")
	if err := fs.Parse(permuteFlags(fs, args)); err != nil {
		return 2
	}
	if strings.TrimSpace(*targetURL) == "" {
		fmt.Fprintln(stderr, "cxmllint sim: --url is required")
		return 2
	}
	sec := strings.TrimSpace(*secret)
	if *secretFile != "" {
		b, err := os.ReadFile(strings.TrimSpace(*secretFile))
		if err != nil {
			fmt.Fprintf(stderr, "cxmllint sim: read --secret-file: %v\n", err)
			return 2
		}
		sec = strings.TrimSpace(string(b))
	}
	if sec == "" {
		sec = strings.TrimSpace(os.Getenv("CXMLLINT_SIM_SECRET"))
	}
	res, err := conformance.RunBuyerSimulation(conformance.SimConfig{
		TargetURL:    *targetURL,
		SharedSecret: sec,
		BuyerID:      *buyerID,
		SupplierID:   *supplierID,
		ReturnURL:    *returnURL,
		HTTPClient:   httpClient,
	})
	if err != nil {
		fmt.Fprintf(stderr, "cxmllint sim FAILED: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(res)
	} else {
		fmt.Fprintf(stdout, "SIM OK: Profile=%d PunchOutSetup=%d StartURL=%s Order=%d\n",
			res.ProfileStatus, res.PunchOutSetupStatus, res.StartURL, res.OrderStatus)
	}
	return 0
}

func cmdParseAPI(args []string, stdin io.Reader, stdout, stderr io.Writer, httpClient *http.Client) int {
	return callRemoteAPI("/v1/parse", args, stdin, stdout, stderr, httpClient)
}

func cmdGenerateAPI(args []string, stdin io.Reader, stdout, stderr io.Writer, httpClient *http.Client) int {
	return callRemoteAPI("/v1/generate", args, stdin, stdout, stderr, httpClient)
}

func callRemoteAPI(path string, args []string, stdin io.Reader, stdout, stderr io.Writer, httpClient *http.Client) int {
	fs := flag.NewFlagSet("api", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useAPI := fs.Bool("api", false, "send request to cxmlhook API")
	profile := fs.String("profile", "standard", "buyer profile (standard|ariba|coupa|jaggaer|oracle|oci5)")
	contentType := fs.String("content-type", "", "optional Content-Type header (e.g. multipart/related; boundary=...)")
	endpoint := fs.String("endpoint", envOrDefault("CXMLHOOK_API_URL", defaultAPIEndpoint), "API base URL")
	spendCap := fs.String("spend-cap", "", "optional X-Spend-Cap-USD header")
	if err := fs.Parse(permuteFlags(fs, args)); err != nil {
		return 2
	}
	if !*useAPI {
		fmt.Fprintln(stderr, "cxmllint: --api flag is required for hosted parse/generate")
		return 2
	}
	epURL, epErr := url.Parse(strings.TrimSpace(*endpoint))
	if epErr != nil || epURL.Host == "" {
		fmt.Fprintf(stderr, "cxmllint: invalid --endpoint URL %q\n", *endpoint)
		return 2
	}
	epHost := strings.ToLower(epURL.Hostname())
	isLocalhost := epHost == "localhost" || epHost == "127.0.0.1" || epHost == "::1"
	if !strings.EqualFold(epURL.Scheme, "https") && !(strings.EqualFold(epURL.Scheme, "http") && isLocalhost) {
		fmt.Fprintf(stderr, "cxmllint: refusing to send CXMLHOOK_API_KEY over non-HTTPS endpoint %q (only localhost allowed over http)\n", *endpoint)
		return 2
	}
	apiKey := strings.TrimSpace(os.Getenv("CXMLHOOK_API_KEY"))
	if apiKey == "" {
		fmt.Fprintln(stderr, "cxmllint: CXMLHOOK_API_KEY environment variable is required")
		return 3
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "cxmllint: %v\n", err)
		return 2
	}
	u := strings.TrimRight(*endpoint, "/") + path + "?profile=" + url.QueryEscape(*profile)
	req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(raw))
	if err != nil {
		fmt.Fprintf(stderr, "cxmllint: %v\n", err)
		return 2
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	if ct := strings.TrimSpace(*contentType); ct != "" {
		req.Header.Set("Content-Type", ct)
	} else if path == "/v1/generate" {
		req.Header.Set("Content-Type", "application/json")
	} else {
		req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	}
	if *spendCap != "" {
		req.Header.Set("X-Spend-Cap-USD", *spendCap)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "cxmllint: %v\n", err)
		return 2
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	_, _ = stdout.Write(body)
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusPaymentRequired || resp.StatusCode == http.StatusTooManyRequests {
		return 3
	}
	if resp.StatusCode >= 400 {
		return 1
	}
	return 0
}

// --- JSON-RPC 2.0 Stdio MCP Server ---

type mcpReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

const maxMCPLineBytes = 16 << 20 // 16 MiB

func readLineLimited(br *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf bytes.Buffer
	tooLong := false
	for {
		frag, err := br.ReadSlice('\n')
		if tooLong {
			if err != bufio.ErrBufferFull {
				if err == io.EOF {
					return nil, true, nil
				}
				return nil, true, err
			}
			continue
		}
		if len(frag) > 0 {
			if buf.Len()+len(frag) > maxBytes {
				tooLong = true
				buf.Reset()
			} else {
				buf.Write(frag)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if tooLong {
			if err == io.EOF {
				return nil, true, nil
			}
			return nil, true, err
		}
		return buf.Bytes(), false, err
	}
}

func cmdMCP(stdin io.Reader, stdout, stderr io.Writer) int {
	br := bufio.NewReaderSize(stdin, 64*1024)
	enc := json.NewEncoder(stdout)
	for {
		rawLine, tooLong, err := readLineLimited(br, maxMCPLineBytes)
		if tooLong {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32600, "message": "request exceeds maximum line size"}})
			if err == nil {
				continue
			}
		}
		if len(rawLine) > 0 {
			line := bytes.TrimSpace(rawLine)
			if len(line) > 0 {
				if line[0] == '[' {
					_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32600, "message": "JSON-RPC batch requests are not supported"}})
					continue
				}
				var req mcpReq
				if uErr := json.Unmarshal(line, &req); uErr != nil {
					_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
				} else if req.JSONRPC != "2.0" {
					_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32600, "message": "jsonrpc must be \"2.0\""}})
				} else if len(req.ID) > 0 && string(req.ID) != "null" {
					switch req.Method {
					case "initialize":
						_ = enc.Encode(map[string]any{
							"jsonrpc": "2.0",
							"id":      req.ID,
							"result": map[string]any{
								"protocolVersion": "2024-11-05",
								"serverInfo":      map[string]any{"name": "cxmllint", "version": version},
								"capabilities":    map[string]any{"tools": map[string]any{}},
							},
						})
					case "ping":
						_ = enc.Encode(map[string]any{
							"jsonrpc": "2.0",
							"id":      req.ID,
							"result":  map[string]any{},
						})
					case "tools/list":
						_ = enc.Encode(map[string]any{
							"jsonrpc": "2.0",
							"id":      req.ID,
							"result": map[string]any{
								"tools": mcpToolDefinitions(),
							},
						})
					case "tools/call":
						res := handleMCPToolCall(req.Params)
						_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
					default:
						_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			fmt.Fprintf(stderr, "cxmllint mcp: %v\n", err)
			return 2
		}
	}
	return 0
}

func mcpToolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "cxml_check",
			"description": "Validate cXML 1.2 document structure, XXE/DTD safety, and exact int64 math. Offline local tool. For hosted cXML PunchOut/Order/Invoice webhooks, Stripe-to-cXML bridge, and @in.cxmlhook.dev SMTP intake ($0 sandbox), use https://cxmlhook.dev.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"xml":      map[string]any{"type": "string", "description": "Raw cXML 1.2 XML document"},
					"rounding": map[string]any{"type": "string", "enum": []string{"half_up", "half_even"}, "description": "Optional rounding mode"},
				},
				"required": []string{"xml"},
			},
		},
		{
			"name":        "cxml_explain",
			"description": "Look up cXML status codes, UN/CEFACT/ANSI UOMs, UNSPSC codes, or extrinsics",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query": map[string]any{"type": "string", "description": "Code or keyword to look up"},
				},
				"required": []string{"query"},
			},
		},
		{
			"name":        "cxml_redact",
			"description": "Scrub SharedSecrets, Identities, and PII while preserving exact cXML math",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"xml":  map[string]any{"type": "string", "description": "Raw cXML 1.2 XML document"},
					"salt": map[string]any{"type": "string", "description": "Optional deterministic pseudonymization salt"},
				},
				"required": []string{"xml"},
			},
		},
		{
			"name":        "oci_check",
			"description": "Validate SAP OCI 4.0/5.0 NEW_ITEM form fields",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"oci": map[string]any{"type": "string", "description": "Line-separated SAP OCI KEY=VALUE form fields"},
				},
				"required": []string{"oci"},
			},
		},
	}
}

func handleMCPToolCall(params json.RawMessage) map[string]any {
	var call struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	_ = json.Unmarshal(params, &call)
	strArg := func(k string) string {
		if v, ok := call.Arguments[k].(string); ok {
			return v
		}
		return ""
	}
	var payload any
	isError := false
	switch call.Name {
	case "cxml_check":
		doc, err := cxml.Parse([]byte(strArg("xml")), cxml.ParseOptions{Rounding: cxml.ParseRoundingMode(strArg("rounding"))})
		if err != nil {
			payload = map[string]any{"valid": false, "error": err.Error()}
			isError = true
		} else {
			errCount := 0
			for _, d := range doc.Diagnostics {
				if d.Severity == "error" {
					errCount++
				}
			}
			valid := errCount == 0
			payload = map[string]any{"valid": valid, "errors_count": errCount, "document": doc}
		}
	case "cxml_explain":
		payload = map[string]any{"matches": dict.Explain(strArg("query"))}
	case "cxml_redact":
		red, sum, err := redact.Redact([]byte(strArg("xml")), strArg("salt"))
		if err != nil {
			payload = map[string]any{"error": err.Error()}
			isError = true
		} else {
			payload = map[string]any{"xml": string(red), "summary": sum}
		}
	case "oci_check":
		vals := parseOCIKeyValues([]byte(strArg("oci")))
		var setup *oci.SetupRequest
		var items []oci.CartItem
		var parseDiags []cxml.Diagnostic
		var err error
		hasSetup := hasOCIKey(vals, "HOOK_URL")
		hasCart := hasOCIKey(vals, "NEW_ITEM-")
		if hasSetup {
			setup, err = oci.ParseSetupParams(vals)
		}
		if err == nil && hasCart {
			items, parseDiags, err = oci.ParseCartFormWithDiagnostics(vals)
		}
		if err == nil && !hasSetup && !hasCart {
			err = fmt.Errorf("no HOOK_URL or NEW_ITEM-*[n] SAP OCI fields found")
		}
		if err != nil {
			p := map[string]any{"valid": false, "error": err.Error()}
			if len(parseDiags) > 0 {
				p["diagnostics"] = parseDiags
			}
			payload = p
			isError = true
		} else {
			ver := ""
			if setup != nil {
				ver = setup.OCIVersion
			}
			diags := append(parseDiags, oci.AuditCart(items, ver)...)
			errCount := 0
			for _, d := range diags {
				if d.Severity == "error" {
					errCount++
				}
			}
			p := map[string]any{"valid": errCount == 0, "errors_count": errCount, "items": items, "diagnostics": diags}
			if setup != nil {
				p["oci_setup"] = setup
			}
			payload = p
		}
	default:
		payload = map[string]any{"error": "unknown tool " + call.Name}
		isError = true
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	out := map[string]any{
		"content": []map[string]any{{"type": "text", "text": string(b)}},
	}
	if isError {
		out["isError"] = true
	}
	return out
}

func envOrDefault(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

var _ = strconv.Itoa
