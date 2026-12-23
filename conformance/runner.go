package conformance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/dnoe/cxmllint/pkg/cxml"
	"github.com/dnoe/cxmllint/pkg/oci"
)

// RunOffline validates all embedded golden sample fixtures against pkg/cxml and pkg/oci,
// performing field-by-field golden comparison and Marshal->Parse round-trip invariance checks.
func RunOffline(cfg Config) (*SuiteReport, error) {
	rep := &SuiteReport{
		Mode:      "offline",
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}

	entries, err := fs.ReadDir(TestdataFS, "testdata")
	if err != nil {
		return nil, err
	}

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".expected.json") {
			continue
		}
		base := strings.TrimSuffix(e.Name(), ".expected.json")
		if cfg.Filter != "" && !strings.Contains(strings.ToLower(base), strings.ToLower(cfg.Filter)) {
			continue
		}

		expBytes, err := fs.ReadFile(TestdataFS, "testdata/"+e.Name())
		if err != nil {
			return nil, err
		}
		var exp GoldenExpectation
		if err := json.Unmarshal(expBytes, &exp); err != nil {
			return nil, fmt.Errorf("parse %s: %w", e.Name(), err)
		}

		raw, err := readFixtureInput(base)
		if err != nil {
			return nil, fmt.Errorf("missing input for %s: %w", base, err)
		}

		cr := runSingleGolden(raw, exp)
		rep.Results = append(rep.Results, cr)
		if cr.Status == "pass" {
			rep.Passed++
		} else {
			rep.Failed++
		}
	}
	return rep, nil
}

func readFixtureInput(base string) ([]byte, error) {
	for _, ext := range []string{".xml", ".mime", ".oci"} {
		if b, err := fs.ReadFile(TestdataFS, "testdata/"+base+ext); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("no .xml, .mime, or .oci file found for %s", base)
}

func runSingleGolden(raw []byte, exp GoldenExpectation) CaseResult {
	switch exp.Kind {
	case "security_error":
		if strings.TrimSpace(exp.ExpectedError) == "" {
			return CaseResult{Name: exp.Name, Status: "fail", Message: "security_error fixture requires non-empty expected_error"}
		}
		_, err := cxml.Parse(raw, cxml.ParseOptions{})
		if err == nil {
			return CaseResult{Name: exp.Name, Status: "fail", Message: fmt.Sprintf("expected error %q, got nil", exp.ExpectedError)}
		}
		if !strings.Contains(err.Error(), exp.ExpectedError) {
			return CaseResult{Name: exp.Name, Status: "fail", Message: fmt.Sprintf("expected error containing %q, got %v", exp.ExpectedError, err)}
		}
		return CaseResult{Name: exp.Name, Status: "pass"}

	case "oci":
		vals, err := parseOCIKeyValues(raw)
		if err != nil {
			return CaseResult{Name: exp.Name, Status: "fail", Message: fmt.Sprintf("parse OCI fixture: %v", err)}
		}
		setup, err := oci.ParseSetupParams(vals)
		if err != nil {
			return CaseResult{Name: exp.Name, Status: "fail", Message: fmt.Sprintf("ParseSetupParams: %v", err)}
		}
		items, err := oci.ParseCartForm(vals)
		if err != nil {
			return CaseResult{Name: exp.Name, Status: "fail", Message: fmt.Sprintf("ParseCartForm: %v", err)}
		}
		if exp.ItemCount > 0 && len(items) != exp.ItemCount {
			return CaseResult{Name: exp.Name, Status: "fail", Message: fmt.Sprintf("item_count: got %d want %d", len(items), exp.ItemCount)}
		}
		ver := exp.OCIVersion
		if ver == "" {
			ver = setup.OCIVersion
		}
		htmlDoc, fields, diags, err := oci.MarshalCartForm(setup.HookURL, items, ver)
		if err != nil {
			return CaseResult{Name: exp.Name, Status: "fail", Message: fmt.Sprintf("MarshalCartForm: %v", err)}
		}
		if !strings.Contains(htmlDoc, "<form") {
			return CaseResult{Name: exp.Name, Status: "fail", Message: "missing <form in OCI HTML output"}
		}
		if err := checkDiagCodes(diags, exp.DiagnosticCodes); err != nil {
			return CaseResult{Name: exp.Name, Status: "fail", Message: err.Error()}
		}
		if exp.RoundTrip {
			rtVals := url.Values{}
			for k, v := range fields {
				rtVals.Set(k, v)
			}
			rtItems, err := oci.ParseCartForm(rtVals)
			if err != nil {
				return CaseResult{Name: exp.Name, Status: "fail", Message: fmt.Sprintf("round-trip ParseCartForm: %v", err)}
			}
			if len(rtItems) != len(items) {
				return CaseResult{Name: exp.Name, Status: "fail", Message: fmt.Sprintf("OCI round-trip item count %d != %d", len(rtItems), len(items))}
			}
			descLimit := 255
			if strings.HasPrefix(strings.TrimSpace(ver), "4") {
				descLimit = 40
			}
			for i := range items {
				want := items[i]
				got := rtItems[i]
				descRunes := []rune(strings.TrimSpace(want.Description))
				wantDesc := strings.TrimSpace(want.Description)
				wantLong := strings.TrimSpace(want.LongText)
				if len(descRunes) > descLimit {
					if wantLong == "" {
						wantLong = wantDesc
					} else if !strings.Contains(wantLong, wantDesc) {
						wantLong = wantDesc + "\n" + wantLong
					}
					wantDesc = string(descRunes[:descLimit])
				}
				wantCur := strings.ToUpper(strings.TrimSpace(want.Currency))
				if wantCur == "" {
					wantCur = "USD"
				}
				wantUnit := strings.TrimSpace(want.Unit)
				if wantUnit == "" {
					wantUnit = "EA"
				}
				if got.LineNumber != want.LineNumber ||
					got.Description != wantDesc ||
					got.LongText != wantLong ||
					got.QuantityE4 != want.QuantityE4 ||
					got.UnitPriceE4 != want.UnitPriceE4 ||
					got.PriceUnit != want.PriceUnit ||
					got.Currency != wantCur ||
					got.Unit != wantUnit ||
					got.VendorMat != want.VendorMat ||
					got.MatGroup != want.MatGroup ||
					got.ExtProductID != want.ExtProductID ||
					got.LeadTimeDays != want.LeadTimeDays {
					return CaseResult{Name: exp.Name, Status: "fail", Message: fmt.Sprintf("OCI round-trip line %d mismatch: got=%+v wantDesc=%q wantLong=%q", i+1, got, wantDesc, wantLong)}
				}
			}
		}
		return CaseResult{Name: exp.Name, Status: "pass"}

	case "multipart", "cxml":
		var doc *cxml.Document
		var err error
		if exp.Kind == "multipart" {
			doc, err = cxml.ParseEnvelope(exp.ContentType, raw, cxml.ParseOptions{})
		} else {
			doc, err = cxml.Parse(raw, cxml.ParseOptions{})
		}
		if err != nil {
			return CaseResult{Name: exp.Name, Status: "fail", Message: fmt.Sprintf("Parse failed: %v", err)}
		}
		if err := compareDocToGolden(doc, exp); err != nil {
			return CaseResult{Name: exp.Name, Status: "fail", Message: err.Error()}
		}
		if exp.RoundTrip {
			marshaled, err := cxml.Marshal(doc)
			if err != nil {
				return CaseResult{Name: exp.Name, Status: "fail", Message: fmt.Sprintf("Marshal failed: %v", err)}
			}
			rtDoc, err := cxml.Parse(marshaled, cxml.ParseOptions{})
			if err != nil {
				return CaseResult{Name: exp.Name, Status: "fail", Message: fmt.Sprintf("round-trip Parse failed: %v", err)}
			}
			rtDoc.Attachments = doc.Attachments
			if err := compareDocToGolden(rtDoc, exp); err != nil {
				return CaseResult{Name: exp.Name, Status: "fail", Message: "round-trip mismatch: " + err.Error()}
			}
		}
		return CaseResult{Name: exp.Name, Status: "pass"}

	default:
		return CaseResult{Name: exp.Name, Status: "fail", Message: fmt.Sprintf("unknown fixture kind %q", exp.Kind)}
	}
}

func compareDocToGolden(doc *cxml.Document, exp GoldenExpectation) error {
	if exp.DocType != "" && string(doc.DocType) != exp.DocType {
		return fmt.Errorf("doc_type: got %q want %q", doc.DocType, exp.DocType)
	}
	if err := checkDiagCodes(doc.Diagnostics, exp.DiagnosticCodes); err != nil {
		return err
	}
	if exp.AttachmentCount > 0 {
		if len(doc.Attachments) != exp.AttachmentCount {
			return fmt.Errorf("attachment_count: got %d want %d", len(doc.Attachments), exp.AttachmentCount)
		}
		if exp.AttachmentSHA != "" && doc.Attachments[0].SHA256 != exp.AttachmentSHA {
			return fmt.Errorf("attachment_sha256: got %q want %q", doc.Attachments[0].SHA256, exp.AttachmentSHA)
		}
	}

	switch doc.DocType {
	case cxml.DocOrderRequest:
		o := doc.Order
		if o == nil {
			return fmt.Errorf("missing Order struct")
		}
		if exp.OrderID != "" && o.OrderID != exp.OrderID {
			return fmt.Errorf("order_id: got %q want %q", o.OrderID, exp.OrderID)
		}
		if exp.Currency != "" && o.Currency != exp.Currency {
			return fmt.Errorf("currency: got %q want %q", o.Currency, exp.Currency)
		}
		if exp.MinorUnitScale != nil && o.MinorUnitScale != *exp.MinorUnitScale {
			return fmt.Errorf("minor_unit_scale: got %d want %d", o.MinorUnitScale, *exp.MinorUnitScale)
		}
		if exp.Reconciled != nil && o.Reconciled != *exp.Reconciled {
			return fmt.Errorf("reconciled: got %v want %v", o.Reconciled, *exp.Reconciled)
		}
		if exp.ItemCount > 0 && len(o.Items) != exp.ItemCount {
			return fmt.Errorf("item_count: got %d want %d", len(o.Items), exp.ItemCount)
		}
		if exp.SubtotalMinor != nil && o.ComputedSubMin != *exp.SubtotalMinor {
			return fmt.Errorf("subtotal_minor: got %d want %d", o.ComputedSubMin, *exp.SubtotalMinor)
		}
		if exp.ShippingMinor != nil && o.ShippingMinor != *exp.ShippingMinor {
			return fmt.Errorf("shipping_minor: got %d want %d", o.ShippingMinor, *exp.ShippingMinor)
		}
		if exp.TaxMinor != nil && o.TaxMinor != *exp.TaxMinor {
			return fmt.Errorf("tax_minor: got %d want %d", o.TaxMinor, *exp.TaxMinor)
		}
		if exp.TotalMinor != nil && o.ComputedTotalMin != *exp.TotalMinor {
			return fmt.Errorf("total_minor: got %d want %d", o.ComputedTotalMin, *exp.TotalMinor)
		}
		if err := checkExtrinsics(o.Extrinsics, exp.Extrinsics); err != nil {
			return err
		}

	case cxml.DocInvoiceDetailRequest:
		inv := doc.Invoice
		if inv == nil {
			return fmt.Errorf("missing Invoice struct")
		}
		if exp.InvoiceID != "" && inv.InvoiceID != exp.InvoiceID {
			return fmt.Errorf("invoice_id: got %q want %q", inv.InvoiceID, exp.InvoiceID)
		}
		if exp.OrderID != "" && inv.OrderID != exp.OrderID {
			return fmt.Errorf("order_id: got %q want %q", inv.OrderID, exp.OrderID)
		}
		if exp.Currency != "" && inv.Currency != exp.Currency {
			return fmt.Errorf("currency: got %q want %q", inv.Currency, exp.Currency)
		}
		if exp.MinorUnitScale != nil && inv.Summary.MinorUnitScale != *exp.MinorUnitScale {
			return fmt.Errorf("minor_unit_scale: got %d want %d", inv.Summary.MinorUnitScale, *exp.MinorUnitScale)
		}
		if exp.Reconciled != nil && inv.Summary.Reconciled != *exp.Reconciled {
			return fmt.Errorf("reconciled: got %v want %v", inv.Summary.Reconciled, *exp.Reconciled)
		}
		if exp.ItemCount > 0 && len(inv.Items) != exp.ItemCount {
			return fmt.Errorf("item_count: got %d want %d", len(inv.Items), exp.ItemCount)
		}
		if exp.SubtotalMinor != nil && inv.Summary.ComputedSubtotalMinor != *exp.SubtotalMinor {
			return fmt.Errorf("subtotal_minor: got %d want %d", inv.Summary.ComputedSubtotalMinor, *exp.SubtotalMinor)
		}
		if exp.TaxMinor != nil && inv.Summary.TaxMinor != *exp.TaxMinor {
			return fmt.Errorf("tax_minor: got %d want %d", inv.Summary.TaxMinor, *exp.TaxMinor)
		}
		if exp.ShippingMinor != nil && inv.Summary.ShippingMinor != *exp.ShippingMinor {
			return fmt.Errorf("shipping_minor: got %d want %d", inv.Summary.ShippingMinor, *exp.ShippingMinor)
		}
		if exp.DiscountMinor != nil && inv.Summary.DiscountMinor != *exp.DiscountMinor {
			return fmt.Errorf("discount_minor: got %d want %d", inv.Summary.DiscountMinor, *exp.DiscountMinor)
		}
		if exp.NetMinor != nil && inv.Summary.ComputedNetMinor != *exp.NetMinor {
			return fmt.Errorf("net_minor: got %d want %d", inv.Summary.ComputedNetMinor, *exp.NetMinor)
		}
		if exp.DueMinor != nil && inv.Summary.ComputedDueMinor != *exp.DueMinor {
			return fmt.Errorf("due_minor: got %d want %d", inv.Summary.ComputedDueMinor, *exp.DueMinor)
		}
		if err := checkExtrinsics(inv.Extrinsics, exp.Extrinsics); err != nil {
			return err
		}

	case cxml.DocPunchOutSetupRequest:
		p := doc.PunchOutSetup
		if p == nil {
			return fmt.Errorf("missing PunchOutSetup")
		}
		if exp.BuyerCookie != "" && p.BuyerCookie != exp.BuyerCookie {
			return fmt.Errorf("buyer_cookie: got %q want %q", p.BuyerCookie, exp.BuyerCookie)
		}
		if err := checkExtrinsics(p.Extrinsics, exp.Extrinsics); err != nil {
			return err
		}

	case cxml.DocPunchOutOrderMessage:
		po := doc.PunchOutOrder
		if po == nil {
			return fmt.Errorf("missing PunchOutOrder")
		}
		if exp.BuyerCookie != "" && po.BuyerCookie != exp.BuyerCookie {
			return fmt.Errorf("buyer_cookie: got %q want %q", po.BuyerCookie, exp.BuyerCookie)
		}
		if exp.Currency != "" && po.Currency != exp.Currency {
			return fmt.Errorf("currency: got %q want %q", po.Currency, exp.Currency)
		}
		if exp.Reconciled != nil && po.Reconciled != *exp.Reconciled {
			return fmt.Errorf("reconciled: got %v want %v", po.Reconciled, *exp.Reconciled)
		}
		if exp.ItemCount > 0 && len(po.Items) != exp.ItemCount {
			return fmt.Errorf("item_count: got %d want %d", len(po.Items), exp.ItemCount)
		}
		if exp.TotalMinor != nil && po.ComputedTotalMin != *exp.TotalMinor {
			return fmt.Errorf("total_minor: got %d want %d", po.ComputedTotalMin, *exp.TotalMinor)
		}

	case cxml.DocConfirmationRequest:
		c := doc.Confirmation
		if c == nil {
			return fmt.Errorf("missing Confirmation")
		}
		if exp.ConfirmID != "" && c.ConfirmID != exp.ConfirmID {
			return fmt.Errorf("confirm_id: got %q want %q", c.ConfirmID, exp.ConfirmID)
		}
		if exp.OrderID != "" && c.OrderID != exp.OrderID {
			return fmt.Errorf("order_id: got %q want %q", c.OrderID, exp.OrderID)
		}
		if exp.ItemCount > 0 && len(c.Items) != exp.ItemCount {
			return fmt.Errorf("item_count: got %d want %d", len(c.Items), exp.ItemCount)
		}

	case cxml.DocShipNoticeRequest:
		sn := doc.ShipNotice
		if sn == nil {
			return fmt.Errorf("missing ShipNotice")
		}
		if exp.ShipmentID != "" && sn.ShipmentID != exp.ShipmentID {
			return fmt.Errorf("shipment_id: got %q want %q", sn.ShipmentID, exp.ShipmentID)
		}
		if exp.OrderID != "" && sn.OrderID != exp.OrderID {
			return fmt.Errorf("order_id: got %q want %q", sn.OrderID, exp.OrderID)
		}
		if exp.ItemCount > 0 && len(sn.Items) != exp.ItemCount {
			return fmt.Errorf("item_count: got %d want %d", len(sn.Items), exp.ItemCount)
		}
	}
	return nil
}

func checkDiagCodes(diags []cxml.Diagnostic, expected []string) error {
	var got []string
	for _, d := range diags {
		got = append(got, d.Code)
	}
	for _, want := range expected {
		if !slices.Contains(got, want) {
			return fmt.Errorf("missing expected diagnostic code %q (got %v)", want, got)
		}
	}
	if len(expected) == 0 {
		for _, d := range diags {
			if d.Severity == "error" {
				return fmt.Errorf("unexpected error diagnostic %s: %s", d.Code, d.Message)
			}
		}
	}
	return nil
}

func checkExtrinsics(got, want map[string]string) error {
	for k, wv := range want {
		if gv, ok := got[k]; !ok || gv != wv {
			return fmt.Errorf("extrinsic[%q]: got %q (ok=%v) want %q", k, gv, ok, wv)
		}
	}
	return nil
}

func parseOCIKeyValues(raw []byte) (url.Values, error) {
	vals := url.Values{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		vals.Add(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	return vals, nil
}

// SimConfig configures the virtual Coupa/Ariba buyer simulator against an HTTP cXML receiver.
type SimConfig struct {
	TargetURL    string
	SharedSecret string
	BuyerID      string
	SupplierID   string
	ReturnURL    string
	HTTPClient   *http.Client
}

// SimResult captures synchronous cXML responses from a virtual buyer simulation flow.
type SimResult struct {
	PunchOutSetupStatus int    `json:"punchout_setup_status"`
	StartURL            string `json:"start_url"`
	OrderStatus         int    `json:"order_status"`
	ProfileStatus       int    `json:"profile_status"`
}

// RunBuyerSimulation fires ProfileRequest, PunchOutSetupRequest, and OrderRequest against TargetURL
// and verifies synchronous cXML 200 responses.
func RunBuyerSimulation(cfg SimConfig) (*SimResult, error) {
	cli := cfg.HTTPClient
	if cli == nil {
		cli = &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	buyerID := cfg.BuyerID
	if buyerID == "" {
		buyerID = "AN01000001234"
	}
	supplierID := cfg.SupplierID
	if supplierID == "" {
		supplierID = "AN01000009999"
	}
	retURL := cfg.ReturnURL
	if retURL == "" {
		retURL = "https://buyer.example.com/punchout/return"
	}

	hdr := cxml.Header{
		FromCredentials:   []cxml.Credential{{Domain: "NetworkId", Identity: buyerID}},
		ToCredentials:     []cxml.Credential{{Domain: "NetworkId", Identity: supplierID}},
		SenderCredentials: []cxml.Credential{{Domain: "NetworkId", Identity: buyerID, SharedSecret: cfg.SharedSecret}},
		UserAgent:         "cxmllint-sim/0.1",
	}
	ts := time.Now().UTC().Format(time.RFC3339)

	// 1. ProfileRequest
	profDoc := &cxml.Document{
		PayloadID:      "sim-prof-" + fmt.Sprintf("%d", time.Now().UnixNano()),
		Timestamp:      ts,
		DeploymentMode: "test",
		DocType:        cxml.DocProfileRequest,
		Header:         hdr,
	}
	profResp, err := postAndParseCXML(cli, cfg.TargetURL, profDoc)
	if err != nil {
		return nil, fmt.Errorf("ProfileRequest: %w", err)
	}
	if profResp.Response == nil || (profResp.Response.StatusCode != 200 && profResp.Response.StatusCode != 201) {
		return nil, fmt.Errorf("ProfileRequest unexpected response: %+v", profResp.Response)
	}

	// 2. PunchOutSetupRequest
	poDoc := &cxml.Document{
		PayloadID:      "sim-punch-" + fmt.Sprintf("%d", time.Now().UnixNano()),
		Timestamp:      ts,
		DeploymentMode: "test",
		DocType:        cxml.DocPunchOutSetupRequest,
		Header:         hdr,
		PunchOutSetup: &cxml.PunchOutSetup{
			Operation:          "create",
			BuyerCookie:        "SIM-COOKIE-2026",
			BrowserFormPostURL: retURL,
			Extrinsics:         map[string]string{"CostCenter": "SIM-CC-100"},
		},
	}
	poResp, err := postAndParseCXML(cli, cfg.TargetURL, poDoc)
	if err != nil {
		return nil, fmt.Errorf("PunchOutSetupRequest: %w", err)
	}
	if poResp.Response == nil || poResp.Response.StatusCode != 200 || poResp.Response.StartURL == "" {
		return nil, fmt.Errorf("PunchOutSetupRequest failed: %+v", poResp.Response)
	}

	// 3. OrderRequest
	ordDoc := &cxml.Document{
		PayloadID:      "sim-order-" + fmt.Sprintf("%d", time.Now().UnixNano()),
		Timestamp:      ts,
		DeploymentMode: "test",
		DocType:        cxml.DocOrderRequest,
		Header:         hdr,
		Order: &cxml.Order{
			OrderID:          "PO-SIM-1001",
			OrderDate:        ts,
			Type:             "new",
			OrderType:        "regular",
			Currency:         "USD",
			HasReportedTotal: true,
			ReportedTotalMin: 9100,
			ComputedTotalMin: 9100,
			BillTo: &cxml.Address{
				Name:    "Buyer Accounts Payable",
				Street:  []string{"100 Market St"},
				City:    "Pittsburgh",
				State:   "PA",
				Postal:  "15222",
				Country: "US",
			},
			Items: []cxml.OrderItem{{
				LineNumber:     1,
				QuantityE4:     20000,
				UnitPriceE4:    455000,
				Currency:       "USD",
				SupplierPartID: "SIM-HELMET",
				Description:    "Simulated Safety Helmet",
				UnitOfMeasure:  "EA",
				UNSPSC:         "46181700",
			}},
		},
	}
	ordResp, err := postAndParseCXML(cli, cfg.TargetURL, ordDoc)
	if err != nil {
		return nil, fmt.Errorf("OrderRequest: %w", err)
	}
	if ordResp.Response == nil || (ordResp.Response.StatusCode != 200 && ordResp.Response.StatusCode != 201) {
		return nil, fmt.Errorf("OrderRequest failed: %+v", ordResp.Response)
	}

	return &SimResult{
		ProfileStatus:       profResp.Response.StatusCode,
		PunchOutSetupStatus: poResp.Response.StatusCode,
		StartURL:            poResp.Response.StartURL,
		OrderStatus:         ordResp.Response.StatusCode,
	}, nil
}

func postAndParseCXML(cli *http.Client, targetURL string, doc *cxml.Document) (*cxml.Document, error) {
	payload, err := cxml.Marshal(doc)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return cxml.Parse(body, cxml.ParseOptions{})
}
