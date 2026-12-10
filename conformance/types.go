package conformance

// GoldenExpectation defines the canonical golden assertion schema for each conformance fixture.
type GoldenExpectation struct {
	Name            string            `json:"name"`
	Kind            string            `json:"kind"` // cxml | multipart | oci | security_error
	ContentType     string            `json:"content_type,omitempty"`
	OCIVersion      string            `json:"oci_version,omitempty"`
	ExpectedError   string            `json:"expected_error,omitempty"`
	DocType         string            `json:"doc_type,omitempty"`
	OrderID         string            `json:"order_id,omitempty"`
	InvoiceID       string            `json:"invoice_id,omitempty"`
	ConfirmID       string            `json:"confirm_id,omitempty"`
	ShipmentID      string            `json:"shipment_id,omitempty"`
	BuyerCookie     string            `json:"buyer_cookie,omitempty"`
	Currency        string            `json:"currency,omitempty"`
	MinorUnitScale  *int              `json:"minor_unit_scale,omitempty"`
	Reconciled      *bool             `json:"reconciled,omitempty"`
	ItemCount       int               `json:"item_count,omitempty"`
	SubtotalMinor   *int64            `json:"subtotal_minor,omitempty"`
	TaxMinor        *int64            `json:"tax_minor,omitempty"`
	ShippingMinor   *int64            `json:"shipping_minor,omitempty"`
	DiscountMinor   *int64            `json:"discount_minor,omitempty"`
	NetMinor        *int64            `json:"net_minor,omitempty"`
	DueMinor        *int64            `json:"due_minor,omitempty"`
	TotalMinor      *int64            `json:"total_minor,omitempty"`
	DiagnosticCodes []string          `json:"diagnostic_codes,omitempty"`
	AttachmentCount int               `json:"attachment_count,omitempty"`
	AttachmentSHA   string            `json:"attachment_sha256,omitempty"`
	Extrinsics      map[string]string `json:"extrinsics,omitempty"`
	RoundTrip       bool              `json:"round_trip"`
}

// Config configures conformance runner execution.
type Config struct {
	BaseURL string
	APIKey  string
	Filter  string
}

// CaseResult captures one conformance fixture execution outcome.
type CaseResult struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // pass | fail
	Message string `json:"message,omitempty"`
}

// SuiteReport summarizes an offline or live conformance run.
type SuiteReport struct {
	Mode      string       `json:"mode"`
	StartedAt string       `json:"started_at"`
	Passed    int          `json:"passed"`
	Failed    int          `json:"failed"`
	Results   []CaseResult `json:"results"`
}
