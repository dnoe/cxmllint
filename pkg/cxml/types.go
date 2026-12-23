package cxml

import (
	"encoding/json"
	"strings"
)

// DocType identifies the top-level cXML 1.2 payload kind.
type DocType string

const (
	DocPunchOutSetupRequest  DocType = "PunchOutSetupRequest"
	DocPunchOutSetupResponse DocType = "PunchOutSetupResponse"
	DocPunchOutOrderMessage  DocType = "PunchOutOrderMessage"
	DocOrderRequest          DocType = "OrderRequest"
	DocConfirmationRequest   DocType = "ConfirmationRequest"
	DocShipNoticeRequest     DocType = "ShipNoticeRequest"
	DocInvoiceDetailRequest  DocType = "InvoiceDetailRequest"
	DocStatusUpdateRequest   DocType = "StatusUpdateRequest"
	DocProfileRequest        DocType = "ProfileRequest"
	DocResponse              DocType = "Response"
	DocUnsupported           DocType = "Unsupported"
)

// CredentialMac captures a cXML <CredentialMac> authentication element.
// Value is accepted on JSON unmarshaling for outbound generation, but never emitted on JSON marshaling.
type CredentialMac struct {
	Type           string `json:"type,omitempty"`
	Algorithm      string `json:"algorithm,omitempty"`
	CreationDate   string `json:"creation_date,omitempty"`
	ExpirationDate string `json:"expiration_date,omitempty"`
	Value          string `json:"-"`
}

// UnmarshalJSON decodes CredentialMac metadata plus optional outbound mac value while keeping json.Marshal secret-free.
func (m *CredentialMac) UnmarshalJSON(data []byte) error {
	var raw struct {
		Type           string `json:"type"`
		Algorithm      string `json:"algorithm"`
		CreationDate   string `json:"creation_date"`
		ExpirationDate string `json:"expiration_date"`
		Value          string `json:"value"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	m.Type = strings.TrimSpace(raw.Type)
	m.Algorithm = strings.TrimSpace(raw.Algorithm)
	m.CreationDate = strings.TrimSpace(raw.CreationDate)
	m.ExpirationDate = strings.TrimSpace(raw.ExpirationDate)
	m.Value = strings.TrimSpace(raw.Value)
	return nil
}

// Credential identifies a trading partner in <Header>.
// SharedSecret and CredentialMac are accepted on JSON unmarshaling for outbound generation,
// but omitted on JSON marshaling so parsed inbound credentials are never leaked in responses.
type Credential struct {
	Domain        string         `json:"domain"`
	Type          string         `json:"type,omitempty"`
	Identity      string         `json:"identity"`
	SharedSecret  string         `json:"-"`
	CredentialMac *CredentialMac `json:"-"`
}

// UnmarshalJSON decodes Credential fields including optional outbound shared_secret / credential_mac.
func (c *Credential) UnmarshalJSON(data []byte) error {
	var raw struct {
		Domain        string         `json:"domain"`
		Type          string         `json:"type"`
		Identity      string         `json:"identity"`
		SharedSecret  string         `json:"shared_secret"`
		CredentialMac *CredentialMac `json:"credential_mac"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	c.Domain = strings.TrimSpace(raw.Domain)
	c.Type = strings.TrimSpace(raw.Type)
	c.Identity = strings.TrimSpace(raw.Identity)
	c.SharedSecret = strings.TrimSpace(raw.SharedSecret)
	c.CredentialMac = raw.CredentialMac
	return nil
}

// Header captures <cXML><Header> metadata.
type Header struct {
	FromCredentials   []Credential `json:"from_credentials,omitempty"`
	ToCredentials     []Credential `json:"to_credentials,omitempty"`
	SenderCredentials []Credential `json:"sender_credentials,omitempty"`
	UserAgent         string       `json:"user_agent,omitempty"`
}

// Address represents a normalized cXML <Address> / <PostalAddress>.
type Address struct {
	AddressID string   `json:"address_id,omitempty"`
	Name      string   `json:"name,omitempty"`
	DeliverTo []string `json:"deliver_to,omitempty"`
	Street    []string `json:"street,omitempty"`
	City      string   `json:"city,omitempty"`
	State     string   `json:"state,omitempty"`
	Postal    string   `json:"postal_code,omitempty"`
	Country   string   `json:"country,omitempty"`
	Email     string   `json:"email,omitempty"`
	Phone     string   `json:"phone,omitempty"`
}

// Contact represents a cXML <Contact> block.
type Contact struct {
	Role     string   `json:"role,omitempty"`
	Name     string   `json:"name,omitempty"`
	Email    string   `json:"email,omitempty"`
	Phone    string   `json:"phone,omitempty"`
	IDDomain string   `json:"id_domain,omitempty"`
	ID       string   `json:"id,omitempty"`
	Address  *Address `json:"address,omitempty"`
}

// TaxDetail captures <TaxDetail> metadata with integer percentage_rate_e4 (e.g. 8.25% -> 82500).
type TaxDetail struct {
	Category          string `json:"category,omitempty"`
	Purpose           string `json:"purpose,omitempty"`
	PercentageRateE4  int64  `json:"percentage_rate_e4,omitempty"`
	PercentageRate    string `json:"percentage_rate,omitempty"`
	IsIncludedInPrice bool   `json:"is_included_in_price,omitempty"`
	TaxableMinor      int64  `json:"taxable_minor,omitempty"`
	TaxAmountMinor    int64  `json:"tax_amount_minor"`
	TaxAmount         string `json:"tax_amount"`
	Currency          string `json:"currency,omitempty"`
	Description       string `json:"description,omitempty"`
}

// PunchOutSetup describes <PunchOutSetupRequest>.
type PunchOutSetup struct {
	Operation          string            `json:"operation"`
	BuyerCookie        string            `json:"buyer_cookie"`
	BrowserFormPostURL string            `json:"browser_form_post_url,omitempty"`
	SupplierSetupURL   string            `json:"supplier_setup_url,omitempty"`
	Contacts           []Contact         `json:"contacts,omitempty"`
	ShipTo             *Address          `json:"ship_to,omitempty"`
	SelectedPartID     string            `json:"selected_part_id,omitempty"`
	SelectedPartAuxID  string            `json:"selected_part_aux_id,omitempty"`
	Extrinsics         map[string]string `json:"extrinsics,omitempty"`
}

// PunchOutOrderItem represents one <ItemIn> in a <PunchOutOrderMessage>.
type PunchOutOrderItem struct {
	LineNumber              int               `json:"line_number"`
	ItemType                string            `json:"item_type,omitempty"`
	ParentLineNumber        int               `json:"parent_line_number,omitempty"`
	HasInvalidQty           bool              `json:"-"`
	QuantityE4              int64             `json:"quantity_e4"`
	Quantity                string            `json:"quantity"`
	UnitPriceE8             int64             `json:"unit_price_e8,omitempty"`
	UnitPriceE4             int64             `json:"unit_price_e4"`
	UnitPrice               string            `json:"unit_price"`
	PriceBasisQuantityE4    int64             `json:"price_basis_quantity_e4,omitempty"`
	PriceBasisQuantity      string            `json:"price_basis_quantity,omitempty"`
	PriceBasisUnitOfMeasure string            `json:"price_basis_uom,omitempty"`
	ConversionFactorE4      int64             `json:"conversion_factor_e4,omitempty"`
	ComputedLineMinor       int64             `json:"computed_line_minor"`
	ComputedLine            string            `json:"computed_line"`
	Currency                string            `json:"currency"`
	SupplierPartID          string            `json:"supplier_part_id"`
	SupplierPartAuxID       string            `json:"supplier_part_aux_id,omitempty"`
	Description             string            `json:"description"`
	UnitOfMeasure           string            `json:"unit_of_measure"`
	UNSPSC                  string            `json:"unspsc,omitempty"`
	ClassificationDom       string            `json:"classification_domain,omitempty"`
	ManufacturerPartID      string            `json:"manufacturer_part_id,omitempty"`
	ManufacturerName        string            `json:"manufacturer_name,omitempty"`
	LeadTimeDays            int               `json:"lead_time_days,omitempty"`
	Extrinsics              map[string]string `json:"extrinsics,omitempty"`
}

// PunchOutOrder describes <PunchOutOrderMessage>.
type PunchOutOrder struct {
	BuyerCookie      string              `json:"buyer_cookie"`
	OperationAllowed string              `json:"operation_allowed,omitempty"`
	Currency         string              `json:"currency"`
	MinorUnitScale   int                 `json:"minor_unit_scale"`
	HasReportedTotal bool                `json:"-"`
	ReportedTotalMin int64               `json:"reported_total_minor"`
	ReportedTotal    string              `json:"reported_total"`
	ComputedTotalMin int64               `json:"computed_total_minor"`
	ComputedTotal    string              `json:"computed_total"`
	Reconciled       bool                `json:"reconciled"`
	Items            []PunchOutOrderItem `json:"items"`
}

// OrderItem represents an <ItemOut> inside an <OrderRequest>.
type OrderItem struct {
	LineNumber              int               `json:"line_number"`
	ItemType                string            `json:"item_type,omitempty"`
	ParentLineNumber        int               `json:"parent_line_number,omitempty"`
	HasInvalidQty           bool              `json:"-"`
	QuantityE4              int64             `json:"quantity_e4"`
	Quantity                string            `json:"quantity"`
	UnitPriceE8             int64             `json:"unit_price_e8,omitempty"`
	UnitPriceE4             int64             `json:"unit_price_e4"`
	UnitPrice               string            `json:"unit_price"`
	PriceBasisQuantityE4    int64             `json:"price_basis_quantity_e4,omitempty"`
	PriceBasisQuantity      string            `json:"price_basis_quantity,omitempty"`
	PriceBasisUnitOfMeasure string            `json:"price_basis_uom,omitempty"`
	ConversionFactorE4      int64             `json:"conversion_factor_e4,omitempty"`
	ComputedLineMinor       int64             `json:"computed_line_minor"`
	ComputedLine            string            `json:"computed_line"`
	Currency                string            `json:"currency"`
	HasShipping             bool              `json:"-"`
	ShippingMinor           int64             `json:"shipping_minor,omitempty"`
	Shipping                string            `json:"shipping,omitempty"`
	HasTax                  bool              `json:"-"`
	TaxMinor                int64             `json:"tax_minor,omitempty"`
	Tax                     string            `json:"tax,omitempty"`
	TaxDetails              []TaxDetail       `json:"tax_details,omitempty"`
	RequestedDeliveryDate   string            `json:"requested_delivery_date,omitempty"`
	SupplierPartID          string            `json:"supplier_part_id"`
	SupplierPartAuxID       string            `json:"supplier_part_aux_id,omitempty"`
	Description             string            `json:"description"`
	UnitOfMeasure           string            `json:"unit_of_measure"`
	UNSPSC                  string            `json:"unspsc,omitempty"`
	ClassificationDom       string            `json:"classification_domain,omitempty"`
	ManufacturerPartID      string            `json:"manufacturer_part_id,omitempty"`
	ManufacturerName        string            `json:"manufacturer_name,omitempty"`
	Comments                string            `json:"comments,omitempty"`
	Extrinsics              map[string]string `json:"extrinsics,omitempty"`
}

// Order describes <OrderRequest>.
type Order struct {
	OrderID              string            `json:"order_id"`
	OrderDate            string            `json:"order_date"`
	Type                 string            `json:"type,omitempty"`
	OrderType            string            `json:"order_type,omitempty"`
	OrderVersion         string            `json:"order_version,omitempty"`
	Currency             string            `json:"currency"`
	MinorUnitScale       int               `json:"minor_unit_scale"`
	HasReportedTotal     bool              `json:"-"`
	ReportedTotalMin     int64             `json:"reported_total_minor"`
	ReportedTotal        string            `json:"reported_total"`
	ComputedSubMin       int64             `json:"computed_subtotal_minor"`
	ComputedSub          string            `json:"computed_subtotal"`
	HasShipping          bool              `json:"-"`
	ShippingMinor        int64             `json:"shipping_minor,omitempty"`
	Shipping             string            `json:"shipping,omitempty"`
	HasTax               bool              `json:"-"`
	TaxMinor             int64             `json:"tax_minor,omitempty"`
	Tax                  string            `json:"tax,omitempty"`
	ComputedTotalMin     int64             `json:"computed_total_minor"`
	ComputedTotal        string            `json:"computed_total"`
	Reconciled           bool              `json:"reconciled"`
	TotalIncludesCharges bool              `json:"-"`
	PaymentTermDays      int               `json:"payment_term_days,omitempty"`
	BillTo               *Address          `json:"bill_to,omitempty"`
	ShipTo               *Address          `json:"ship_to,omitempty"`
	Contacts             []Contact         `json:"contacts,omitempty"`
	Comments             string            `json:"comments,omitempty"`
	Extrinsics           map[string]string `json:"extrinsics,omitempty"`
	Items                []OrderItem       `json:"items"`
}

// ConfirmationStatus captures an individual <ConfirmationStatus> inside a <ConfirmationItem>.
type ConfirmationStatus struct {
	Type                  string `json:"type"`
	QuantityE4            int64  `json:"quantity_e4"`
	Quantity              string `json:"quantity"`
	EstimatedDeliveryDate string `json:"estimated_delivery_date,omitempty"`
	UnitOfMeasure         string `json:"unit_of_measure,omitempty"`
	Comments              string `json:"comments,omitempty"`
}

// ConfirmationItem describes a line in <ConfirmationRequest>.
type ConfirmationItem struct {
	LineNumber            int                  `json:"line_number"`
	HasInvalidQty         bool                 `json:"-"`
	HasInvalidStatusQty   bool                 `json:"-"`
	StatusCount           int                  `json:"-"`
	QuantityE4            int64                `json:"quantity_e4"`
	Quantity              string               `json:"quantity"`
	UnitOfMeasure         string               `json:"unit_of_measure"`
	StatusType            string               `json:"status_type"`
	StatusQuantityE4      int64                `json:"status_quantity_e4"`
	StatusQuantity        string               `json:"status_quantity"`
	EstimatedDeliveryDate string               `json:"estimated_delivery_date,omitempty"`
	Comments              string               `json:"comments,omitempty"`
	Statuses              []ConfirmationStatus `json:"statuses,omitempty"`
}

// Confirmation describes <ConfirmationRequest>.
type Confirmation struct {
	ConfirmID  string             `json:"confirm_id"`
	NoticeDate string             `json:"notice_date"`
	Type       string             `json:"type"`
	Operation  string             `json:"operation,omitempty"`
	OrderID    string             `json:"order_id"`
	OrderDate  string             `json:"order_date,omitempty"`
	PayloadRef string             `json:"order_payload_id,omitempty"`
	Comments   string             `json:"comments,omitempty"`
	Extrinsics map[string]string  `json:"extrinsics,omitempty"`
	Items      []ConfirmationItem `json:"items"`
}

// ShipNoticeItem describes one <ShipNoticeItem>.
type ShipNoticeItem struct {
	LineNumber    int    `json:"line_number"`
	HasInvalidQty bool   `json:"-"`
	OrderID       string `json:"order_id,omitempty"`
	QuantityE4    int64  `json:"quantity_e4"`
	Quantity      string `json:"quantity"`
	UnitOfMeasure string `json:"unit_of_measure"`
}

// ShipNoticePortion groups items under a specific <ShipNoticePortion> purchase order reference.
type ShipNoticePortion struct {
	OrderID    string           `json:"order_id,omitempty"`
	OrderDate  string           `json:"order_date,omitempty"`
	PayloadRef string           `json:"order_payload_id,omitempty"`
	Items      []ShipNoticeItem `json:"items"`
}

// ShipControl captures a single <ShipControl> carrier/tracking block in <ShipNoticeRequest>.
type ShipControl struct {
	CarrierDomain     string `json:"carrier_domain,omitempty"`
	CarrierIdentifier string `json:"carrier_identifier,omitempty"`
	TrackingNumber    string `json:"tracking_number,omitempty"`
}

// ShipNotice describes <ShipNoticeRequest>.
type ShipNotice struct {
	ShipmentID        string              `json:"shipment_id"`
	NoticeDate        string              `json:"notice_date"`
	DeliveryDate      string              `json:"delivery_date,omitempty"`
	Operation         string              `json:"operation,omitempty"`
	OrderID           string              `json:"order_id"`
	OrderDate         string              `json:"order_date,omitempty"`
	PayloadRef        string              `json:"order_payload_id,omitempty"`
	CarrierDomain     string              `json:"carrier_domain,omitempty"`
	CarrierIdentifier string              `json:"carrier_identifier,omitempty"`
	TrackingNumber    string              `json:"tracking_number,omitempty"`
	ShipControls      []ShipControl       `json:"ship_controls,omitempty"`
	Comments          string              `json:"comments,omitempty"`
	Extrinsics        map[string]string   `json:"extrinsics,omitempty"`
	Items             []ShipNoticeItem    `json:"items"`
	Portions          []ShipNoticePortion `json:"portions,omitempty"`
}

// InvoiceItem represents one <InvoiceDetailItem> or <InvoiceDetailServiceItem>.
type InvoiceItem struct {
	InvoiceLineNumber        int               `json:"invoice_line_number"`
	ReferenceLineNumber      int               `json:"reference_line_number,omitempty"`
	ItemType                 string            `json:"item_type,omitempty"`
	ParentLineNumber         int               `json:"parent_line_number,omitempty"`
	IsServiceItem            bool              `json:"is_service_item,omitempty"`
	OrderID                  string            `json:"order_id,omitempty"`
	HasInvalidQty            bool              `json:"-"`
	QuantityE4               int64             `json:"quantity_e4"`
	Quantity                 string            `json:"quantity"`
	UnitOfMeasure            string            `json:"unit_of_measure"`
	UnitPriceE8              int64             `json:"unit_price_e8,omitempty"`
	UnitPriceE4              int64             `json:"unit_price_e4"`
	UnitPrice                string            `json:"unit_price"`
	PriceBasisQuantityE4     int64             `json:"price_basis_quantity_e4,omitempty"`
	PriceBasisQuantity       string            `json:"price_basis_quantity,omitempty"`
	PriceBasisUnitOfMeasure  string            `json:"price_basis_uom,omitempty"`
	ConversionFactorE4       int64             `json:"conversion_factor_e4,omitempty"`
	Currency                 string            `json:"currency"`
	SupplierPartID           string            `json:"supplier_part_id,omitempty"`
	Description              string            `json:"description,omitempty"`
	HasSubtotal              bool              `json:"-"`
	ReportedSubtotalMinor    int64             `json:"reported_subtotal_minor"`
	ComputedSubtotalMinor    int64             `json:"computed_subtotal_minor"`
	Subtotal                 string            `json:"subtotal"`
	HasTax                   bool              `json:"has_tax,omitempty"`
	TaxMinor                 int64             `json:"tax_minor,omitempty"`
	Tax                      string            `json:"tax,omitempty"`
	TaxDetails               []TaxDetail       `json:"tax_details,omitempty"`
	HasLineShipping          bool              `json:"-"`
	LineShippingMinor        int64             `json:"line_shipping_minor,omitempty"`
	HasLineSpecialHandling   bool              `json:"-"`
	LineSpecialHandlingMinor int64             `json:"line_special_handling_minor,omitempty"`
	HasLineDiscount          bool              `json:"-"`
	LineDiscountMinor        int64             `json:"line_discount_minor,omitempty"`
	TotalChargesMinor        int64             `json:"total_charges_minor,omitempty"`
	TotalAllowancesMinor     int64             `json:"total_allowances_minor,omitempty"`
	HasGross                 bool              `json:"has_gross,omitempty"`
	ReportedGrossMinor       int64             `json:"reported_gross_minor,omitempty"`
	HasNet                   bool              `json:"has_net,omitempty"`
	ReportedNetMinor         int64             `json:"reported_net_minor,omitempty"`
	Extrinsics               map[string]string `json:"extrinsics,omitempty"`
}

// InvoiceSummary captures <InvoiceDetailSummary> plus computed exact int64 totals.
type InvoiceSummary struct {
	Currency              string      `json:"currency"`
	MinorUnitScale        int         `json:"minor_unit_scale"`
	ReportedSubtotalMinor int64       `json:"reported_subtotal_minor"`
	ComputedSubtotalMinor int64       `json:"computed_subtotal_minor"`
	Subtotal              string      `json:"subtotal"`
	HasTax                bool        `json:"-"`
	TaxMinor              int64       `json:"tax_minor"`
	Tax                   string      `json:"tax"`
	TaxDetails            []TaxDetail `json:"tax_details,omitempty"`
	HasShipping           bool        `json:"-"`
	ShippingMinor         int64       `json:"shipping_minor,omitempty"`
	Shipping              string      `json:"shipping,omitempty"`
	HasSpecialHandling    bool        `json:"-"`
	SpecialHandlingMinor  int64       `json:"special_handling_minor,omitempty"`
	SpecialHandling       string      `json:"special_handling,omitempty"`
	HasDiscount           bool        `json:"-"`
	DiscountMinor         int64       `json:"discount_minor,omitempty"`
	Discount              string      `json:"discount,omitempty"`
	TotalChargesMinor     int64       `json:"total_charges_minor,omitempty"`
	TotalAllowancesMinor  int64       `json:"total_allowances_minor,omitempty"`
	DepositMinor          int64       `json:"deposit_minor,omitempty"`
	Deposit               string      `json:"deposit,omitempty"`
	HasGross              bool        `json:"has_gross,omitempty"`
	ReportedGrossMinor    int64       `json:"reported_gross_minor,omitempty"`
	ComputedGrossMinor    int64       `json:"computed_gross_minor"`
	Gross                 string      `json:"gross"`
	HasNet                bool        `json:"has_net,omitempty"`
	ReportedNetMinor      int64       `json:"reported_net_minor,omitempty"`
	ComputedNetMinor      int64       `json:"computed_net_minor"`
	Net                   string      `json:"net"`
	HasDue                bool        `json:"has_due,omitempty"`
	ReportedDueMinor      int64       `json:"reported_due_minor,omitempty"`
	ComputedDueMinor      int64       `json:"computed_due_minor"`
	Due                   string      `json:"due"`
	Reconciled            bool        `json:"reconciled"`
}

// InvoiceOrder groups line items by their parent <InvoiceDetailOrder> purchase order reference.
type InvoiceOrder struct {
	OrderID         string        `json:"order_id,omitempty"`
	OrderDate       string        `json:"order_date,omitempty"`
	OrderPayloadRef string        `json:"order_payload_id,omitempty"`
	AgreementID     string        `json:"agreement_id,omitempty"`
	Items           []InvoiceItem `json:"items"`
}

// Invoice describes <InvoiceDetailRequest>.
type Invoice struct {
	InvoiceID                 string            `json:"invoice_id"`
	InvoiceDate               string            `json:"invoice_date"`
	Purpose                   string            `json:"purpose"`
	Operation                 string            `json:"operation"`
	IsInformationOnly         bool              `json:"is_information_only,omitempty"`
	IsHeaderLevel             bool              `json:"is_header_level,omitempty"`
	Currency                  string            `json:"currency"`
	OrderID                   string            `json:"order_id,omitempty"`
	OrderDate                 string            `json:"order_date,omitempty"`
	OrderPayloadRef           string            `json:"order_payload_id,omitempty"`
	AgreementID               string            `json:"agreement_id,omitempty"`
	PaymentTermDays           int               `json:"payment_term_days,omitempty"`
	IsTaxInLine               bool              `json:"is_tax_in_line,omitempty"`
	IsShippingInLine          bool              `json:"is_shipping_in_line,omitempty"`
	IsSpecialHandlingInLine   bool              `json:"is_special_handling_in_line,omitempty"`
	IsDiscountInLine          bool              `json:"is_discount_in_line,omitempty"`
	InvalidLineIndicatorAttrs []string          `json:"-"`
	TaxDescription            string            `json:"-"`
	Partners                  []Contact         `json:"partners,omitempty"`
	Comments                  string            `json:"comments,omitempty"`
	Extrinsics                map[string]string `json:"extrinsics,omitempty"`
	Items                     []InvoiceItem     `json:"items"`
	Orders                    []InvoiceOrder    `json:"orders,omitempty"`
	HeaderOrders              []InvoiceOrder    `json:"header_orders,omitempty"`
	Summary                   InvoiceSummary    `json:"summary"`
}

// StatusUpdate describes <StatusUpdateRequest>.
type StatusUpdate struct {
	DocumentPayloadID string `json:"document_payload_id,omitempty"`
	Code              int    `json:"code"`
	Text              string `json:"text,omitempty"`
	Message           string `json:"message,omitempty"`
	InvoiceStatusType string `json:"invoice_status_type,omitempty"`
	PaymentStatusType string `json:"payment_status_type,omitempty"`
}

// ProfileTransaction describes one <Transaction> entry inside <ProfileResponse>.
type ProfileTransaction struct {
	RequestName string            `json:"request_name"`
	URL         string            `json:"url"`
	Options     map[string]string `json:"options,omitempty"`
}

// Response describes <Response>.
type Response struct {
	StatusCode   int                  `json:"status_code"`
	StatusText   string               `json:"status_text"`
	StatusBody   string               `json:"status_body,omitempty"`
	StartURL     string               `json:"start_url,omitempty"`
	EffectiveAt  string               `json:"effective_date,omitempty"`
	LastRefresh  string               `json:"last_refresh,omitempty"`
	Transactions []ProfileTransaction `json:"transactions,omitempty"`
}

// Diagnostic represents a structured error or warning emitted during parsing or auditing.
type Diagnostic struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Line     int    `json:"line,omitempty"`
	Field    string `json:"field,omitempty"`
	Message  string `json:"message"`
}

// SignatureInfo summarizes XMLDSig (<ds:Signature>) presence and verification status.
type SignatureInfo struct {
	HasSignature    bool     `json:"has_signature"`
	Verified        bool     `json:"verified"`
	Trusted         bool     `json:"trusted"`
	SignatureFormat string   `json:"signature_format,omitempty"`
	SignatureMethod string   `json:"signature_method,omitempty"`
	DigestMethod    string   `json:"digest_method,omitempty"`
	ReferenceURIs   []string `json:"reference_uris,omitempty"`
	CertSubject     string   `json:"cert_subject,omitempty"`
	Error           string   `json:"error,omitempty"`
}

// Document is the complete parsed cXML 1.2 AST.
type Document struct {
	PayloadID        string            `json:"payload_id"`
	Timestamp        string            `json:"timestamp"`
	Lang             string            `json:"lang,omitempty"`
	DTDVersion       string            `json:"dtd_version,omitempty"`
	DTDFile          string            `json:"-"`
	SignatureVersion string            `json:"signature_version,omitempty"`
	Signature        *SignatureInfo    `json:"signature,omitempty"`
	DeploymentMode   string            `json:"deployment_mode,omitempty"`
	DocType          DocType           `json:"doc_type"`
	RawDocType       string            `json:"raw_doc_type,omitempty"`
	Header           Header            `json:"header"`
	PunchOutSetup    *PunchOutSetup    `json:"punchout_setup,omitempty"`
	PunchOutOrder    *PunchOutOrder    `json:"punchout_order,omitempty"`
	Order            *Order            `json:"order,omitempty"`
	Confirmation     *Confirmation     `json:"confirmation,omitempty"`
	ShipNotice       *ShipNotice       `json:"ship_notice,omitempty"`
	Invoice          *Invoice          `json:"invoice,omitempty"`
	StatusUpdate     *StatusUpdate     `json:"status_update,omitempty"`
	Response         *Response         `json:"response,omitempty"`
	Attachments      []Attachment      `json:"attachments,omitempty"`
	Diagnostics      []Diagnostic      `json:"diagnostics,omitempty"`
	ParseDiagnostics []Diagnostic      `json:"-"`
	Extras           map[string]string `json:"-"`
}
