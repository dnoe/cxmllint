package cxml

import (
	"encoding/xml"
)

type xmlCXML struct {
	XMLName          xml.Name     `xml:"cXML"`
	PayloadID        string       `xml:"payloadID,attr"`
	Timestamp        string       `xml:"timestamp,attr"`
	Lang             string       `xml:"lang,attr"`
	Version          string       `xml:"version,attr"`
	SignatureVersion string       `xml:"signatureVersion,attr"`
	Header           *xmlHeader   `xml:"Header"`
	Request          *xmlRequest  `xml:"Request"`
	Message          *xmlMessage  `xml:"Message"`
	Response         *xmlResponse `xml:"Response"`
}

type xmlHeader struct {
	From   xmlParty       `xml:"From"`
	To     xmlParty       `xml:"To"`
	Sender xmlSenderParty `xml:"Sender"`
}

type xmlParty struct {
	Credentials []xmlCredential `xml:"Credential"`
}

type xmlSenderParty struct {
	Credentials []xmlCredential `xml:"Credential"`
	UserAgent   string          `xml:"UserAgent"`
}

type xmlCredential struct {
	Domain        string            `xml:"domain,attr"`
	Type          string            `xml:"type,attr"`
	Identity      string            `xml:"Identity"`
	SharedSecret  string            `xml:"SharedSecret"`
	CredentialMac *xmlCredentialMac `xml:"CredentialMac"`
}

type xmlCredentialMac struct {
	Type           string `xml:"type,attr"`
	Algorithm      string `xml:"algorithm,attr"`
	CreationDate   string `xml:"creationDate,attr"`
	ExpirationDate string `xml:"expirationDate,attr"`
	Value          string `xml:",chardata"`
}

type xmlRawChild struct {
	XMLName xml.Name
}

type xmlRequest struct {
	DeploymentMode       string                   `xml:"deploymentMode,attr"`
	PunchOutSetupRequest *xmlPunchOutSetupRequest `xml:"PunchOutSetupRequest"`
	OrderRequest         *xmlOrderRequest         `xml:"OrderRequest"`
	ConfirmationRequest  *xmlConfirmationRequest  `xml:"ConfirmationRequest"`
	ShipNoticeRequest    *xmlShipNoticeRequest    `xml:"ShipNoticeRequest"`
	InvoiceDetailRequest *xmlInvoiceDetailRequest `xml:"InvoiceDetailRequest"`
	StatusUpdateRequest  *xmlStatusUpdateRequest  `xml:"StatusUpdateRequest"`
	ProfileRequest       *xmlProfileRequest       `xml:"ProfileRequest"`
	Other                []xmlRawChild            `xml:",any"`
}

type xmlMessage struct {
	DeploymentMode       string                   `xml:"deploymentMode,attr"`
	Status               *xmlStatus               `xml:"Status"`
	PunchOutOrderMessage *xmlPunchOutOrderMessage `xml:"PunchOutOrderMessage"`
	Other                []xmlRawChild            `xml:",any"`
}

type xmlResponse struct {
	Status                xmlStatus                 `xml:"Status"`
	PunchOutSetupResponse *xmlPunchOutSetupResponse `xml:"PunchOutSetupResponse"`
	ProfileResponse       *xmlProfileResponse       `xml:"ProfileResponse"`
}

type xmlStatus struct {
	Code string `xml:"code,attr"`
	Text string `xml:"text,attr"`
	Body string `xml:",chardata"`
}

type xmlPunchOutSetupResponse struct {
	StartPage struct {
		URL string `xml:"URL"`
	} `xml:"StartPage"`
}

type xmlProfileResponse struct {
	EffectiveDate string                  `xml:"effectiveDate,attr"`
	LastRefresh   string                  `xml:"lastRefresh,attr"`
	Transactions  []xmlProfileTransaction `xml:"Transaction"`
}

type xmlProfileTransaction struct {
	RequestName string             `xml:"requestName,attr"`
	URL         string             `xml:"URL"`
	Options     []xmlProfileOption `xml:"Option"`
}

type xmlProfileOption struct {
	Name  string `xml:"name,attr"`
	Value string `xml:",chardata"`
}

type xmlProfileRequest struct{}

type xmlStatusUpdateRequest struct {
	DocumentReference xmlDocumentReference `xml:"DocumentReference"`
	Status            *xmlStatus           `xml:"Status"`
	InvoiceStatus     *struct {
		Type string `xml:"type,attr"`
	} `xml:"InvoiceStatus"`
	PaymentStatus *struct {
		Type string `xml:"type,attr"`
	} `xml:"PaymentStatus"`
}

type xmlPunchOutSetupRequest struct {
	Operation       string         `xml:"operation,attr"`
	BuyerCookie     string         `xml:"BuyerCookie"`
	Extrinsics      []xmlExtrinsic `xml:"Extrinsic"`
	BrowserFormPost struct {
		URL string `xml:"URL"`
	} `xml:"BrowserFormPost"`
	SupplierSetup struct {
		URL string `xml:"URL"`
	} `xml:"SupplierSetup"`
	Contacts     []xmlContact `xml:"Contact"`
	ShipTo       *xmlShipTo   `xml:"ShipTo"`
	SelectedItem *struct {
		ItemID xmlItemID `xml:"ItemID"`
	} `xml:"SelectedItem"`
}

type xmlPunchOutOrderMessage struct {
	BuyerCookie string `xml:"BuyerCookie"`
	Header      struct {
		OperationAllowed string   `xml:"operationAllowed,attr"`
		Total            xmlTotal `xml:"Total"`
	} `xml:"PunchOutOrderMessageHeader"`
	Items []xmlItemIn `xml:"ItemIn"`
}

type xmlItemIn struct {
	Quantity         string         `xml:"quantity,attr"`
	LineNumber       string         `xml:"lineNumber,attr"`
	ItemType         string         `xml:"itemType,attr"`
	ParentLineNumber string         `xml:"parentLineNumber,attr"`
	ItemID           xmlItemID      `xml:"ItemID"`
	ItemDetail       xmlItemDetail  `xml:"ItemDetail"`
	Extrinsics       []xmlExtrinsic `xml:"Extrinsic"`
}

type xmlOrderRequest struct {
	Header xmlOrderRequestHeader `xml:"OrderRequestHeader"`
	Items  []xmlItemOut          `xml:"ItemOut"`
}

type xmlOrderRequestHeader struct {
	OrderID      string          `xml:"orderID,attr"`
	OrderDate    string          `xml:"orderDate,attr"`
	Type         string          `xml:"type,attr"`
	OrderType    string          `xml:"orderType,attr"`
	OrderVersion string          `xml:"orderVersion,attr"`
	Total        xmlTotal        `xml:"Total"`
	ShipTo       *xmlShipTo      `xml:"ShipTo"`
	BillTo       *xmlBillTo      `xml:"BillTo"`
	Shipping     *xmlMoneyDesc   `xml:"Shipping"`
	Tax          *xmlMoneyDesc   `xml:"Tax"`
	PaymentTerm  *xmlPaymentTerm `xml:"PaymentTerm"`
	Contacts     []xmlContact    `xml:"Contact"`
	Comments     xmlLangText     `xml:"Comments"`
	Extrinsics   []xmlExtrinsic  `xml:"Extrinsic"`
}

type xmlBlanketItemDetail struct {
	Description     xmlLangText         `xml:"Description"`
	UnitPrice       *xmlUnitPrice       `xml:"UnitPrice"`
	UnitOfMeasure   string              `xml:"UnitOfMeasure"`
	Classifications []xmlClassification `xml:"Classification"`
	Extrinsics      []xmlExtrinsic      `xml:"Extrinsic"`
}

type xmlUnitPrice struct {
	Money xmlMoney `xml:"Money"`
}

type xmlItemOut struct {
	Quantity              string                `xml:"quantity,attr"`
	LineNumber            string                `xml:"lineNumber,attr"`
	ItemType              string                `xml:"itemType,attr"`
	ParentLineNumber      string                `xml:"parentLineNumber,attr"`
	RequestedDeliveryDate string                `xml:"requestedDeliveryDate,attr"`
	ItemID                xmlItemID             `xml:"ItemID"`
	ItemDetail            xmlItemDetail         `xml:"ItemDetail"`
	BlanketItemDetail     *xmlBlanketItemDetail `xml:"BlanketItemDetail"`
	Shipping              *xmlMoneyDesc         `xml:"Shipping"`
	Tax                   *xmlTax               `xml:"Tax"`
	Comments              xmlLangText           `xml:"Comments"`
	Extrinsics            []xmlExtrinsic        `xml:"Extrinsic"`
}

type xmlConfirmationRequest struct {
	Header struct {
		ConfirmID  string         `xml:"confirmID,attr"`
		NoticeDate string         `xml:"noticeDate,attr"`
		Type       string         `xml:"type,attr"`
		Operation  string         `xml:"operation,attr"`
		Comments   xmlLangText    `xml:"Comments"`
		Extrinsics []xmlExtrinsic `xml:"Extrinsic"`
	} `xml:"ConfirmationHeader"`
	OrderReference xmlOrderReference     `xml:"OrderReference"`
	Items          []xmlConfirmationItem `xml:"ConfirmationItem"`
}

type xmlConfirmationStatus struct {
	Type          string      `xml:"type,attr"`
	Quantity      string      `xml:"quantity,attr"`
	DeliveryDate  string      `xml:"deliveryDate,attr"`
	UnitOfMeasure string      `xml:"UnitOfMeasure"`
	Comments      xmlLangText `xml:"Comments"`
}

type xmlConfirmationItem struct {
	Quantity      string                  `xml:"quantity,attr"`
	LineNumber    string                  `xml:"lineNumber,attr"`
	UnitOfMeasure string                  `xml:"UnitOfMeasure"`
	Statuses      []xmlConfirmationStatus `xml:"ConfirmationStatus"`
}

type xmlShipNoticePortion struct {
	OrderReference xmlOrderReference `xml:"OrderReference"`
	Items          []struct {
		LineNumber    string `xml:"lineNumber,attr"`
		Quantity      string `xml:"quantity,attr"`
		UnitOfMeasure string `xml:"UnitOfMeasure"`
	} `xml:"ShipNoticeItem"`
}

type xmlShipControl struct {
	CarrierIdentifier struct {
		Domain string `xml:"domain,attr"`
		Value  string `xml:",chardata"`
	} `xml:"CarrierIdentifier"`
	ShipmentIdentifier string `xml:"ShipmentIdentifier"`
}

type xmlShipNoticeRequest struct {
	Header struct {
		ShipmentID   string         `xml:"shipmentID,attr"`
		NoticeDate   string         `xml:"noticeDate,attr"`
		DeliveryDate string         `xml:"deliveryDate,attr"`
		Operation    string         `xml:"operation,attr"`
		Comments     xmlLangText    `xml:"Comments"`
		Extrinsics   []xmlExtrinsic `xml:"Extrinsic"`
	} `xml:"ShipNoticeHeader"`
	ShipControls []xmlShipControl       `xml:"ShipControl"`
	Portions     []xmlShipNoticePortion `xml:"ShipNoticePortion"`
}

type xmlInvoiceDetailRequest struct {
	Header       xmlInvoiceHeader              `xml:"InvoiceDetailRequestHeader"`
	Orders       []xmlInvoiceOrder             `xml:"InvoiceDetailOrder"`
	HeaderOrders []xmlInvoiceDetailHeaderOrder `xml:"InvoiceDetailHeaderOrder"`
	Summary      xmlInvoiceSummary             `xml:"InvoiceDetailSummary"`
}

type xmlInvoiceHeader struct {
	InvoiceID         string `xml:"invoiceID,attr"`
	Purpose           string `xml:"purpose,attr"`
	Operation         string `xml:"operation,attr"`
	InvoiceDate       string `xml:"invoiceDate,attr"`
	IsInformationOnly string `xml:"isInformationOnly,attr"`
	HeaderIndicator   struct {
		IsHeaderInvoice string `xml:"isHeaderInvoice,attr"`
	} `xml:"InvoiceDetailHeaderIndicator"`
	LineIndicator struct {
		IsTaxInLine             string `xml:"isTaxInLine,attr"`
		IsShippingInLine        string `xml:"isShippingInLine,attr"`
		IsSpecialHandlingInLine string `xml:"isSpecialHandlingInLine,attr"`
		IsDiscountInLine        string `xml:"isDiscountInLine,attr"`
	} `xml:"InvoiceDetailLineIndicator"`
	Partners    []xmlInvoicePartner `xml:"InvoicePartner"`
	PaymentTerm *xmlPaymentTerm     `xml:"PaymentTerm"`
	Comments    xmlLangText         `xml:"Comments"`
	Extrinsics  []xmlExtrinsic      `xml:"Extrinsic"`
}

type xmlIDReference struct {
	Domain     string `xml:"domain,attr"`
	Identifier string `xml:"identifier,attr"`
}

type xmlInvoicePartner struct {
	Contact      xmlContact       `xml:"Contact"`
	IDReferences []xmlIDReference `xml:"IdReference"`
}

type xmlInvoiceOrderInfo struct {
	OrderReference xmlOrderReference `xml:"OrderReference"`
	OrderIDInfo    *struct {
		OrderID   string `xml:"orderID,attr"`
		OrderDate string `xml:"orderDate,attr"`
	} `xml:"OrderIDInfo"`
	MasterAgreementReference *struct {
		AgreementID string `xml:"agreementID,attr"`
	} `xml:"MasterAgreementReference"`
	MasterAgreementIDInfo *struct {
		AgreementID string `xml:"agreementID,attr"`
	} `xml:"MasterAgreementIDInfo"`
}

type xmlInvoiceOrder struct {
	OrderInfo    xmlInvoiceOrderInfo    `xml:"InvoiceDetailOrderInfo"`
	Items        []xmlInvoiceDetailItem `xml:"InvoiceDetailItem"`
	ServiceItems []xmlInvoiceDetailItem `xml:"InvoiceDetailServiceItem"`
}

type xmlInvoiceDetailHeaderOrder struct {
	OrderInfo    xmlInvoiceOrderInfo     `xml:"InvoiceDetailOrderInfo"`
	OrderSummary *xmlInvoiceOrderSummary `xml:"InvoiceDetailOrderSummary"`
}

type xmlInvoiceOrderSummary struct {
	InvoiceLineNumber string   `xml:"invoiceLineNumber,attr"`
	SubtotalAmount    xmlTotal `xml:"SubtotalAmount"`
}

type xmlInvoiceDiscount struct {
	PercentageRate string   `xml:"percentageRate,attr"`
	Money          xmlMoney `xml:"Money"`
}

type xmlPriceBasisQuantity struct {
	Quantity         string `xml:"quantity,attr"`
	ConversionFactor string `xml:"conversionFactor,attr"`
	UnitOfMeasure    string `xml:"UnitOfMeasure"`
}

type xmlInvoiceDetailItem struct {
	InvoiceLineNumber       string                 `xml:"invoiceLineNumber,attr"`
	Quantity                string                 `xml:"quantity,attr"`
	ItemType                string                 `xml:"itemType,attr"`
	ParentInvoiceLineNumber string                 `xml:"parentInvoiceLineNumber,attr"`
	ParentLineNumber        string                 `xml:"parentLineNumber,attr"`
	UnitOfMeasure           string                 `xml:"UnitOfMeasure"`
	UnitPrice               xmlTotal               `xml:"UnitPrice"`
	UnitRate                *xmlUnitRate           `xml:"UnitRate"`
	PriceBasisQty           *xmlPriceBasisQuantity `xml:"PriceBasisQuantity"`
	ItemRef                 struct {
		LineNumber  string      `xml:"lineNumber,attr"`
		ItemID      xmlItemID   `xml:"ItemID"`
		Description xmlLangText `xml:"Description"`
	} `xml:"InvoiceDetailItemReference"`
	ServiceItemRef *struct {
		LineNumber  string      `xml:"lineNumber,attr"`
		ItemID      xmlItemID   `xml:"ItemID"`
		Description xmlLangText `xml:"Description"`
	} `xml:"InvoiceDetailServiceItemReference"`
	Description           xmlLangText         `xml:"Description"`
	SubtotalAmount        xmlTotal            `xml:"SubtotalAmount"`
	Tax                   *xmlTax             `xml:"Tax"`
	LineShipping          *xmlTotal           `xml:"InvoiceDetailLineShipping"`
	ShippingAmount        *xmlTotal           `xml:"ShippingAmount"`
	LineSpecialHandling   *xmlTotal           `xml:"InvoiceDetailLineSpecialHandling"`
	SpecialHandlingAmount *xmlTotal           `xml:"SpecialHandlingAmount"`
	Discount              *xmlInvoiceDiscount `xml:"InvoiceDetailDiscount"`
	TotalCharges          *xmlTotal           `xml:"TotalCharges"`
	TotalAllowances       *xmlTotal           `xml:"TotalAllowances"`
	GrossAmount           xmlTotal            `xml:"GrossAmount"`
	NetAmount             xmlTotal            `xml:"NetAmount"`
	Extrinsics            []xmlExtrinsic      `xml:"Extrinsic"`
}

type xmlUnitRate struct {
	Money         xmlMoney `xml:"Money"`
	UnitOfMeasure string   `xml:"UnitOfMeasure"`
}

type xmlInvoiceSummary struct {
	SubtotalAmount        xmlTotal            `xml:"SubtotalAmount"`
	Tax                   *xmlTax             `xml:"Tax"`
	SpecialHandlingAmount *xmlTotal           `xml:"SpecialHandlingAmount"`
	ShippingAmount        *xmlTotal           `xml:"ShippingAmount"`
	InvoiceDetailDiscount *xmlInvoiceDiscount `xml:"InvoiceDetailDiscount"`
	Discount              *xmlInvoiceDiscount `xml:"Discount"`
	TotalCharges          *xmlTotal           `xml:"TotalCharges"`
	TotalAllowances       *xmlTotal           `xml:"TotalAllowances"`
	GrossAmount           xmlTotal            `xml:"GrossAmount"`
	NetAmount             xmlTotal            `xml:"NetAmount"`
	DepositAmount         *xmlTotal           `xml:"DepositAmount"`
	DueAmount             xmlTotal            `xml:"DueAmount"`
}

type xmlTax struct {
	Money       xmlMoney       `xml:"Money"`
	Description xmlLangText    `xml:"Description"`
	TaxDetails  []xmlTaxDetail `xml:"TaxDetail"`
}

type xmlTaxDetail struct {
	Category          string      `xml:"category,attr"`
	Purpose           string      `xml:"purpose,attr"`
	PercentageRate    string      `xml:"percentageRate,attr"`
	IsIncludedInPrice string      `xml:"isIncludedInPrice,attr"`
	TaxableAmount     xmlTotal    `xml:"TaxableAmount"`
	TaxAmount         xmlTotal    `xml:"TaxAmount"`
	Description       xmlLangText `xml:"Description"`
}

type xmlOrderReference struct {
	OrderID           string               `xml:"orderID,attr"`
	OrderDate         string               `xml:"orderDate,attr"`
	DocumentReference xmlDocumentReference `xml:"DocumentReference"`
}

type xmlDocumentReference struct {
	PayloadID string `xml:"payloadID,attr"`
}

type xmlItemID struct {
	SupplierPartID    string `xml:"SupplierPartID"`
	SupplierPartAuxID string `xml:"SupplierPartAuxiliaryID"`
}

type xmlItemDetail struct {
	UnitPrice          xmlTotal               `xml:"UnitPrice"`
	Description        xmlLangText            `xml:"Description"`
	UnitOfMeasure      string                 `xml:"UnitOfMeasure"`
	Classifications    []xmlClassification    `xml:"Classification"`
	ManufacturerPartID string                 `xml:"ManufacturerPartID"`
	ManufacturerName   string                 `xml:"ManufacturerName"`
	LeadTime           string                 `xml:"LeadTime"`
	PriceBasisQty      *xmlPriceBasisQuantity `xml:"PriceBasisQuantity"`
	Extrinsics         []xmlExtrinsic         `xml:"Extrinsic"`
}

type xmlClassification struct {
	Domain string `xml:"domain,attr"`
	Value  string `xml:",chardata"`
}

type xmlExtrinsic struct {
	Name  string `xml:"name,attr"`
	Value string `xml:",chardata"`
}

type xmlTotal struct {
	Money xmlMoney `xml:"Money"`
}

type xmlMoneyDesc struct {
	Money       xmlMoney    `xml:"Money"`
	Description xmlLangText `xml:"Description"`
}

type xmlMoney struct {
	Currency string `xml:"currency,attr"`
	Amount   string `xml:",chardata"`
}

type xmlPaymentTerm struct {
	PayInNumberOfDays string `xml:"payInNumberOfDays,attr"`
}

type xmlShipTo struct {
	Address *xmlAddress `xml:"Address"`
}

type xmlBillTo struct {
	Address *xmlAddress `xml:"Address"`
}

type xmlContact struct {
	Role            string             `xml:"role,attr"`
	Name            xmlLangText        `xml:"Name"`
	PostalAddresses []xmlPostalAddress `xml:"PostalAddress"`
	Email           string             `xml:"Email"`
	Phone           *xmlPhone          `xml:"Phone"`
}

type xmlAddress struct {
	AddressID     string           `xml:"addressID,attr"`
	Name          xmlLangText      `xml:"Name"`
	PostalAddress xmlPostalAddress `xml:"PostalAddress"`
	Email         string           `xml:"Email"`
	Phone         *xmlPhone        `xml:"Phone"`
}

type xmlPostalAddress struct {
	Name       string   `xml:"name,attr"`
	DeliverTo  []string `xml:"DeliverTo"`
	Street     []string `xml:"Street"`
	City       string   `xml:"City"`
	State      string   `xml:"State"`
	PostalCode string   `xml:"PostalCode"`
	Country    struct {
		ISOCountryCode string `xml:"isoCountryCode,attr"`
		Text           string `xml:",chardata"`
	} `xml:"Country"`
}

type xmlPhone struct {
	TelephoneNumber struct {
		CountryCode struct {
			ISOCountryCode string `xml:"isoCountryCode,attr"`
			Text           string `xml:",chardata"`
		} `xml:"CountryCode"`
		AreaOrCityCode string `xml:"AreaOrCityCode"`
		Number         string `xml:"Number"`
	} `xml:"TelephoneNumber"`
}

type xmlLangText struct {
	Lang string `xml:"lang,attr"`
	Text string `xml:",chardata"`
}
