package cxml

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/xml"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ParseOptions configures cXML parsing and mathematical verification.
type ParseOptions struct {
	Rounding                RoundingMode
	AllowPositiveCreditMemo bool
	TrustedCerts            []*x509.Certificate
	TrustedKeys             []crypto.PublicKey
	RequireSignature        bool
	Now                     time.Time
}

// ParseEnvelope unpacks direct XML or RFC 2387 multipart/related, enforces the DTD firewall,
// parses the cXML 1.2 payload, and runs exact int64 auditing.
func ParseEnvelope(contentType string, body []byte, opts ParseOptions) (*Document, error) {
	env, err := UnpackEnvelope(contentType, body)
	if err != nil {
		return nil, err
	}
	prolog, err := InspectProlog(env.XMLBytes)
	if err != nil {
		return nil, err
	}
	doc, err := parseWithProlog(prolog, opts)
	if err != nil {
		return nil, err
	}
	doc.Attachments = env.Attachments
	if cidDiags := validateCIDReferences(prolog.Cleaned, env.Attachments); len(cidDiags) > 0 {
		doc.ParseDiagnostics = append(doc.ParseDiagnostics, cidDiags...)
		doc.Diagnostics = append(doc.Diagnostics, cidDiags...)
	}
	return doc, nil
}

// Parse validates prolog security, parses raw cXML 1.2 XML bytes, and runs Audit.
func Parse(raw []byte, opts ParseOptions) (*Document, error) {
	prolog, err := InspectProlog(raw)
	if err != nil {
		return nil, err
	}
	return parseWithProlog(prolog, opts)
}

func parseWithProlog(prolog PrologInfo, opts ParseOptions) (*Document, error) {

	var root xmlCXML
	dec := xml.NewDecoder(bytes.NewReader(prolog.Cleaned))
	dec.Strict = true
	dec.Entity = map[string]string{}
	dec.CharsetReader = cxmlCharsetReader
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedXML, err)
	}

	if opts.Rounding == "" {
		opts.Rounding = RoundingHalfUp
	}

	dtdVersion := prolog.DTDVersion
	if dtdVersion == "" {
		dtdVersion = strings.TrimSpace(root.Version)
	}
	doc := &Document{
		PayloadID:        strings.TrimSpace(root.PayloadID),
		Timestamp:        strings.TrimSpace(root.Timestamp),
		Lang:             strings.TrimSpace(root.Lang),
		DTDVersion:       dtdVersion,
		DTDFile:          prolog.DTDFile,
		SignatureVersion: strings.TrimSpace(root.SignatureVersion),
		Header:           mapHeader(root.Header),
	}

	if root.Request != nil {
		doc.DeploymentMode = strings.TrimSpace(root.Request.DeploymentMode)
		if err := populateRequest(doc, root.Request, opts); err != nil {
			return nil, err
		}
	} else if root.Message != nil {
		doc.DeploymentMode = strings.TrimSpace(root.Message.DeploymentMode)
		if err := populateMessage(doc, root.Message, opts); err != nil {
			return nil, err
		}
	} else if root.Response != nil {
		populateResponse(doc, root.Response)
	} else {
		return nil, fmt.Errorf("%w: <cXML> must contain <Request>, <Message>, or <Response>", ErrMalformedXML)
	}

	if sigDiags := verifyXMLDSigWithOpts(prolog.Cleaned, doc, opts); len(sigDiags) > 0 {
		doc.Diagnostics = append(doc.Diagnostics, sigDiags...)
	}

	if doc.Diagnostics == nil {
		doc.ParseDiagnostics = []Diagnostic{}
	} else {
		doc.ParseDiagnostics = slices.Clone(doc.Diagnostics)
	}
	doc.Diagnostics = Audit(doc, AuditOptions{
		Rounding:                opts.Rounding,
		AllowPositiveCreditMemo: opts.AllowPositiveCreditMemo,
	})
	return doc, nil
}

func populateRequest(doc *Document, req *xmlRequest, opts ParseOptions) error {
	known := 0
	if req.PunchOutSetupRequest != nil {
		known++
	}
	if req.OrderRequest != nil {
		known++
	}
	if req.ConfirmationRequest != nil {
		known++
	}
	if req.ShipNoticeRequest != nil {
		known++
	}
	if req.InvoiceDetailRequest != nil {
		known++
	}
	if req.StatusUpdateRequest != nil {
		known++
	}
	if req.ProfileRequest != nil {
		known++
	}
	total := known + len(req.Other)
	if total != 1 {
		return fmt.Errorf("%w: <Request> must contain exactly one request payload (found %d)", ErrMalformedXML, total)
	}
	if known == 0 && len(req.Other) == 1 {
		rawType := strings.TrimSpace(req.Other[0].XMLName.Local)
		doc.DocType = DocUnsupported
		doc.RawDocType = rawType
		doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
			Severity: "warning",
			Code:     "WARN_UNSUPPORTED_DOC_TYPE",
			Field:    "Request." + rawType,
			Message:  fmt.Sprintf("Unmodelled cXML Request payload <%s> parsed at envelope level only.", rawType),
		})
		return nil
	}

	switch {
	case req.PunchOutSetupRequest != nil:
		doc.DocType = DocPunchOutSetupRequest
		doc.PunchOutSetup = mapPunchOutSetup(req.PunchOutSetupRequest)
	case req.OrderRequest != nil:
		doc.DocType = DocOrderRequest
		ord, diags, err := mapOrderRequest(req.OrderRequest, opts)
		if err != nil {
			return err
		}
		doc.Order = ord
		doc.Diagnostics = append(doc.Diagnostics, diags...)
	case req.ConfirmationRequest != nil:
		doc.DocType = DocConfirmationRequest
		conf, diags, err := mapConfirmationRequest(req.ConfirmationRequest)
		if err != nil {
			return err
		}
		doc.Confirmation = conf
		doc.Diagnostics = append(doc.Diagnostics, diags...)
	case req.ShipNoticeRequest != nil:
		doc.DocType = DocShipNoticeRequest
		sn, diags, err := mapShipNoticeRequest(req.ShipNoticeRequest)
		if err != nil {
			return err
		}
		doc.ShipNotice = sn
		doc.Diagnostics = append(doc.Diagnostics, diags...)
	case req.InvoiceDetailRequest != nil:
		doc.DocType = DocInvoiceDetailRequest
		inv, diags, err := mapInvoiceDetailRequest(req.InvoiceDetailRequest, opts)
		if err != nil {
			return err
		}
		doc.Invoice = inv
		doc.Diagnostics = append(doc.Diagnostics, diags...)
	case req.StatusUpdateRequest != nil:
		doc.DocType = DocStatusUpdateRequest
		su := req.StatusUpdateRequest
		code := 0
		if su.Status != nil {
			rawCode := strings.TrimSpace(su.Status.Code)
			parsedCode, err := strconv.Atoi(rawCode)
			if rawCode == "" || err != nil || parsedCode < 100 || parsedCode > 599 {
				doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
					Severity: "error",
					Code:     "ERR_INVALID_STATUS_CODE",
					Field:    "StatusUpdateRequest.Status.code",
					Message:  fmt.Sprintf("Invalid Status/@code %q.", su.Status.Code),
				})
			} else {
				code = parsedCode
			}
		}
		invType := ""
		if su.InvoiceStatus != nil {
			invType = strings.TrimSpace(su.InvoiceStatus.Type)
		}
		payType := ""
		if su.PaymentStatus != nil {
			payType = strings.TrimSpace(su.PaymentStatus.Type)
		}
		doc.StatusUpdate = &StatusUpdate{
			DocumentPayloadID: strings.TrimSpace(su.DocumentReference.PayloadID),
			Code:              code,
			Text:              safeStatusText(su.Status),
			Message:           safeStatusBody(su.Status),
			InvoiceStatusType: invType,
			PaymentStatusType: payType,
		}
	case req.ProfileRequest != nil:
		doc.DocType = DocProfileRequest
	}
	return nil
}

func populateMessage(doc *Document, msg *xmlMessage, opts ParseOptions) error {
	known := 0
	if msg.PunchOutOrderMessage != nil {
		known++
	}
	total := known + len(msg.Other)
	if total != 1 {
		return fmt.Errorf("%w: <Message> must contain exactly one message payload (found %d)", ErrMalformedXML, total)
	}
	if known == 0 && len(msg.Other) == 1 {
		rawType := strings.TrimSpace(msg.Other[0].XMLName.Local)
		doc.DocType = DocUnsupported
		doc.RawDocType = rawType
		doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
			Severity: "warning",
			Code:     "WARN_UNSUPPORTED_DOC_TYPE",
			Field:    "Message." + rawType,
			Message:  fmt.Sprintf("Unmodelled cXML Message payload <%s> parsed at envelope level only.", rawType),
		})
		return nil
	}
	doc.DocType = DocPunchOutOrderMessage
	po, diags, err := mapPunchOutOrderMessage(msg.PunchOutOrderMessage, opts)
	if err != nil {
		return err
	}
	doc.PunchOutOrder = po
	doc.Diagnostics = append(doc.Diagnostics, diags...)
	return nil
}

func populateResponse(doc *Document, resp *xmlResponse) {
	rawCode := strings.TrimSpace(resp.Status.Code)
	code, err := strconv.Atoi(rawCode)
	if rawCode == "" || err != nil || code < 100 || code > 599 {
		code = 0
		doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
			Severity: "error",
			Code:     "ERR_INVALID_STATUS_CODE",
			Field:    "Response.Status.code",
			Message:  fmt.Sprintf("Invalid Status/@code %q.", resp.Status.Code),
		})
	}
	r := &Response{
		StatusCode: code,
		StatusText: strings.TrimSpace(resp.Status.Text),
		StatusBody: strings.TrimSpace(resp.Status.Body),
	}
	if resp.PunchOutSetupResponse != nil {
		doc.DocType = DocPunchOutSetupResponse
		r.StartURL = strings.TrimSpace(resp.PunchOutSetupResponse.StartPage.URL)
	} else {
		doc.DocType = DocResponse
	}
	if resp.ProfileResponse != nil {
		r.EffectiveAt = strings.TrimSpace(resp.ProfileResponse.EffectiveDate)
		r.LastRefresh = strings.TrimSpace(resp.ProfileResponse.LastRefresh)
		for _, tx := range resp.ProfileResponse.Transactions {
			pt := ProfileTransaction{
				RequestName: strings.TrimSpace(tx.RequestName),
				URL:         strings.TrimSpace(tx.URL),
			}
			if len(tx.Options) > 0 {
				pt.Options = make(map[string]string, len(tx.Options))
				for _, opt := range tx.Options {
					k := strings.TrimSpace(opt.Name)
					if k != "" {
						pt.Options[k] = strings.TrimSpace(opt.Value)
					}
				}
			}
			r.Transactions = append(r.Transactions, pt)
		}
	}
	doc.Response = r
}

func mapCredentialMac(m *xmlCredentialMac) *CredentialMac {
	if m == nil {
		return nil
	}
	return &CredentialMac{
		Type:           strings.TrimSpace(m.Type),
		Algorithm:      strings.TrimSpace(m.Algorithm),
		CreationDate:   strings.TrimSpace(m.CreationDate),
		ExpirationDate: strings.TrimSpace(m.ExpirationDate),
		Value:          strings.TrimSpace(m.Value),
	}
}

func mapHeader(h *xmlHeader) Header {
	if h == nil {
		return Header{}
	}
	out := Header{
		UserAgent: strings.TrimSpace(h.Sender.UserAgent),
	}
	for _, c := range h.From.Credentials {
		out.FromCredentials = append(out.FromCredentials, Credential{
			Domain:        strings.TrimSpace(c.Domain),
			Type:          strings.TrimSpace(c.Type),
			Identity:      strings.TrimSpace(c.Identity),
			CredentialMac: mapCredentialMac(c.CredentialMac),
		})
	}
	for _, c := range h.To.Credentials {
		out.ToCredentials = append(out.ToCredentials, Credential{
			Domain:        strings.TrimSpace(c.Domain),
			Type:          strings.TrimSpace(c.Type),
			Identity:      strings.TrimSpace(c.Identity),
			CredentialMac: mapCredentialMac(c.CredentialMac),
		})
	}
	for _, c := range h.Sender.Credentials {
		out.SenderCredentials = append(out.SenderCredentials, Credential{
			Domain:        strings.TrimSpace(c.Domain),
			Type:          strings.TrimSpace(c.Type),
			Identity:      strings.TrimSpace(c.Identity),
			SharedSecret:  strings.TrimSpace(c.SharedSecret),
			CredentialMac: mapCredentialMac(c.CredentialMac),
		})
	}
	return out
}

func mapPunchOutSetup(p *xmlPunchOutSetupRequest) *PunchOutSetup {
	out := &PunchOutSetup{
		Operation:          strings.TrimSpace(p.Operation),
		BuyerCookie:        strings.TrimSpace(p.BuyerCookie),
		BrowserFormPostURL: strings.TrimSpace(p.BrowserFormPost.URL),
		SupplierSetupURL:   strings.TrimSpace(p.SupplierSetup.URL),
		Extrinsics:         mapExtrinsics(p.Extrinsics),
	}
	for _, c := range p.Contacts {
		out.Contacts = append(out.Contacts, mapContact(c))
	}
	if p.ShipTo != nil && p.ShipTo.Address != nil {
		addr := mapAddress(p.ShipTo.Address)
		out.ShipTo = &addr
	}
	if p.SelectedItem != nil {
		out.SelectedPartID = strings.TrimSpace(p.SelectedItem.ItemID.SupplierPartID)
		out.SelectedPartAuxID = strings.TrimSpace(p.SelectedItem.ItemID.SupplierPartAuxID)
	}
	return out
}

func parsePriceBasisQuantity(pbq *xmlPriceBasisQuantity, diags *[]Diagnostic, line int, fieldPrefix string) (basisQtyE4, convFactorE4 int64, basisQtyStr, basisUOM string) {
	if pbq == nil {
		return 0, 0, "", ""
	}
	basisUOM = strings.TrimSpace(pbq.UnitOfMeasure)
	if rawQ := strings.TrimSpace(pbq.Quantity); rawQ != "" {
		v, err := ParseDecimalE4(rawQ)
		if err != nil {
			*diags = append(*diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_INVALID_DECIMAL",
				Line:     line,
				Field:    fieldPrefix + ".PriceBasisQuantity.quantity",
				Message:  fmt.Sprintf("Invalid PriceBasisQuantity quantity %q: %v", pbq.Quantity, err),
			})
		} else if v <= 0 {
			*diags = append(*diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_INVALID_DECIMAL",
				Line:     line,
				Field:    fieldPrefix + ".PriceBasisQuantity.quantity",
				Message:  fmt.Sprintf("PriceBasisQuantity quantity %q must be positive.", pbq.Quantity),
			})
		} else {
			basisQtyE4 = v
			basisQtyStr = FormatE4(v)
		}
	}
	if rawC := strings.TrimSpace(pbq.ConversionFactor); rawC != "" {
		v, err := ParseDecimalE4(rawC)
		if err != nil {
			*diags = append(*diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_INVALID_DECIMAL",
				Line:     line,
				Field:    fieldPrefix + ".PriceBasisQuantity.conversionFactor",
				Message:  fmt.Sprintf("Invalid PriceBasisQuantity conversionFactor %q: %v", pbq.ConversionFactor, err),
			})
		} else if v <= 0 {
			*diags = append(*diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_INVALID_DECIMAL",
				Line:     line,
				Field:    fieldPrefix + ".PriceBasisQuantity.conversionFactor",
				Message:  fmt.Sprintf("PriceBasisQuantity conversionFactor %q must be positive.", pbq.ConversionFactor),
			})
		} else {
			convFactorE4 = v
		}
	}
	return basisQtyE4, convFactorE4, basisQtyStr, basisUOM
}

func mapPunchOutOrderMessage(p *xmlPunchOutOrderMessage, opts ParseOptions) (*PunchOutOrder, []Diagnostic, error) {
	if len(p.Items) > MaxLineItems {
		return nil, nil, fmt.Errorf("%w: item count exceeds limit %d", ErrTooLarge, MaxLineItems)
	}
	var diags []Diagnostic
	currency := strings.ToUpper(strings.TrimSpace(p.Header.Total.Money.Currency))
	if currency == "" {
		for _, it := range p.Items {
			if c := strings.ToUpper(strings.TrimSpace(it.ItemDetail.UnitPrice.Money.Currency)); c != "" {
				currency = c
				break
			}
		}
	}
	if currency == "" {
		currency = "USD"
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_MISSING_CURRENCY",
			Field:    "PunchOutOrderMessageHeader.Total.Money.currency",
			Message:  "Missing ISO 4217 currency attribute on PunchOutOrderMessage total.",
		})
	}
	scale := CurrencyScale(currency)
	hasRepTotal := strings.TrimSpace(p.Header.Total.Money.Amount) != ""
	repTotal, err := parseMoneyOrWarn(p.Header.Total.Money.Amount, currency, 0, "PunchOutOrderMessageHeader.Total", &diags)
	if err != nil {
		repTotal = 0
	}

	out := &PunchOutOrder{
		BuyerCookie:      strings.TrimSpace(p.BuyerCookie),
		OperationAllowed: strings.TrimSpace(p.Header.OperationAllowed),
		Currency:         currency,
		MinorUnitScale:   scale,
		HasReportedTotal: hasRepTotal,
		ReportedTotalMin: repTotal,
		ReportedTotal:    FormatMinor(repTotal, currency),
	}

	hasOverflow := false
	for idx, it := range p.Items {
		lineNo := idx + 1
		if parsedLN, lErr := strconv.Atoi(strings.TrimSpace(it.LineNumber)); lErr == nil && parsedLN > 0 {
			lineNo = parsedLN
		}
		parentLN := 0
		if parsedParent, pErr := strconv.Atoi(strings.TrimSpace(it.ParentLineNumber)); pErr == nil && parsedParent > 0 {
			parentLN = parsedParent
		}
		invalidQty := false
		qtyE4, err := ParseDecimalE4(it.Quantity)
		if err != nil {
			invalidQty = true
			diags = append(diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_INVALID_DECIMAL",
				Line:     lineNo,
				Field:    "ItemIn.quantity",
				Message:  fmt.Sprintf("Invalid ItemIn quantity %q: %v", it.Quantity, err),
			})
		}
		priceE4, priceE8, priceDisp, priceScale, err := ParseUnitPriceFlexible(it.ItemDetail.UnitPrice.Money.Amount)
		if err != nil {
			diags = append(diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_INVALID_DECIMAL",
				Line:     lineNo,
				Field:    "ItemDetail.UnitPrice.Money",
				Message:  fmt.Sprintf("Invalid UnitPrice %q: %v", it.ItemDetail.UnitPrice.Money.Amount, err),
			})
		}
		itemCur := strings.ToUpper(strings.TrimSpace(it.ItemDetail.UnitPrice.Money.Currency))
		if itemCur == "" {
			itemCur = currency
		}
		itemScale := CurrencyScale(itemCur)
		basisQtyE4, convFactorE4, basisQtyStr, basisUOM := parsePriceBasisQuantity(it.ItemDetail.PriceBasisQty, &diags, lineNo, "ItemIn")
		priceVal := priceE4
		if priceScale == 8 {
			priceVal = priceE8
		}
		lineMin, mErr := MultiplyQtyPriceWithBasisMinorChecked(qtyE4, priceVal, priceScale, basisQtyE4, convFactorE4, itemScale, opts.Rounding)
		if mErr != nil {
			hasOverflow = true
			diags = append(diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_AMOUNT_OVERFLOW",
				Line:     lineNo,
				Field:    "ItemIn",
				Message:  fmt.Sprintf("Line %d amount overflows int64: %v", lineNo, mErr),
			})
		}

		unspsc, classDom := firstClassification(it.ItemDetail.Classifications)
		leadTime, _ := strconv.Atoi(strings.TrimSpace(it.ItemDetail.LeadTime))

		extrinsics := mergeExtrinsics(mapExtrinsics(it.Extrinsics), mapExtrinsics(it.ItemDetail.Extrinsics))
		out.Items = append(out.Items, PunchOutOrderItem{
			LineNumber:              lineNo,
			ItemType:                strings.TrimSpace(it.ItemType),
			ParentLineNumber:        parentLN,
			HasInvalidQty:           invalidQty,
			QuantityE4:              qtyE4,
			Quantity:                FormatE4(qtyE4),
			UnitPriceE8:             priceE8,
			UnitPriceE4:             priceE4,
			UnitPrice:               priceDisp,
			PriceBasisQuantityE4:    basisQtyE4,
			PriceBasisQuantity:      basisQtyStr,
			PriceBasisUnitOfMeasure: basisUOM,
			ConversionFactorE4:      convFactorE4,
			ComputedLineMinor:       lineMin,
			ComputedLine:            FormatMinor(lineMin, itemCur),
			Currency:                itemCur,
			SupplierPartID:          strings.TrimSpace(it.ItemID.SupplierPartID),
			SupplierPartAuxID:       strings.TrimSpace(it.ItemID.SupplierPartAuxID),
			Description:             strings.TrimSpace(it.ItemDetail.Description.Text),
			UnitOfMeasure:           strings.TrimSpace(it.ItemDetail.UnitOfMeasure),
			UNSPSC:                  unspsc,
			ClassificationDom:       classDom,
			ManufacturerPartID:      strings.TrimSpace(it.ItemDetail.ManufacturerPartID),
			ManufacturerName:        strings.TrimSpace(it.ItemDetail.ManufacturerName),
			LeadTimeDays:            leadTime,
			Extrinsics:              extrinsics,
		})
	}

	childNonZeroByParent := make(map[int]bool)
	for _, it := range out.Items {
		if it.ParentLineNumber > 0 && it.ComputedLineMinor != 0 {
			childNonZeroByParent[it.ParentLineNumber] = true
		}
	}
	var sumMin int64
	for _, it := range out.Items {
		if strings.EqualFold(it.ItemType, "composite") && childNonZeroByParent[it.LineNumber] {
			continue
		}
		var addErr error
		sumMin, addErr = AddInt64Checked(sumMin, it.ComputedLineMinor)
		if addErr != nil {
			hasOverflow = true
			diags = append(diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_AMOUNT_OVERFLOW",
				Line:     it.LineNumber,
				Field:    "PunchOutOrderMessageHeader.Total",
				Message:  fmt.Sprintf("PunchOut cart sum overflows int64 at line %d: %v", it.LineNumber, addErr),
			})
		}
	}

	out.ComputedTotalMin = sumMin
	out.ComputedTotal = FormatMinor(sumMin, currency)
	out.Reconciled = !hasOverflow && out.ReportedTotalMin == out.ComputedTotalMin
	return out, diags, nil
}

func mapOrderRequest(o *xmlOrderRequest, opts ParseOptions) (*Order, []Diagnostic, error) {
	if len(o.Items) > MaxLineItems {
		return nil, nil, fmt.Errorf("%w: item count exceeds limit %d", ErrTooLarge, MaxLineItems)
	}
	var diags []Diagnostic
	hdr := o.Header
	currency := strings.ToUpper(strings.TrimSpace(hdr.Total.Money.Currency))
	if currency == "" {
		currency = "USD"
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_MISSING_CURRENCY",
			Field:    "OrderRequestHeader.Total.Money.currency",
			Message:  "Missing ISO 4217 currency attribute on OrderRequestHeader Total.",
		})
	}
	scale := CurrencyScale(currency)
	hasRepTotal := strings.TrimSpace(hdr.Total.Money.Amount) != ""
	repTotal, _ := parseMoneyCurrencyChecked(hdr.Total.Money, currency, 0, "OrderRequestHeader.Total", &diags)
	var shippingMin, taxMin int64
	hasShipping := hdr.Shipping != nil
	if hdr.Shipping != nil {
		shippingMin, _ = parseMoneyCurrencyChecked(hdr.Shipping.Money, currency, 0, "OrderRequestHeader.Shipping", &diags)
	}
	hasTax := hdr.Tax != nil
	if hdr.Tax != nil {
		taxMin, _ = parseMoneyCurrencyChecked(hdr.Tax.Money, currency, 0, "OrderRequestHeader.Tax", &diags)
	}
	payDays := 0
	if hdr.PaymentTerm != nil {
		payDays, _ = strconv.Atoi(strings.TrimSpace(hdr.PaymentTerm.PayInNumberOfDays))
	}

	out := &Order{
		OrderID:          strings.TrimSpace(hdr.OrderID),
		OrderDate:        strings.TrimSpace(hdr.OrderDate),
		Type:             strings.TrimSpace(hdr.Type),
		OrderType:        strings.TrimSpace(hdr.OrderType),
		OrderVersion:     strings.TrimSpace(hdr.OrderVersion),
		Currency:         currency,
		MinorUnitScale:   scale,
		HasReportedTotal: hasRepTotal,
		ReportedTotalMin: repTotal,
		ReportedTotal:    FormatMinor(repTotal, currency),
		HasShipping:      hasShipping,
		ShippingMinor:    shippingMin,
		Shipping:         FormatMinor(shippingMin, currency),
		HasTax:           hasTax,
		TaxMinor:         taxMin,
		Tax:              FormatMinor(taxMin, currency),
		PaymentTermDays:  payDays,
		Comments:         strings.TrimSpace(hdr.Comments.Text),
		Extrinsics:       mapExtrinsics(hdr.Extrinsics),
	}
	if hdr.BillTo != nil && hdr.BillTo.Address != nil {
		addr := mapAddress(hdr.BillTo.Address)
		out.BillTo = &addr
	}
	if hdr.ShipTo != nil && hdr.ShipTo.Address != nil {
		addr := mapAddress(hdr.ShipTo.Address)
		out.ShipTo = &addr
	}
	for _, c := range hdr.Contacts {
		out.Contacts = append(out.Contacts, mapContact(c))
	}

	hasOverflow := false
	for idx, it := range o.Items {
		lineNo := idx + 1
		if parsedLN, err := strconv.Atoi(strings.TrimSpace(it.LineNumber)); err == nil && parsedLN > 0 {
			lineNo = parsedLN
		}
		parentLN := 0
		if parsedParent, pErr := strconv.Atoi(strings.TrimSpace(it.ParentLineNumber)); pErr == nil && parsedParent > 0 {
			parentLN = parsedParent
		}
		invalidQty := false
		qtyE4, err := ParseDecimalE4(it.Quantity)
		if err != nil {
			invalidQty = true
			diags = append(diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_INVALID_DECIMAL",
				Line:     lineNo,
				Field:    "ItemOut.quantity",
				Message:  fmt.Sprintf("Invalid ItemOut quantity %q: %v", it.Quantity, err),
			})
		}
		isBlanketItem := it.BlanketItemDetail != nil && strings.TrimSpace(it.ItemDetail.UnitPrice.Money.Amount) == "" && strings.TrimSpace(it.ItemDetail.Description.Text) == ""
		var priceE4, priceE8 int64
		var priceDisp string
		priceScale := 4
		itemCur := currency
		if isBlanketItem {
			if it.BlanketItemDetail.UnitPrice != nil && strings.TrimSpace(it.BlanketItemDetail.UnitPrice.Money.Amount) != "" {
				priceE4, priceE8, priceDisp, priceScale, err = ParseUnitPriceFlexible(it.BlanketItemDetail.UnitPrice.Money.Amount)
				if err != nil {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_INVALID_DECIMAL",
						Line:     lineNo,
						Field:    "ItemOut.BlanketItemDetail.UnitPrice.Money",
						Message:  fmt.Sprintf("Invalid UnitPrice %q: %v", it.BlanketItemDetail.UnitPrice.Money.Amount, err),
					})
				}
				if c := strings.ToUpper(strings.TrimSpace(it.BlanketItemDetail.UnitPrice.Money.Currency)); c != "" {
					itemCur = c
				}
			} else {
				priceDisp = "0.00"
			}
		} else {
			priceE4, priceE8, priceDisp, priceScale, err = ParseUnitPriceFlexible(it.ItemDetail.UnitPrice.Money.Amount)
			if err != nil {
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_INVALID_DECIMAL",
					Line:     lineNo,
					Field:    "ItemOut.ItemDetail.UnitPrice.Money",
					Message:  fmt.Sprintf("Invalid UnitPrice %q: %v", it.ItemDetail.UnitPrice.Money.Amount, err),
				})
			}
			if c := strings.ToUpper(strings.TrimSpace(it.ItemDetail.UnitPrice.Money.Currency)); c != "" {
				itemCur = c
			}
		}
		itemScale := CurrencyScale(itemCur)
		basisQtyE4, convFactorE4, basisQtyStr, basisUOM := parsePriceBasisQuantity(it.ItemDetail.PriceBasisQty, &diags, lineNo, "ItemOut")
		priceVal := priceE4
		if priceScale == 8 {
			priceVal = priceE8
		}
		lineMin, mErr := MultiplyQtyPriceWithBasisMinorChecked(qtyE4, priceVal, priceScale, basisQtyE4, convFactorE4, itemScale, opts.Rounding)
		if mErr != nil {
			hasOverflow = true
			diags = append(diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_AMOUNT_OVERFLOW",
				Line:     lineNo,
				Field:    "ItemOut",
				Message:  fmt.Sprintf("Order line %d amount overflows int64: %v", lineNo, mErr),
			})
		}

		var lineShipMin, lineTaxMin int64
		var lineShipStr, lineTaxStr string
		var lineTaxDetails []TaxDetail
		hasLineShip := it.Shipping != nil
		if it.Shipping != nil {
			lineShipMin, _ = parseMoneyCurrencyChecked(it.Shipping.Money, itemCur, lineNo, "ItemOut.Shipping", &diags)
			lineShipStr = FormatMinor(lineShipMin, itemCur)
		}
		hasLineTax := it.Tax != nil
		if it.Tax != nil {
			lineTaxMin, _ = parseMoneyCurrencyChecked(it.Tax.Money, itemCur, lineNo, "ItemOut.Tax", &diags)
			lineTaxStr = FormatMinor(lineTaxMin, itemCur)
			lineTaxDetails = mapTaxDetails(it.Tax.TaxDetails, itemCur, &diags, lineNo)
		}

		desc := strings.TrimSpace(it.ItemDetail.Description.Text)
		uom := strings.TrimSpace(it.ItemDetail.UnitOfMeasure)
		unspsc, classDom := firstClassification(it.ItemDetail.Classifications)
		extrinsics := mergeExtrinsics(mapExtrinsics(it.Extrinsics), mapExtrinsics(it.ItemDetail.Extrinsics))
		if isBlanketItem {
			if desc == "" {
				desc = strings.TrimSpace(it.BlanketItemDetail.Description.Text)
			}
			if uom == "" {
				uom = strings.TrimSpace(it.BlanketItemDetail.UnitOfMeasure)
			}
			if unspsc == "" {
				unspsc, classDom = firstClassification(it.BlanketItemDetail.Classifications)
			}
			extrinsics = mergeExtrinsics(extrinsics, mapExtrinsics(it.BlanketItemDetail.Extrinsics))
		}

		out.Items = append(out.Items, OrderItem{
			LineNumber:              lineNo,
			ItemType:                strings.TrimSpace(it.ItemType),
			ParentLineNumber:        parentLN,
			HasInvalidQty:           invalidQty,
			QuantityE4:              qtyE4,
			Quantity:                FormatE4(qtyE4),
			UnitPriceE8:             priceE8,
			UnitPriceE4:             priceE4,
			UnitPrice:               priceDisp,
			PriceBasisQuantityE4:    basisQtyE4,
			PriceBasisQuantity:      basisQtyStr,
			PriceBasisUnitOfMeasure: basisUOM,
			ConversionFactorE4:      convFactorE4,
			ComputedLineMinor:       lineMin,
			ComputedLine:            FormatMinor(lineMin, itemCur),
			Currency:                itemCur,
			HasShipping:             hasLineShip,
			ShippingMinor:           lineShipMin,
			Shipping:                lineShipStr,
			HasTax:                  hasLineTax,
			TaxMinor:                lineTaxMin,
			Tax:                     lineTaxStr,
			TaxDetails:              lineTaxDetails,
			RequestedDeliveryDate:   strings.TrimSpace(it.RequestedDeliveryDate),
			SupplierPartID:          strings.TrimSpace(it.ItemID.SupplierPartID),
			SupplierPartAuxID:       strings.TrimSpace(it.ItemID.SupplierPartAuxID),
			Description:             desc,
			UnitOfMeasure:           uom,
			UNSPSC:                  unspsc,
			ClassificationDom:       classDom,
			ManufacturerPartID:      strings.TrimSpace(it.ItemDetail.ManufacturerPartID),
			ManufacturerName:        strings.TrimSpace(it.ItemDetail.ManufacturerName),
			Comments:                strings.TrimSpace(it.Comments.Text),
			Extrinsics:              extrinsics,
		})
	}

	childNonZeroByParent := make(map[int]bool)
	for _, it := range out.Items {
		if it.ParentLineNumber > 0 && (it.ComputedLineMinor != 0 || it.ShippingMinor != 0 || it.TaxMinor != 0) {
			childNonZeroByParent[it.ParentLineNumber] = true
		}
	}
	var subMin, lineShipSum, lineTaxSum int64
	for _, it := range out.Items {
		if strings.EqualFold(it.ItemType, "composite") && childNonZeroByParent[it.LineNumber] {
			continue
		}
		var addErr error
		subMin, addErr = AddInt64Checked(subMin, it.ComputedLineMinor)
		if addErr == nil {
			lineShipSum, addErr = AddInt64Checked(lineShipSum, it.ShippingMinor)
		}
		if addErr == nil {
			lineTaxSum, addErr = AddInt64Checked(lineTaxSum, it.TaxMinor)
		}
		if addErr != nil {
			hasOverflow = true
			diags = append(diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_AMOUNT_OVERFLOW",
				Line:     it.LineNumber,
				Field:    "OrderRequestHeader.Total",
				Message:  fmt.Sprintf("Order subtotal overflows int64 at line %d: %v", it.LineNumber, addErr),
			})
		}
	}
	out.ComputedSubMin = subMin
	out.ComputedSub = FormatMinor(subMin, currency)
	effectiveShipMin := shippingMin
	if !out.HasShipping && lineShipSum != 0 {
		effectiveShipMin = lineShipSum
	}
	effectiveTaxMin := taxMin
	if !out.HasTax && lineTaxSum != 0 {
		effectiveTaxMin = lineTaxSum
	}
	// Per cXML 1.2 User's Guide and SAP Ariba / Coupa PO semantics, OrderRequestHeader/Total
	// is the sum of extended <ItemOut> merchandise subtotals only (excluding header Shipping/Tax).
	// Tolerate non-conforming senders that include Shipping+Tax in Total with a warning.
	grossMin, grossErr := AddInt64Checked(subMin, effectiveShipMin)
	if grossErr == nil {
		grossMin, grossErr = AddInt64Checked(grossMin, effectiveTaxMin)
	}
	if grossErr != nil {
		hasOverflow = true
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_AMOUNT_OVERFLOW",
			Field:    "OrderRequestHeader.Total",
			Message:  fmt.Sprintf("Order computed total overflows int64: %v", grossErr),
		})
	}
	out.ComputedTotalMin = subMin
	out.ComputedTotal = FormatMinor(out.ComputedTotalMin, currency)
	isDelete := strings.EqualFold(out.Type, "delete")
	isBlanket := strings.EqualFold(out.OrderType, "blanket")
	if !hasOverflow && !isBlanket && !isDelete && (effectiveShipMin != 0 || effectiveTaxMin != 0) && out.ReportedTotalMin == grossMin && grossMin != subMin {
		out.TotalIncludesCharges = true
	}
	out.Reconciled = !hasOverflow && (isBlanket ||
		out.ReportedTotalMin == subMin ||
		out.TotalIncludesCharges ||
		(isDelete && (len(out.Items) == 0 || out.ReportedTotalMin == 0)))
	return out, diags, nil
}

func mapConfirmationRequest(c *xmlConfirmationRequest) (*Confirmation, []Diagnostic, error) {
	if len(c.Items) > MaxLineItems {
		return nil, nil, fmt.Errorf("%w: confirmation items exceed %d", ErrTooLarge, MaxLineItems)
	}
	var diags []Diagnostic
	out := &Confirmation{
		ConfirmID:  strings.TrimSpace(c.Header.ConfirmID),
		NoticeDate: strings.TrimSpace(c.Header.NoticeDate),
		Type:       strings.TrimSpace(c.Header.Type),
		Operation:  strings.TrimSpace(c.Header.Operation),
		OrderID:    strings.TrimSpace(c.OrderReference.OrderID),
		OrderDate:  strings.TrimSpace(c.OrderReference.OrderDate),
		PayloadRef: strings.TrimSpace(c.OrderReference.DocumentReference.PayloadID),
		Comments:   strings.TrimSpace(c.Header.Comments.Text),
		Extrinsics: mapExtrinsics(c.Header.Extrinsics),
	}
	for idx, it := range c.Items {
		ln := idx + 1
		if parsed, err := strconv.Atoi(strings.TrimSpace(it.LineNumber)); err == nil && parsed > 0 {
			ln = parsed
		}
		invalidQty := false
		qtyE4, err := ParseDecimalE4(it.Quantity)
		if err != nil {
			invalidQty = true
			diags = append(diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_INVALID_DECIMAL",
				Line:     ln,
				Field:    "ConfirmationItem.quantity",
				Message:  fmt.Sprintf("Invalid ConfirmationItem quantity %q: %v", it.Quantity, err),
			})
		}
		invalidStatusQty := false
		var statusQtyE4 int64
		statusType := ""
		estDelivery := ""
		comments := ""
		uom := strings.TrimSpace(it.UnitOfMeasure)
		var mappedStatuses []ConfirmationStatus
		for sIdx, st := range it.Statuses {
			stQty := qtyE4
			if strings.TrimSpace(st.Quantity) != "" {
				if sq, sqErr := ParseDecimalE4(st.Quantity); sqErr == nil {
					stQty = sq
				} else {
					invalidStatusQty = true
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_INVALID_DECIMAL",
						Line:     ln,
						Field:    "ConfirmationStatus.quantity",
						Message:  fmt.Sprintf("Invalid ConfirmationStatus quantity %q: %v", st.Quantity, sqErr),
					})
				}
			}
			stUOM := strings.TrimSpace(st.UnitOfMeasure)
			if stUOM == "" {
				stUOM = uom
			}
			mappedStatuses = append(mappedStatuses, ConfirmationStatus{
				Type:                  strings.TrimSpace(st.Type),
				QuantityE4:            stQty,
				Quantity:              FormatE4(stQty),
				EstimatedDeliveryDate: strings.TrimSpace(st.DeliveryDate),
				UnitOfMeasure:         stUOM,
				Comments:              strings.TrimSpace(st.Comments.Text),
			})
			if sIdx == 0 {
				statusType = strings.TrimSpace(st.Type)
				statusQtyE4 = stQty
				estDelivery = strings.TrimSpace(st.DeliveryDate)
				comments = strings.TrimSpace(st.Comments.Text)
				if uom == "" {
					uom = stUOM
				}
			}
		}
		ci := ConfirmationItem{
			LineNumber:            ln,
			HasInvalidQty:         invalidQty,
			HasInvalidStatusQty:   invalidStatusQty,
			StatusCount:           len(it.Statuses),
			QuantityE4:            qtyE4,
			Quantity:              FormatE4(qtyE4),
			UnitOfMeasure:         uom,
			StatusType:            statusType,
			StatusQuantityE4:      statusQtyE4,
			StatusQuantity:        FormatE4(statusQtyE4),
			EstimatedDeliveryDate: estDelivery,
			Comments:              comments,
		}
		if len(mappedStatuses) > 1 || (len(mappedStatuses) == 1 && mappedStatuses[0].UnitOfMeasure != "" && uom != "" && !strings.EqualFold(mappedStatuses[0].UnitOfMeasure, uom)) {
			ci.Statuses = mappedStatuses
		}
		out.Items = append(out.Items, ci)
	}
	return out, diags, nil
}

func mapShipNoticeRequest(s *xmlShipNoticeRequest) (*ShipNotice, []Diagnostic, error) {
	var diags []Diagnostic
	out := &ShipNotice{
		ShipmentID:   strings.TrimSpace(s.Header.ShipmentID),
		NoticeDate:   strings.TrimSpace(s.Header.NoticeDate),
		DeliveryDate: strings.TrimSpace(s.Header.DeliveryDate),
		Operation:    strings.TrimSpace(s.Header.Operation),
		Comments:     strings.TrimSpace(s.Header.Comments.Text),
		Extrinsics:   mapExtrinsics(s.Header.Extrinsics),
	}
	if len(s.ShipControls) > 0 {
		out.CarrierDomain = strings.TrimSpace(s.ShipControls[0].CarrierIdentifier.Domain)
		out.CarrierIdentifier = strings.TrimSpace(s.ShipControls[0].CarrierIdentifier.Value)
		out.TrackingNumber = strings.TrimSpace(s.ShipControls[0].ShipmentIdentifier)
		if len(s.ShipControls) > 1 {
			for _, sc := range s.ShipControls {
				out.ShipControls = append(out.ShipControls, ShipControl{
					CarrierDomain:     strings.TrimSpace(sc.CarrierIdentifier.Domain),
					CarrierIdentifier: strings.TrimSpace(sc.CarrierIdentifier.Value),
					TrackingNumber:    strings.TrimSpace(sc.ShipmentIdentifier),
				})
			}
		}
	}
	totalItems := 0
	var portions []ShipNoticePortion
	for _, port := range s.Portions {
		pOrdID := strings.TrimSpace(port.OrderReference.OrderID)
		pOrdDate := strings.TrimSpace(port.OrderReference.OrderDate)
		pPayloadRef := strings.TrimSpace(port.OrderReference.DocumentReference.PayloadID)
		if out.OrderID == "" && pOrdID != "" {
			out.OrderID = pOrdID
			out.OrderDate = pOrdDate
		}
		if out.PayloadRef == "" && pPayloadRef != "" && len(s.Portions) <= 1 {
			out.PayloadRef = pPayloadRef
		}
		totalItems += len(port.Items)
		if totalItems > MaxLineItems {
			return nil, nil, fmt.Errorf("%w: ship notice items exceed %d", ErrTooLarge, MaxLineItems)
		}
		var portItems []ShipNoticeItem
		for idx, it := range port.Items {
			ln := idx + 1
			if parsed, err := strconv.Atoi(strings.TrimSpace(it.LineNumber)); err == nil && parsed > 0 {
				ln = parsed
			}
			invalidQty := false
			qtyE4, err := ParseDecimalE4(it.Quantity)
			if err != nil {
				invalidQty = true
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_INVALID_DECIMAL",
					Line:     ln,
					Field:    "ShipNoticeItem.quantity",
					Message:  fmt.Sprintf("Invalid ShipNoticeItem quantity %q: %v", it.Quantity, err),
				})
			}
			item := ShipNoticeItem{
				LineNumber:    ln,
				HasInvalidQty: invalidQty,
				OrderID:       pOrdID,
				QuantityE4:    qtyE4,
				Quantity:      FormatE4(qtyE4),
				UnitOfMeasure: strings.TrimSpace(it.UnitOfMeasure),
			}
			if len(s.Portions) <= 1 {
				item.OrderID = ""
			}
			out.Items = append(out.Items, item)
			portItems = append(portItems, item)
		}
		portions = append(portions, ShipNoticePortion{
			OrderID:    pOrdID,
			OrderDate:  pOrdDate,
			PayloadRef: pPayloadRef,
			Items:      portItems,
		})
	}
	if len(portions) > 1 {
		out.Portions = portions
	}
	return out, diags, nil
}
