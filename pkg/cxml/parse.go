package cxml

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// ParseOptions configures cXML parsing and mathematical verification.
type ParseOptions struct {
	Rounding RoundingMode
}

// ParseEnvelope unpacks direct XML or RFC 2387 multipart/related, enforces the DTD firewall,
// parses the cXML 1.2 payload, and runs exact int64 auditing.
func ParseEnvelope(contentType string, body []byte, opts ParseOptions) (*Document, error) {
	env, err := UnpackEnvelope(contentType, body)
	if err != nil {
		return nil, err
	}
	doc, err := Parse(env.XMLBytes, opts)
	if err != nil {
		return nil, err
	}
	doc.Attachments = env.Attachments
	return doc, nil
}

// Parse validates prolog security, parses raw cXML 1.2 XML bytes, and runs Audit.
func Parse(raw []byte, opts ParseOptions) (*Document, error) {
	prolog, err := InspectProlog(raw)
	if err != nil {
		return nil, err
	}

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

	doc := &Document{
		PayloadID:  strings.TrimSpace(root.PayloadID),
		Timestamp:  strings.TrimSpace(root.Timestamp),
		Lang:       strings.TrimSpace(root.Lang),
		DTDVersion: prolog.DTDVersion,
		DTDFile:    prolog.DTDFile,
		Header:     mapHeader(root.Header),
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

	if doc.Diagnostics == nil {
		doc.ParseDiagnostics = []Diagnostic{}
	} else {
		doc.ParseDiagnostics = slices.Clone(doc.Diagnostics)
	}
	doc.Diagnostics = Audit(doc, AuditOptions{Rounding: opts.Rounding})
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
	}
	doc.Response = r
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
			Domain:   strings.TrimSpace(c.Domain),
			Type:     strings.TrimSpace(c.Type),
			Identity: strings.TrimSpace(c.Identity),
		})
	}
	for _, c := range h.To.Credentials {
		out.ToCredentials = append(out.ToCredentials, Credential{
			Domain:   strings.TrimSpace(c.Domain),
			Type:     strings.TrimSpace(c.Type),
			Identity: strings.TrimSpace(c.Identity),
		})
	}
	for _, c := range h.Sender.Credentials {
		out.SenderCredentials = append(out.SenderCredentials, Credential{
			Domain:       strings.TrimSpace(c.Domain),
			Type:         strings.TrimSpace(c.Type),
			Identity:     strings.TrimSpace(c.Identity),
			SharedSecret: strings.TrimSpace(c.SharedSecret),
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

func parsePriceBasisQuantity(pbq *xmlPriceBasisQuantity, diags *[]Diagnostic, line int, fieldPrefix string) (basisQtyE4, convFactorE4 int64, basisQtyStr string) {
	if pbq == nil {
		return 0, 0, ""
	}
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
	return basisQtyE4, convFactorE4, basisQtyStr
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
		basisQtyE4, convFactorE4, basisQtyStr := parsePriceBasisQuantity(it.ItemDetail.PriceBasisQty, &diags, lineNo, "ItemIn")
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
			LineNumber:           lineNo,
			ItemType:             strings.TrimSpace(it.ItemType),
			ParentLineNumber:     parentLN,
			HasInvalidQty:        invalidQty,
			QuantityE4:           qtyE4,
			Quantity:             FormatE4(qtyE4),
			UnitPriceE8:          priceE8,
			UnitPriceE4:          priceE4,
			UnitPrice:            priceDisp,
			PriceBasisQuantityE4: basisQtyE4,
			PriceBasisQuantity:   basisQtyStr,
			ConversionFactorE4:   convFactorE4,
			ComputedLineMinor:    lineMin,
			ComputedLine:         FormatMinor(lineMin, itemCur),
			Currency:             itemCur,
			SupplierPartID:       strings.TrimSpace(it.ItemID.SupplierPartID),
			SupplierPartAuxID:    strings.TrimSpace(it.ItemID.SupplierPartAuxID),
			Description:          strings.TrimSpace(it.ItemDetail.Description.Text),
			UnitOfMeasure:        strings.TrimSpace(it.ItemDetail.UnitOfMeasure),
			UNSPSC:               unspsc,
			ClassificationDom:    classDom,
			ManufacturerPartID:   strings.TrimSpace(it.ItemDetail.ManufacturerPartID),
			ManufacturerName:     strings.TrimSpace(it.ItemDetail.ManufacturerName),
			LeadTimeDays:         leadTime,
			Extrinsics:           extrinsics,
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
	repTotal, _ := parseMoneyOrWarn(hdr.Total.Money.Amount, currency, 0, "OrderRequestHeader.Total", &diags)
	var shippingMin, taxMin int64
	if hdr.Shipping != nil {
		shippingMin, _ = parseMoneyOrWarn(hdr.Shipping.Money.Amount, currency, 0, "OrderRequestHeader.Shipping", &diags)
	}
	if hdr.Tax != nil {
		taxMin, _ = parseMoneyOrWarn(hdr.Tax.Money.Amount, currency, 0, "OrderRequestHeader.Tax", &diags)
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
		ShippingMinor:    shippingMin,
		Shipping:         FormatMinor(shippingMin, currency),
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

	var subMin int64
	hasOverflow := false
	for idx, it := range o.Items {
		lineNo := idx + 1
		if parsedLN, err := strconv.Atoi(strings.TrimSpace(it.LineNumber)); err == nil && parsedLN > 0 {
			lineNo = parsedLN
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
		priceE4, priceE8, priceDisp, priceScale, err := ParseUnitPriceFlexible(it.ItemDetail.UnitPrice.Money.Amount)
		if err != nil {
			diags = append(diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_INVALID_DECIMAL",
				Line:     lineNo,
				Field:    "ItemOut.ItemDetail.UnitPrice.Money",
				Message:  fmt.Sprintf("Invalid UnitPrice %q: %v", it.ItemDetail.UnitPrice.Money.Amount, err),
			})
		}
		itemCur := strings.ToUpper(strings.TrimSpace(it.ItemDetail.UnitPrice.Money.Currency))
		if itemCur == "" {
			itemCur = currency
		}
		itemScale := CurrencyScale(itemCur)
		basisQtyE4, convFactorE4, basisQtyStr := parsePriceBasisQuantity(it.ItemDetail.PriceBasisQty, &diags, lineNo, "ItemOut")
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
		} else {
			var addErr error
			subMin, addErr = AddInt64Checked(subMin, lineMin)
			if addErr != nil {
				hasOverflow = true
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_AMOUNT_OVERFLOW",
					Line:     lineNo,
					Field:    "OrderRequestHeader.Total",
					Message:  fmt.Sprintf("Order subtotal overflows int64 at line %d: %v", lineNo, addErr),
				})
			}
		}

		unspsc, classDom := firstClassification(it.ItemDetail.Classifications)
		extrinsics := mergeExtrinsics(mapExtrinsics(it.Extrinsics), mapExtrinsics(it.ItemDetail.Extrinsics))

		out.Items = append(out.Items, OrderItem{
			LineNumber:            lineNo,
			HasInvalidQty:         invalidQty,
			QuantityE4:            qtyE4,
			Quantity:              FormatE4(qtyE4),
			UnitPriceE8:           priceE8,
			UnitPriceE4:           priceE4,
			UnitPrice:             priceDisp,
			PriceBasisQuantityE4:  basisQtyE4,
			PriceBasisQuantity:    basisQtyStr,
			ConversionFactorE4:    convFactorE4,
			ComputedLineMinor:     lineMin,
			ComputedLine:          FormatMinor(lineMin, itemCur),
			Currency:              itemCur,
			RequestedDeliveryDate: strings.TrimSpace(it.RequestedDeliveryDate),
			SupplierPartID:        strings.TrimSpace(it.ItemID.SupplierPartID),
			SupplierPartAuxID:     strings.TrimSpace(it.ItemID.SupplierPartAuxID),
			Description:           strings.TrimSpace(it.ItemDetail.Description.Text),
			UnitOfMeasure:         strings.TrimSpace(it.ItemDetail.UnitOfMeasure),
			UNSPSC:                unspsc,
			ClassificationDom:     classDom,
			ManufacturerPartID:    strings.TrimSpace(it.ItemDetail.ManufacturerPartID),
			ManufacturerName:      strings.TrimSpace(it.ItemDetail.ManufacturerName),
			Comments:              strings.TrimSpace(it.Comments.Text),
			Extrinsics:            extrinsics,
		})
	}
	out.ComputedSubMin = subMin
	out.ComputedSub = FormatMinor(subMin, currency)
	totalMin, addErr := AddInt64Checked(subMin, shippingMin)
	if addErr == nil {
		totalMin, addErr = AddInt64Checked(totalMin, taxMin)
	}
	if addErr != nil {
		hasOverflow = true
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_AMOUNT_OVERFLOW",
			Field:    "OrderRequestHeader.Total",
			Message:  fmt.Sprintf("Order computed total overflows int64: %v", addErr),
		})
	}
	out.ComputedTotalMin = totalMin
	out.ComputedTotal = FormatMinor(out.ComputedTotalMin, currency)
	out.Reconciled = !hasOverflow && out.ReportedTotalMin == out.ComputedTotalMin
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
		qtyE4, err := ParseDecimalE4(it.Quantity)
		if err != nil {
			diags = append(diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_INVALID_DECIMAL",
				Line:     ln,
				Field:    "ConfirmationItem.quantity",
				Message:  fmt.Sprintf("Invalid ConfirmationItem quantity %q: %v", it.Quantity, err),
			})
		}
		statusQtyE4 := qtyE4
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
			QuantityE4:            qtyE4,
			Quantity:              FormatE4(qtyE4),
			UnitOfMeasure:         uom,
			StatusType:            statusType,
			StatusQuantityE4:      statusQtyE4,
			StatusQuantity:        FormatE4(statusQtyE4),
			EstimatedDeliveryDate: estDelivery,
			Comments:              comments,
		}
		if len(mappedStatuses) > 1 {
			ci.Statuses = mappedStatuses
		}
		out.Items = append(out.Items, ci)
	}
	return out, diags, nil
}

func mapShipNoticeRequest(s *xmlShipNoticeRequest) (*ShipNotice, []Diagnostic, error) {
	var diags []Diagnostic
	out := &ShipNotice{
		ShipmentID:        strings.TrimSpace(s.Header.ShipmentID),
		NoticeDate:        strings.TrimSpace(s.Header.NoticeDate),
		DeliveryDate:      strings.TrimSpace(s.Header.DeliveryDate),
		Operation:         strings.TrimSpace(s.Header.Operation),
		Comments:          strings.TrimSpace(s.Header.Comments.Text),
		Extrinsics:        mapExtrinsics(s.Header.Extrinsics),
		CarrierDomain:     strings.TrimSpace(s.ShipControl.CarrierIdentifier.Domain),
		CarrierIdentifier: strings.TrimSpace(s.ShipControl.CarrierIdentifier.Value),
		TrackingNumber:    strings.TrimSpace(s.ShipControl.ShipmentIdentifier),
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
			qtyE4, err := ParseDecimalE4(it.Quantity)
			if err != nil {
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

func extractInvoiceOrderRef(info xmlInvoiceOrderInfo) (ordID, ordDate, payloadRef, agreementID string) {
	if ordID = strings.TrimSpace(info.OrderReference.OrderID); ordID != "" {
		ordDate = strings.TrimSpace(info.OrderReference.OrderDate)
		payloadRef = strings.TrimSpace(info.OrderReference.DocumentReference.PayloadID)
	} else if info.OrderIDInfo != nil && strings.TrimSpace(info.OrderIDInfo.OrderID) != "" {
		ordID = strings.TrimSpace(info.OrderIDInfo.OrderID)
		ordDate = strings.TrimSpace(info.OrderIDInfo.OrderDate)
	}
	if info.MasterAgreementReference != nil && strings.TrimSpace(info.MasterAgreementReference.AgreementID) != "" {
		agreementID = strings.TrimSpace(info.MasterAgreementReference.AgreementID)
	} else if info.MasterAgreementIDInfo != nil && strings.TrimSpace(info.MasterAgreementIDInfo.AgreementID) != "" {
		agreementID = strings.TrimSpace(info.MasterAgreementIDInfo.AgreementID)
	}
	return ordID, ordDate, payloadRef, agreementID
}

func parseDiscountAmountOrPct(disc *xmlInvoiceDiscount, subtotalMinor int64, currency string, line int, fieldPrefix string, rounding RoundingMode, diags *[]Diagnostic) int64 {
	if disc == nil {
		return 0
	}
	if strings.TrimSpace(disc.Money.Amount) != "" {
		v, _ := parseMoneyOrWarn(disc.Money.Amount, currency, line, fieldPrefix, diags)
		return v
	}
	if rawPct := strings.TrimSpace(disc.PercentageRate); rawPct != "" {
		pctE4, err := ParseDecimalE4(rawPct)
		if err != nil {
			*diags = append(*diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_INVALID_DECIMAL",
				Line:     line,
				Field:    fieldPrefix + ".percentageRate",
				Message:  fmt.Sprintf("Invalid discount percentageRate %q: %v", disc.PercentageRate, err),
			})
			return 0
		}
		amt, aErr := ComputePercentDiscountMinorChecked(subtotalMinor, pctE4, rounding)
		if aErr != nil {
			*diags = append(*diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_AMOUNT_OVERFLOW",
				Line:     line,
				Field:    fieldPrefix,
				Message:  fmt.Sprintf("Percentage discount overflows int64: %v", aErr),
			})
			return 0
		}
		return amt
	}
	return 0
}

func mapInvoiceLineItem(it xmlInvoiceDetailItem, fallbackLN int, ordID, headerCurrency string, isService, multiOrder bool, opts ParseOptions, diags *[]Diagnostic) InvoiceItem {
	ln := fallbackLN
	if parsed, err := strconv.Atoi(strings.TrimSpace(it.InvoiceLineNumber)); err == nil && parsed > 0 {
		ln = parsed
	}
	refLN, _ := strconv.Atoi(strings.TrimSpace(it.ItemRef.LineNumber))

	invalidQty := false
	qtyE4, err := ParseDecimalE4(it.Quantity)
	if err != nil {
		invalidQty = true
		*diags = append(*diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_INVALID_DECIMAL",
			Line:     ln,
			Field:    "InvoiceDetailItem.quantity",
			Message:  fmt.Sprintf("Invalid InvoiceDetailItem quantity %q: %v", it.Quantity, err),
		})
	}
	priceE4, priceE8, priceDisp, priceScale, err := ParseUnitPriceFlexible(it.UnitPrice.Money.Amount)
	if err != nil {
		*diags = append(*diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_INVALID_DECIMAL",
			Line:     ln,
			Field:    "InvoiceDetailItem.UnitPrice.Money",
			Message:  fmt.Sprintf("Invalid UnitPrice %q: %v", it.UnitPrice.Money.Amount, err),
		})
	}

	itemCur := strings.ToUpper(strings.TrimSpace(it.UnitPrice.Money.Currency))
	if itemCur == "" {
		itemCur = strings.ToUpper(strings.TrimSpace(it.SubtotalAmount.Money.Currency))
	}
	if itemCur == "" {
		itemCur = headerCurrency
	}
	itemScale := CurrencyScale(itemCur)
	basisQtyE4, convFactorE4, basisQtyStr := parsePriceBasisQuantity(it.PriceBasisQty, diags, ln, "InvoiceDetailItem")
	priceVal := priceE4
	if priceScale == 8 {
		priceVal = priceE8
	}
	compSub, mErr := MultiplyQtyPriceWithBasisMinorChecked(qtyE4, priceVal, priceScale, basisQtyE4, convFactorE4, itemScale, opts.Rounding)
	if mErr != nil {
		*diags = append(*diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_AMOUNT_OVERFLOW",
			Line:     ln,
			Field:    "InvoiceDetailItem",
			Message:  fmt.Sprintf("Invoice line %d amount overflows int64: %v", ln, mErr),
		})
	}
	repSub := compSub
	if strings.TrimSpace(it.SubtotalAmount.Money.Amount) != "" {
		repSub, _ = parseMoneyOrWarn(it.SubtotalAmount.Money.Amount, itemCur, ln, "InvoiceDetailItem.SubtotalAmount", diags)
	}

	var lineTaxMin int64
	var taxDetails []TaxDetail
	hasTax := it.Tax != nil
	if it.Tax != nil {
		lineTaxMin, _ = parseMoneyOrWarn(it.Tax.Money.Amount, itemCur, ln, "InvoiceDetailItem.Tax", diags)
		taxDetails = mapTaxDetails(it.Tax.TaxDetails, itemCur, diags, ln)
	}

	var lineShipMin, lineHandMin int64
	if it.LineShipping != nil {
		lineShipMin, _ = parseMoneyOrWarn(it.LineShipping.Money.Amount, itemCur, ln, "InvoiceDetailItem.InvoiceDetailLineShipping", diags)
	} else if it.ShippingAmount != nil {
		lineShipMin, _ = parseMoneyOrWarn(it.ShippingAmount.Money.Amount, itemCur, ln, "InvoiceDetailItem.ShippingAmount", diags)
	}
	if it.LineSpecialHandling != nil {
		lineHandMin, _ = parseMoneyOrWarn(it.LineSpecialHandling.Money.Amount, itemCur, ln, "InvoiceDetailItem.InvoiceDetailLineSpecialHandling", diags)
	} else if it.SpecialHandlingAmount != nil {
		lineHandMin, _ = parseMoneyOrWarn(it.SpecialHandlingAmount.Money.Amount, itemCur, ln, "InvoiceDetailItem.SpecialHandlingAmount", diags)
	}
	lineDiscMin := parseDiscountAmountOrPct(it.Discount, repSub, itemCur, ln, "InvoiceDetailItem.InvoiceDetailDiscount", opts.Rounding, diags)

	var repGrossMin int64
	hasGross := strings.TrimSpace(it.GrossAmount.Money.Amount) != ""
	if hasGross {
		repGrossMin, _ = parseMoneyOrWarn(it.GrossAmount.Money.Amount, itemCur, ln, "InvoiceDetailItem.GrossAmount", diags)
	}
	var repNetMin int64
	hasNet := strings.TrimSpace(it.NetAmount.Money.Amount) != ""
	if hasNet {
		repNetMin, _ = parseMoneyOrWarn(it.NetAmount.Money.Amount, itemCur, ln, "InvoiceDetailItem.NetAmount", diags)
	}

	desc := strings.TrimSpace(it.ItemRef.Description.Text)
	if desc == "" {
		desc = strings.TrimSpace(it.Description.Text)
	}
	mappedOrdID := ""
	if multiOrder {
		mappedOrdID = ordID
	}

	return InvoiceItem{
		InvoiceLineNumber:        ln,
		ReferenceLineNumber:      refLN,
		IsServiceItem:            isService,
		OrderID:                  mappedOrdID,
		HasInvalidQty:            invalidQty,
		QuantityE4:               qtyE4,
		Quantity:                 FormatE4(qtyE4),
		UnitOfMeasure:            strings.TrimSpace(it.UnitOfMeasure),
		UnitPriceE8:              priceE8,
		UnitPriceE4:              priceE4,
		UnitPrice:                priceDisp,
		PriceBasisQuantityE4:     basisQtyE4,
		PriceBasisQuantity:       basisQtyStr,
		ConversionFactorE4:       convFactorE4,
		Currency:                 itemCur,
		SupplierPartID:           strings.TrimSpace(it.ItemRef.ItemID.SupplierPartID),
		Description:              desc,
		ReportedSubtotalMinor:    repSub,
		ComputedSubtotalMinor:    compSub,
		Subtotal:                 FormatMinor(compSub, itemCur),
		HasTax:                   hasTax,
		TaxMinor:                 lineTaxMin,
		Tax:                      FormatMinor(lineTaxMin, itemCur),
		TaxDetails:               taxDetails,
		LineShippingMinor:        lineShipMin,
		LineSpecialHandlingMinor: lineHandMin,
		LineDiscountMinor:        lineDiscMin,
		HasGross:                 hasGross,
		ReportedGrossMinor:       repGrossMin,
		HasNet:                   hasNet,
		ReportedNetMinor:         repNetMin,
		Extrinsics:               mapExtrinsics(it.Extrinsics),
	}
}

func mapInvoiceDetailRequest(inv *xmlInvoiceDetailRequest, opts ParseOptions) (*Invoice, []Diagnostic, error) {
	var diags []Diagnostic
	hdr := inv.Header
	sum := inv.Summary

	currency := strings.ToUpper(strings.TrimSpace(sum.SubtotalAmount.Money.Currency))
	if currency == "" {
		currency = strings.ToUpper(strings.TrimSpace(sum.NetAmount.Money.Currency))
	}
	if currency == "" {
		currency = strings.ToUpper(strings.TrimSpace(sum.DueAmount.Money.Currency))
	}
	if currency == "" {
		for _, ord := range inv.Orders {
			for _, it := range ord.Items {
				if c := strings.ToUpper(strings.TrimSpace(it.UnitPrice.Money.Currency)); c != "" {
					currency = c
					break
				}
			}
			if currency != "" {
				break
			}
			for _, it := range ord.ServiceItems {
				if c := strings.ToUpper(strings.TrimSpace(it.UnitPrice.Money.Currency)); c != "" {
					currency = c
					break
				}
			}
			if currency != "" {
				break
			}
		}
	}
	if currency == "" {
		currency = "USD"
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_MISSING_CURRENCY",
			Field:    "InvoiceDetailSummary.SubtotalAmount.Money.currency",
			Message:  "Missing ISO 4217 currency attribute on InvoiceDetailRequest.",
		})
	}
	scale := CurrencyScale(currency)

	payDays := 0
	if hdr.PaymentTerm != nil {
		payDays, _ = strconv.Atoi(strings.TrimSpace(hdr.PaymentTerm.PayInNumberOfDays))
	}
	purpose := strings.TrimSpace(hdr.Purpose)
	if purpose == "" {
		purpose = "standard"
	}
	operation := strings.TrimSpace(hdr.Operation)
	if operation == "" {
		operation = "new"
	}

	out := &Invoice{
		InvoiceID:         strings.TrimSpace(hdr.InvoiceID),
		InvoiceDate:       strings.TrimSpace(hdr.InvoiceDate),
		Purpose:           purpose,
		Operation:         operation,
		IsInformationOnly: strings.EqualFold(strings.TrimSpace(hdr.IsInformationOnly), "yes"),
		Currency:          currency,
		PaymentTermDays:   payDays,
		IsTaxInLine:       strings.EqualFold(strings.TrimSpace(hdr.LineIndicator.IsTaxInLine), "yes"),
		IsShippingInLine:  strings.EqualFold(strings.TrimSpace(hdr.LineIndicator.IsShippingInLine), "yes"),
		Comments:          strings.TrimSpace(hdr.Comments.Text),
		Extrinsics:        mapExtrinsics(hdr.Extrinsics),
	}
	for _, p := range hdr.Partners {
		out.Partners = append(out.Partners, mapContact(p.Contact))
	}

	var computedSub int64
	totalItems := 0
	var parsedOrders []InvoiceOrder
	multiOrder := len(inv.Orders) > 1
	for _, ord := range inv.Orders {
		ordID, ordDate, ordPayloadRef, agreeID := extractInvoiceOrderRef(ord.OrderInfo)
		if out.OrderID == "" && ordID != "" {
			out.OrderID = ordID
			out.OrderDate = ordDate
			out.OrderPayloadRef = ordPayloadRef
		}
		if out.AgreementID == "" && agreeID != "" {
			out.AgreementID = agreeID
		}
		totalItems += len(ord.Items) + len(ord.ServiceItems)
		if totalItems > MaxLineItems {
			return nil, nil, fmt.Errorf("%w: invoice items exceed %d", ErrTooLarge, MaxLineItems)
		}
		var orderItems []InvoiceItem
		appendMapped := func(rawItems []xmlInvoiceDetailItem, isSvc bool) {
			for _, it := range rawItems {
				mapped := mapInvoiceLineItem(it, len(out.Items)+1, ordID, currency, isSvc, multiOrder, opts, &diags)
				var subErr error
				computedSub, subErr = AddInt64Checked(computedSub, mapped.ReportedSubtotalMinor)
				if subErr != nil {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_AMOUNT_OVERFLOW",
						Line:     mapped.InvoiceLineNumber,
						Field:    "InvoiceDetailSummary.SubtotalAmount",
						Message:  fmt.Sprintf("Invoice line subtotal sum overflows int64 at line %d: %v", mapped.InvoiceLineNumber, subErr),
					})
				}
				out.Items = append(out.Items, mapped)
				orderItems = append(orderItems, mapped)
			}
		}
		appendMapped(ord.Items, false)
		appendMapped(ord.ServiceItems, true)
		parsedOrders = append(parsedOrders, InvoiceOrder{
			OrderID:         ordID,
			OrderDate:       ordDate,
			OrderPayloadRef: ordPayloadRef,
			Items:           orderItems,
		})
	}
	if len(parsedOrders) > 1 {
		out.Orders = parsedOrders
	}
	for _, hOrd := range inv.HeaderOrders {
		ordID, ordDate, ordPayloadRef, agreeID := extractInvoiceOrderRef(hOrd.OrderInfo)
		if out.OrderID == "" && ordID != "" {
			out.OrderID = ordID
			out.OrderDate = ordDate
			out.OrderPayloadRef = ordPayloadRef
		}
		if out.AgreementID == "" && agreeID != "" {
			out.AgreementID = agreeID
		}
	}
	repSumSub, _ := parseMoneyOrWarn(sum.SubtotalAmount.Money.Amount, currency, 0, "InvoiceDetailSummary.SubtotalAmount", &diags)
	if len(inv.HeaderOrders) > 0 && len(out.Items) == 0 {
		out.IsHeaderLevel = true
		computedSub = repSumSub
	}

	var sumTaxMin int64
	var sumTaxDetails []TaxDetail
	if sum.Tax != nil {
		out.TaxDescription = strings.TrimSpace(sum.Tax.Description.Text)
		sumTaxMin, _ = parseMoneyOrWarn(sum.Tax.Money.Amount, currency, 0, "InvoiceDetailSummary.Tax", &diags)
		sumTaxDetails = mapTaxDetails(sum.Tax.TaxDetails, currency, &diags, 0)
	}
	var shipMin, handMin, discMin, depMin int64
	if sum.ShippingAmount != nil {
		shipMin, _ = parseMoneyOrWarn(sum.ShippingAmount.Money.Amount, currency, 0, "InvoiceDetailSummary.ShippingAmount", &diags)
	}
	if sum.SpecialHandlingAmount != nil {
		handMin, _ = parseMoneyOrWarn(sum.SpecialHandlingAmount.Money.Amount, currency, 0, "InvoiceDetailSummary.SpecialHandlingAmount", &diags)
	}
	if sum.InvoiceDetailDiscount != nil {
		discMin = parseDiscountAmountOrPct(sum.InvoiceDetailDiscount, computedSub, currency, 0, "InvoiceDetailSummary.InvoiceDetailDiscount", opts.Rounding, &diags)
	} else if sum.Discount != nil {
		discMin = parseDiscountAmountOrPct(sum.Discount, computedSub, currency, 0, "InvoiceDetailSummary.Discount", opts.Rounding, &diags)
	}
	if sum.DepositAmount != nil {
		depMin, _ = parseMoneyOrWarn(sum.DepositAmount.Money.Amount, currency, 0, "InvoiceDetailSummary.DepositAmount", &diags)
	}

	hasGross := strings.TrimSpace(sum.GrossAmount.Money.Amount) != ""
	var repGrossMin int64
	if hasGross {
		repGrossMin, _ = parseMoneyOrWarn(sum.GrossAmount.Money.Amount, currency, 0, "InvoiceDetailSummary.GrossAmount", &diags)
	}
	hasNet := strings.TrimSpace(sum.NetAmount.Money.Amount) != ""
	var repNetMin int64
	if hasNet {
		repNetMin, _ = parseMoneyOrWarn(sum.NetAmount.Money.Amount, currency, 0, "InvoiceDetailSummary.NetAmount", &diags)
	}
	hasDue := strings.TrimSpace(sum.DueAmount.Money.Amount) != ""
	var repDueMin int64
	if hasDue {
		repDueMin, _ = parseMoneyOrWarn(sum.DueAmount.Money.Amount, currency, 0, "InvoiceDetailSummary.DueAmount", &diags)
	}

	compGross, ovfErr := AddInt64Checked(computedSub, sumTaxMin)
	if ovfErr == nil {
		compGross, ovfErr = AddInt64Checked(compGross, shipMin)
	}
	if ovfErr == nil {
		compGross, ovfErr = AddInt64Checked(compGross, handMin)
	}
	var compNet, compDue int64
	if ovfErr == nil {
		compNet, ovfErr = SubInt64Checked(compGross, discMin)
	}
	if ovfErr == nil {
		compDue, ovfErr = SubInt64Checked(compNet, depMin)
	}
	if ovfErr != nil {
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_AMOUNT_OVERFLOW",
			Field:    "InvoiceDetailSummary",
			Message:  fmt.Sprintf("Invoice summary totals overflow int64: %v", ovfErr),
		})
	}

	out.Summary = InvoiceSummary{
		Currency:              currency,
		MinorUnitScale:        scale,
		ReportedSubtotalMinor: repSumSub,
		ComputedSubtotalMinor: computedSub,
		Subtotal:              FormatMinor(computedSub, currency),
		TaxMinor:              sumTaxMin,
		Tax:                   FormatMinor(sumTaxMin, currency),
		TaxDetails:            sumTaxDetails,
		ShippingMinor:         shipMin,
		Shipping:              FormatMinor(shipMin, currency),
		SpecialHandlingMinor:  handMin,
		SpecialHandling:       FormatMinor(handMin, currency),
		DiscountMinor:         discMin,
		Discount:              FormatMinor(discMin, currency),
		DepositMinor:          depMin,
		Deposit:               FormatMinor(depMin, currency),
		HasGross:              hasGross,
		ReportedGrossMinor:    repGrossMin,
		ComputedGrossMinor:    compGross,
		Gross:                 FormatMinor(compGross, currency),
		HasNet:                hasNet,
		ReportedNetMinor:      repNetMin,
		ComputedNetMinor:      compNet,
		Net:                   FormatMinor(compNet, currency),
		HasDue:                hasDue,
		ReportedDueMinor:      repDueMin,
		ComputedDueMinor:      compDue,
		Due:                   FormatMinor(compDue, currency),
	}
	return out, diags, nil
}

func mapTaxDetails(list []xmlTaxDetail, currency string, diags *[]Diagnostic, line int) []TaxDetail {
	var out []TaxDetail
	for _, td := range list {
		cur := strings.ToUpper(strings.TrimSpace(td.TaxAmount.Money.Currency))
		if cur == "" {
			cur = currency
		}
		taxAmt, _ := parseMoneyOrWarn(td.TaxAmount.Money.Amount, cur, line, "TaxDetail.TaxAmount", diags)
		var taxable int64
		if strings.TrimSpace(td.TaxableAmount.Money.Amount) != "" {
			taxable, _ = parseMoneyOrWarn(td.TaxableAmount.Money.Amount, cur, line, "TaxDetail.TaxableAmount", diags)
		}
		var rateE4 int64
		var rateStr string
		if strings.TrimSpace(td.PercentageRate) != "" {
			if r, err := ParseDecimalE4(td.PercentageRate); err == nil {
				rateE4 = r
				rateStr = FormatE4(r)
			} else if diags != nil {
				*diags = append(*diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_INVALID_DECIMAL",
					Line:     line,
					Field:    "TaxDetail.percentageRate",
					Message:  fmt.Sprintf("Invalid TaxDetail percentageRate %q: %v", td.PercentageRate, err),
				})
			}
		}
		out = append(out, TaxDetail{
			Category:         strings.TrimSpace(td.Category),
			Purpose:          strings.TrimSpace(td.Purpose),
			PercentageRateE4: rateE4,
			PercentageRate:   rateStr,
			TaxableMinor:     taxable,
			TaxAmountMinor:   taxAmt,
			TaxAmount:        FormatMinor(taxAmt, cur),
			Currency:         cur,
			Description:      strings.TrimSpace(td.Description.Text),
		})
	}
	return out
}

func parseMoneyOrWarn(raw, currency string, line int, field string, diags *[]Diagnostic) (int64, error) {
	if strings.TrimSpace(raw) == "" {
		return 0, nil
	}
	val, err := ParseMoneyMinor(raw, currency)
	if err != nil {
		*diags = append(*diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_INVALID_DECIMAL",
			Line:     line,
			Field:    field,
			Message:  fmt.Sprintf("Invalid monetary amount %q for %s: %v", raw, currency, err),
		})
		return 0, err
	}
	return val, nil
}

func mapContact(c xmlContact) Contact {
	out := Contact{
		Role:  strings.TrimSpace(c.Role),
		Name:  strings.TrimSpace(c.Name.Text),
		Email: strings.TrimSpace(c.Email),
		Phone: formatPhone(c.Phone),
	}
	if len(c.PostalAddresses) > 0 {
		addr := mapPostalToAddress(c.PostalAddresses[0], "", out.Name, out.Email, out.Phone)
		out.Address = &addr
	}
	return out
}

func mapAddress(a *xmlAddress) Address {
	if a == nil {
		return Address{}
	}
	phone := formatPhone(a.Phone)
	return mapPostalToAddress(a.PostalAddress, strings.TrimSpace(a.AddressID), strings.TrimSpace(a.Name.Text), strings.TrimSpace(a.Email), phone)
}

func mapPostalToAddress(p xmlPostalAddress, id, name, email, phone string) Address {
	addr := Address{
		AddressID: id,
		Name:      name,
		City:      strings.TrimSpace(p.City),
		State:     strings.TrimSpace(p.State),
		Postal:    strings.TrimSpace(p.PostalCode),
		Country:   strings.TrimSpace(p.Country.ISOCountryCode),
		Email:     email,
		Phone:     phone,
	}
	if addr.Country == "" {
		addr.Country = strings.TrimSpace(p.Country.Text)
	}
	for _, d := range p.DeliverTo {
		if s := strings.TrimSpace(d); s != "" {
			addr.DeliverTo = append(addr.DeliverTo, s)
		}
	}
	for _, st := range p.Street {
		if s := strings.TrimSpace(st); s != "" {
			addr.Street = append(addr.Street, s)
		}
	}
	return addr
}

func formatPhone(p *xmlPhone) string {
	if p == nil {
		return ""
	}
	tn := p.TelephoneNumber
	parts := make([]string, 0, 3)
	if cc := strings.TrimSpace(tn.CountryCode.Text); cc != "" {
		parts = append(parts, "+"+cc)
	}
	if ac := strings.TrimSpace(tn.AreaOrCityCode); ac != "" {
		parts = append(parts, ac)
	}
	if num := strings.TrimSpace(tn.Number); num != "" {
		parts = append(parts, num)
	}
	return strings.Join(parts, "-")
}

func firstClassification(list []xmlClassification) (string, string) {
	for _, c := range list {
		if strings.EqualFold(strings.TrimSpace(c.Domain), "UNSPSC") {
			return strings.TrimSpace(c.Value), strings.TrimSpace(c.Domain)
		}
	}
	if len(list) > 0 {
		return strings.TrimSpace(list[0].Value), strings.TrimSpace(list[0].Domain)
	}
	return "", ""
}

func mapExtrinsics(list []xmlExtrinsic) map[string]string {
	if len(list) == 0 {
		return nil
	}
	out := make(map[string]string, len(list))
	for _, e := range list {
		k := strings.TrimSpace(e.Name)
		if k != "" {
			out[k] = strings.TrimSpace(e.Value)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func mergeExtrinsics(a, b map[string]string) map[string]string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := make(map[string]string, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func safeStatusText(s *xmlStatus) string {
	if s == nil {
		return ""
	}
	return strings.TrimSpace(s.Text)
}

func safeStatusBody(s *xmlStatus) string {
	if s == nil {
		return ""
	}
	return strings.TrimSpace(s.Body)
}

// --- Internal encoding/xml decoding structs ---

type xmlCXML struct {
	XMLName   xml.Name     `xml:"cXML"`
	PayloadID string       `xml:"payloadID,attr"`
	Timestamp string       `xml:"timestamp,attr"`
	Lang      string       `xml:"lang,attr"`
	Version   string       `xml:"version,attr"`
	Header    *xmlHeader   `xml:"Header"`
	Request   *xmlRequest  `xml:"Request"`
	Message   *xmlMessage  `xml:"Message"`
	Response  *xmlResponse `xml:"Response"`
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
	Domain       string `xml:"domain,attr"`
	Type         string `xml:"type,attr"`
	Identity     string `xml:"Identity"`
	SharedSecret string `xml:"SharedSecret"`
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
	EffectiveDate string `xml:"effectiveDate,attr"`
	LastRefresh   string `xml:"lastRefresh,attr"`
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

type xmlItemOut struct {
	Quantity              string         `xml:"quantity,attr"`
	LineNumber            string         `xml:"lineNumber,attr"`
	RequestedDeliveryDate string         `xml:"requestedDeliveryDate,attr"`
	ItemID                xmlItemID      `xml:"ItemID"`
	ItemDetail            xmlItemDetail  `xml:"ItemDetail"`
	Comments              xmlLangText    `xml:"Comments"`
	Extrinsics            []xmlExtrinsic `xml:"Extrinsic"`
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

type xmlShipNoticeRequest struct {
	Header struct {
		ShipmentID   string         `xml:"shipmentID,attr"`
		NoticeDate   string         `xml:"noticeDate,attr"`
		DeliveryDate string         `xml:"deliveryDate,attr"`
		Operation    string         `xml:"operation,attr"`
		Comments     xmlLangText    `xml:"Comments"`
		Extrinsics   []xmlExtrinsic `xml:"Extrinsic"`
	} `xml:"ShipNoticeHeader"`
	ShipControl struct {
		CarrierIdentifier struct {
			Domain string `xml:"domain,attr"`
			Value  string `xml:",chardata"`
		} `xml:"CarrierIdentifier"`
		ShipmentIdentifier string `xml:"ShipmentIdentifier"`
	} `xml:"ShipControl"`
	Portions []xmlShipNoticePortion `xml:"ShipNoticePortion"`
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
	LineIndicator     struct {
		IsTaxInLine      string `xml:"isTaxInLine,attr"`
		IsShippingInLine string `xml:"isShippingInLine,attr"`
	} `xml:"InvoiceDetailLineIndicator"`
	Partners    []xmlInvoicePartner `xml:"InvoicePartner"`
	PaymentTerm *xmlPaymentTerm     `xml:"PaymentTerm"`
	Comments    xmlLangText         `xml:"Comments"`
	Extrinsics  []xmlExtrinsic      `xml:"Extrinsic"`
}

type xmlInvoicePartner struct {
	Contact xmlContact `xml:"Contact"`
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
	OrderInfo xmlInvoiceOrderInfo `xml:"InvoiceDetailOrderInfo"`
}

type xmlInvoiceDiscount struct {
	PercentageRate string   `xml:"percentageRate,attr"`
	Money          xmlMoney `xml:"Money"`
}

type xmlPriceBasisQuantity struct {
	Quantity         string `xml:"quantity,attr"`
	ConversionFactor string `xml:"conversionFactor,attr"`
}

type xmlInvoiceDetailItem struct {
	InvoiceLineNumber string                 `xml:"invoiceLineNumber,attr"`
	Quantity          string                 `xml:"quantity,attr"`
	UnitOfMeasure     string                 `xml:"UnitOfMeasure"`
	UnitPrice         xmlTotal               `xml:"UnitPrice"`
	PriceBasisQty     *xmlPriceBasisQuantity `xml:"PriceBasisQuantity"`
	ItemRef           struct {
		LineNumber  string      `xml:"lineNumber,attr"`
		ItemID      xmlItemID   `xml:"ItemID"`
		Description xmlLangText `xml:"Description"`
	} `xml:"InvoiceDetailItemReference"`
	Description           xmlLangText         `xml:"Description"`
	SubtotalAmount        xmlTotal            `xml:"SubtotalAmount"`
	Tax                   *xmlTax             `xml:"Tax"`
	LineShipping          *xmlTotal           `xml:"InvoiceDetailLineShipping"`
	ShippingAmount        *xmlTotal           `xml:"ShippingAmount"`
	LineSpecialHandling   *xmlTotal           `xml:"InvoiceDetailLineSpecialHandling"`
	SpecialHandlingAmount *xmlTotal           `xml:"SpecialHandlingAmount"`
	Discount              *xmlInvoiceDiscount `xml:"InvoiceDetailDiscount"`
	GrossAmount           xmlTotal            `xml:"GrossAmount"`
	NetAmount             xmlTotal            `xml:"NetAmount"`
	Extrinsics            []xmlExtrinsic      `xml:"Extrinsic"`
}

type xmlInvoiceSummary struct {
	SubtotalAmount        xmlTotal            `xml:"SubtotalAmount"`
	Tax                   *xmlTax             `xml:"Tax"`
	SpecialHandlingAmount *xmlTotal           `xml:"SpecialHandlingAmount"`
	ShippingAmount        *xmlTotal           `xml:"ShippingAmount"`
	InvoiceDetailDiscount *xmlInvoiceDiscount `xml:"InvoiceDetailDiscount"`
	Discount              *xmlInvoiceDiscount `xml:"Discount"`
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
	Category       string      `xml:"category,attr"`
	Purpose        string      `xml:"purpose,attr"`
	PercentageRate string      `xml:"percentageRate,attr"`
	TaxableAmount  xmlTotal    `xml:"TaxableAmount"`
	TaxAmount      xmlTotal    `xml:"TaxAmount"`
	Description    xmlLangText `xml:"Description"`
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
