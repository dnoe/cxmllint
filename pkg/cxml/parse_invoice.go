package cxml

import (
	"fmt"
	"strconv"
	"strings"
)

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
	partID := strings.TrimSpace(it.ItemRef.ItemID.SupplierPartID)
	desc := strings.TrimSpace(it.ItemRef.Description.Text)
	if it.ServiceItemRef != nil {
		if svcLN, sErr := strconv.Atoi(strings.TrimSpace(it.ServiceItemRef.LineNumber)); sErr == nil && svcLN > 0 {
			refLN = svcLN
		}
		if sPart := strings.TrimSpace(it.ServiceItemRef.ItemID.SupplierPartID); sPart != "" {
			partID = sPart
		}
		if sDesc := strings.TrimSpace(it.ServiceItemRef.Description.Text); sDesc != "" {
			desc = sDesc
		}
	}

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
	basisQtyE4, convFactorE4, basisQtyStr, basisUOM := parsePriceBasisQuantity(it.PriceBasisQty, diags, ln, "InvoiceDetailItem")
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
		PriceBasisUnitOfMeasure:  basisUOM,
		ConversionFactorE4:       convFactorE4,
		Currency:                 itemCur,
		SupplierPartID:           partID,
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
			AgreementID:     agreeID,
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
	isDelete := strings.EqualFold(operation, "delete")
	if (len(inv.HeaderOrders) > 0 || strings.EqualFold(strings.TrimSpace(hdr.HeaderIndicator.IsHeaderInvoice), "yes")) && len(out.Items) == 0 {
		out.IsHeaderLevel = true
		computedSub = repSumSub
	} else if isDelete && len(out.Items) == 0 {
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
	discBase := repSumSub
	if discBase == 0 {
		discBase = computedSub
	}
	if sum.InvoiceDetailDiscount != nil {
		discMin = parseDiscountAmountOrPct(sum.InvoiceDetailDiscount, discBase, currency, 0, "InvoiceDetailSummary.InvoiceDetailDiscount", opts.Rounding, &diags)
	} else if sum.Discount != nil {
		discMin = parseDiscountAmountOrPct(sum.Discount, discBase, currency, 0, "InvoiceDetailSummary.Discount", opts.Rounding, &diags)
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
