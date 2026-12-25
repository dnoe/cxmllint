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
	hasMoney := strings.TrimSpace(disc.Money.Amount) != ""
	rawPct := strings.TrimSpace(disc.PercentageRate)
	if hasMoney {
		v, _ := parseMoneyCurrencyChecked(disc.Money, currency, line, fieldPrefix, diags)
		if rawPct != "" && subtotalMinor != 0 {
			if pctE4, err := ParseDecimalE4(rawPct); err == nil {
				if expected, aErr := ComputePercentDiscountMinorChecked(subtotalMinor, pctE4, rounding); aErr == nil && expected != v {
					*diags = append(*diags, Diagnostic{
						Severity: "warning",
						Code:     "WARN_DISCOUNT_PCT_MISMATCH",
						Line:     line,
						Field:    fieldPrefix + ".percentageRate",
						Message:  fmt.Sprintf("Discount Money %s differs from %s%% of subtotal (%s).", FormatMinor(v, currency), rawPct, FormatMinor(expected, currency)),
					})
				}
			}
		}
		return v
	}
	if rawPct != "" {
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
	isLumpSumService := isService && strings.TrimSpace(it.Quantity) == "" && strings.TrimSpace(it.UnitPrice.Money.Amount) == "" && it.UnitRate == nil
	var qtyE4 int64
	var priceE4, priceE8 int64
	var priceDisp string
	var priceScale int
	var err error
	if isLumpSumService {
		qtyE4 = 10000
		priceDisp = "0.00"
		priceScale = 4
	} else {
		if isService && strings.TrimSpace(it.Quantity) == "" {
			qtyE4 = 10000
		} else {
			qtyE4, err = ParseDecimalE4(it.Quantity)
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
		}
		rawPrice := it.UnitPrice.Money.Amount
		rawPriceCur := it.UnitPrice.Money.Currency
		if strings.TrimSpace(rawPrice) == "" && it.UnitRate != nil {
			rawPrice = it.UnitRate.Money.Amount
			if rawPriceCur == "" {
				rawPriceCur = it.UnitRate.Money.Currency
			}
		}
		if strings.TrimSpace(rawPrice) == "" && isService {
			priceDisp = "0.00"
			priceScale = 4
		} else {
			priceE4, priceE8, priceDisp, priceScale, err = ParseUnitPriceFlexible(rawPrice)
			if err != nil {
				*diags = append(*diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_INVALID_DECIMAL",
					Line:     ln,
					Field:    "InvoiceDetailItem.UnitPrice.Money",
					Message:  fmt.Sprintf("Invalid UnitPrice %q: %v", rawPrice, err),
				})
			}
		}
		_ = rawPriceCur
	}

	itemCur := strings.ToUpper(strings.TrimSpace(it.UnitPrice.Money.Currency))
	if itemCur == "" && it.UnitRate != nil {
		itemCur = strings.ToUpper(strings.TrimSpace(it.UnitRate.Money.Currency))
	}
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
	var compSub int64
	hasRepSub := strings.TrimSpace(it.SubtotalAmount.Money.Amount) != ""
	if isLumpSumService && hasRepSub {
		compSub, _ = parseMoneyCurrencyChecked(it.SubtotalAmount.Money, itemCur, ln, "InvoiceDetailServiceItem.SubtotalAmount", diags)
	} else if isService && strings.TrimSpace(it.UnitPrice.Money.Amount) == "" && it.UnitRate == nil && hasRepSub {
		compSub, _ = parseMoneyCurrencyChecked(it.SubtotalAmount.Money, itemCur, ln, "InvoiceDetailServiceItem.SubtotalAmount", diags)
	} else {
		var mErr error
		compSub, mErr = MultiplyQtyPriceWithBasisMinorChecked(qtyE4, priceVal, priceScale, basisQtyE4, convFactorE4, itemScale, opts.Rounding)
		if mErr != nil {
			*diags = append(*diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_AMOUNT_OVERFLOW",
				Line:     ln,
				Field:    "InvoiceDetailItem",
				Message:  fmt.Sprintf("Invoice line %d amount overflows int64: %v", ln, mErr),
			})
		}
	}
	repSub := compSub
	if hasRepSub {
		repSub, _ = parseMoneyCurrencyChecked(it.SubtotalAmount.Money, itemCur, ln, "InvoiceDetailItem.SubtotalAmount", diags)
	}

	var lineTaxMin int64
	var taxDetails []TaxDetail
	hasTax := it.Tax != nil
	if it.Tax != nil {
		lineTaxMin, _ = parseMoneyCurrencyChecked(it.Tax.Money, itemCur, ln, "InvoiceDetailItem.Tax", diags)
		taxDetails = mapTaxDetails(it.Tax.TaxDetails, itemCur, diags, ln)
	}

	var lineShipMin, lineHandMin int64
	hasLineShip := it.LineShipping != nil || it.ShippingAmount != nil
	if it.LineShipping != nil {
		lineShipMin, _ = parseMoneyCurrencyChecked(it.LineShipping.Money, itemCur, ln, "InvoiceDetailItem.InvoiceDetailLineShipping", diags)
	} else if it.ShippingAmount != nil {
		lineShipMin, _ = parseMoneyCurrencyChecked(it.ShippingAmount.Money, itemCur, ln, "InvoiceDetailItem.ShippingAmount", diags)
	}
	hasLineHand := it.LineSpecialHandling != nil || it.SpecialHandlingAmount != nil
	if it.LineSpecialHandling != nil {
		lineHandMin, _ = parseMoneyCurrencyChecked(it.LineSpecialHandling.Money, itemCur, ln, "InvoiceDetailItem.InvoiceDetailLineSpecialHandling", diags)
	} else if it.SpecialHandlingAmount != nil {
		lineHandMin, _ = parseMoneyCurrencyChecked(it.SpecialHandlingAmount.Money, itemCur, ln, "InvoiceDetailItem.SpecialHandlingAmount", diags)
	}
	hasLineDisc := it.Discount != nil
	lineDiscMin := parseDiscountAmountOrPct(it.Discount, repSub, itemCur, ln, "InvoiceDetailItem.InvoiceDetailDiscount", opts.Rounding, diags)
	var lineChargesMin, lineAllowMin int64
	if it.TotalCharges != nil {
		lineChargesMin, _ = parseMoneyCurrencyChecked(it.TotalCharges.Money, itemCur, ln, "InvoiceDetailItem.TotalCharges", diags)
	}
	if it.TotalAllowances != nil {
		lineAllowMin, _ = parseMoneyCurrencyChecked(it.TotalAllowances.Money, itemCur, ln, "InvoiceDetailItem.TotalAllowances", diags)
	}

	var repGrossMin int64
	hasGross := strings.TrimSpace(it.GrossAmount.Money.Amount) != ""
	if hasGross {
		repGrossMin, _ = parseMoneyCurrencyChecked(it.GrossAmount.Money, itemCur, ln, "InvoiceDetailItem.GrossAmount", diags)
	}
	var repNetMin int64
	hasNet := strings.TrimSpace(it.NetAmount.Money.Amount) != ""
	if hasNet {
		repNetMin, _ = parseMoneyCurrencyChecked(it.NetAmount.Money, itemCur, ln, "InvoiceDetailItem.NetAmount", diags)
	}

	parentLN := 0
	parentRaw := strings.TrimSpace(it.ParentInvoiceLineNumber)
	if parentRaw == "" {
		parentRaw = strings.TrimSpace(it.ParentLineNumber)
	}
	if parsedParent, pErr := strconv.Atoi(parentRaw); pErr == nil && parsedParent > 0 {
		parentLN = parsedParent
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
		ItemType:                 strings.TrimSpace(it.ItemType),
		ParentLineNumber:         parentLN,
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
		HasSubtotal:              hasRepSub,
		ReportedSubtotalMinor:    repSub,
		ComputedSubtotalMinor:    compSub,
		Subtotal:                 FormatMinor(repSub, itemCur),
		HasTax:                   hasTax,
		TaxMinor:                 lineTaxMin,
		Tax:                      FormatMinor(lineTaxMin, itemCur),
		TaxDetails:               taxDetails,
		HasLineShipping:          hasLineShip,
		LineShippingMinor:        lineShipMin,
		HasLineSpecialHandling:   hasLineHand,
		LineSpecialHandlingMinor: lineHandMin,
		HasLineDiscount:          hasLineDisc,
		LineDiscountMinor:        lineDiscMin,
		TotalChargesMinor:        lineChargesMin,
		TotalAllowancesMinor:     lineAllowMin,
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

	var invalidLineIndAttrs []string
	for _, attr := range []struct {
		name string
		raw  string
	}{
		{"isTaxInLine", hdr.LineIndicator.IsTaxInLine},
		{"isShippingInLine", hdr.LineIndicator.IsShippingInLine},
		{"isSpecialHandlingInLine", hdr.LineIndicator.IsSpecialHandlingInLine},
		{"isDiscountInLine", hdr.LineIndicator.IsDiscountInLine},
	} {
		v := strings.TrimSpace(attr.raw)
		if v != "" && v != "yes" {
			invalidLineIndAttrs = append(invalidLineIndAttrs, fmt.Sprintf("%s=%q", attr.name, v))
		}
	}

	out := &Invoice{
		InvoiceID:                 strings.TrimSpace(hdr.InvoiceID),
		InvoiceDate:               strings.TrimSpace(hdr.InvoiceDate),
		Purpose:                   purpose,
		Operation:                 operation,
		IsInformationOnly:         strings.EqualFold(strings.TrimSpace(hdr.IsInformationOnly), "yes"),
		Currency:                  currency,
		PaymentTermDays:           payDays,
		IsTaxInLine:               strings.EqualFold(strings.TrimSpace(hdr.LineIndicator.IsTaxInLine), "yes"),
		IsShippingInLine:          strings.EqualFold(strings.TrimSpace(hdr.LineIndicator.IsShippingInLine), "yes"),
		IsSpecialHandlingInLine:   strings.EqualFold(strings.TrimSpace(hdr.LineIndicator.IsSpecialHandlingInLine), "yes"),
		IsDiscountInLine:          strings.EqualFold(strings.TrimSpace(hdr.LineIndicator.IsDiscountInLine), "yes"),
		InvalidLineIndicatorAttrs: invalidLineIndAttrs,
		Comments:                  strings.TrimSpace(hdr.Comments.Text),
		Extrinsics:                mapExtrinsics(hdr.Extrinsics),
	}
	for _, p := range hdr.Partners {
		c := mapContact(p.Contact)
		if len(p.IDReferences) > 0 {
			c.IDDomain = strings.TrimSpace(p.IDReferences[0].Domain)
			c.ID = strings.TrimSpace(p.IDReferences[0].Identifier)
		}
		out.Partners = append(out.Partners, c)
	}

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
	var headerOrdersSub int64
	hasHeaderOrderSub := false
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
		var ordSub int64
		var hItems []InvoiceItem
		if hOrd.OrderSummary != nil && strings.TrimSpace(hOrd.OrderSummary.SubtotalAmount.Money.Amount) != "" {
			hasHeaderOrderSub = true
			ordSub, _ = parseMoneyCurrencyChecked(hOrd.OrderSummary.SubtotalAmount.Money, currency, 0, "InvoiceDetailHeaderOrder.InvoiceDetailOrderSummary.SubtotalAmount", &diags)
			var hSubErr error
			headerOrdersSub, hSubErr = AddInt64Checked(headerOrdersSub, ordSub)
			if hSubErr != nil {
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_AMOUNT_OVERFLOW",
					Field:    "InvoiceDetailHeaderOrder.InvoiceDetailOrderSummary.SubtotalAmount",
					Message:  fmt.Sprintf("Invoice header order subtotal sum overflows int64: %v", hSubErr),
				})
			}
			hItems = []InvoiceItem{{
				InvoiceLineNumber:     1,
				Currency:              currency,
				ReportedSubtotalMinor: ordSub,
				ComputedSubtotalMinor: ordSub,
				Subtotal:              FormatMinor(ordSub, currency),
			}}
		}
		out.HeaderOrders = append(out.HeaderOrders, InvoiceOrder{
			OrderID:         ordID,
			OrderDate:       ordDate,
			OrderPayloadRef: ordPayloadRef,
			AgreementID:     agreeID,
			Items:           hItems,
		})
	}

	childNonZeroByParent := make(map[int]bool)
	for _, it := range out.Items {
		if it.ParentLineNumber > 0 && (it.ReportedSubtotalMinor != 0 || it.TaxMinor != 0 || it.LineShippingMinor != 0 || it.LineSpecialHandlingMinor != 0 || it.LineDiscountMinor != 0) {
			childNonZeroByParent[it.ParentLineNumber] = true
		}
	}
	var computedSub, lineTaxSum, lineIncludedTaxSum, lineShipSum, lineHandSum, lineDiscSum int64
	for _, it := range out.Items {
		if strings.EqualFold(it.ItemType, "composite") && childNonZeroByParent[it.InvoiceLineNumber] {
			continue
		}
		var subErr error
		computedSub, subErr = AddInt64Checked(computedSub, it.ReportedSubtotalMinor)
		if subErr == nil && out.IsTaxInLine {
			lineTaxSum, subErr = AddInt64Checked(lineTaxSum, it.TaxMinor)
			for _, td := range it.TaxDetails {
				if subErr == nil && td.IsIncludedInPrice {
					lineIncludedTaxSum, subErr = AddInt64Checked(lineIncludedTaxSum, td.TaxAmountMinor)
				}
			}
		}
		if subErr == nil && out.IsShippingInLine {
			lineShipSum, subErr = AddInt64Checked(lineShipSum, it.LineShippingMinor)
		}
		if subErr == nil && out.IsSpecialHandlingInLine {
			lineHandSum, subErr = AddInt64Checked(lineHandSum, it.LineSpecialHandlingMinor)
		}
		if subErr == nil && out.IsDiscountInLine {
			lineDiscSum, subErr = AddInt64Checked(lineDiscSum, it.LineDiscountMinor)
		}
		if subErr != nil {
			diags = append(diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_AMOUNT_OVERFLOW",
				Line:     it.InvoiceLineNumber,
				Field:    "InvoiceDetailSummary.SubtotalAmount",
				Message:  fmt.Sprintf("Invoice line subtotal sum overflows int64 at line %d: %v", it.InvoiceLineNumber, subErr),
			})
		}
	}

	repSumSub, _ := parseMoneyCurrencyChecked(sum.SubtotalAmount.Money, currency, 0, "InvoiceDetailSummary.SubtotalAmount", &diags)
	isDelete := strings.EqualFold(operation, "delete")
	if (len(inv.HeaderOrders) > 0 || strings.EqualFold(strings.TrimSpace(hdr.HeaderIndicator.IsHeaderInvoice), "yes")) && len(out.Items) == 0 {
		out.IsHeaderLevel = true
		if hasHeaderOrderSub {
			computedSub = headerOrdersSub
		} else {
			computedSub = repSumSub
		}
	} else if isDelete && len(out.Items) == 0 {
		computedSub = repSumSub
	}

	var sumTaxMin int64
	var sumTaxDetails []TaxDetail
	hasSumTax := sum.Tax != nil
	if sum.Tax != nil {
		out.TaxDescription = strings.TrimSpace(sum.Tax.Description.Text)
		sumTaxMin, _ = parseMoneyCurrencyChecked(sum.Tax.Money, currency, 0, "InvoiceDetailSummary.Tax", &diags)
		sumTaxDetails = mapTaxDetails(sum.Tax.TaxDetails, currency, &diags, 0)
	}
	var shipMin, handMin, discMin, depMin int64
	hasSumShip := sum.ShippingAmount != nil
	if sum.ShippingAmount != nil {
		shipMin, _ = parseMoneyCurrencyChecked(sum.ShippingAmount.Money, currency, 0, "InvoiceDetailSummary.ShippingAmount", &diags)
	}
	hasSumHand := sum.SpecialHandlingAmount != nil
	if sum.SpecialHandlingAmount != nil {
		handMin, _ = parseMoneyCurrencyChecked(sum.SpecialHandlingAmount.Money, currency, 0, "InvoiceDetailSummary.SpecialHandlingAmount", &diags)
	}
	discBase := repSumSub
	if discBase == 0 {
		discBase = computedSub
	}
	hasSumDisc := sum.InvoiceDetailDiscount != nil || sum.Discount != nil
	if sum.InvoiceDetailDiscount != nil {
		discMin = parseDiscountAmountOrPct(sum.InvoiceDetailDiscount, discBase, currency, 0, "InvoiceDetailSummary.InvoiceDetailDiscount", opts.Rounding, &diags)
	} else if sum.Discount != nil {
		discMin = parseDiscountAmountOrPct(sum.Discount, discBase, currency, 0, "InvoiceDetailSummary.Discount", opts.Rounding, &diags)
	}
	if sum.DepositAmount != nil {
		depMin, _ = parseMoneyCurrencyChecked(sum.DepositAmount.Money, currency, 0, "InvoiceDetailSummary.DepositAmount", &diags)
	}

	hasGross := strings.TrimSpace(sum.GrossAmount.Money.Amount) != ""
	var repGrossMin int64
	if hasGross {
		repGrossMin, _ = parseMoneyCurrencyChecked(sum.GrossAmount.Money, currency, 0, "InvoiceDetailSummary.GrossAmount", &diags)
	}
	hasNet := strings.TrimSpace(sum.NetAmount.Money.Amount) != ""
	var repNetMin int64
	if hasNet {
		repNetMin, _ = parseMoneyCurrencyChecked(sum.NetAmount.Money, currency, 0, "InvoiceDetailSummary.NetAmount", &diags)
	}
	hasDue := strings.TrimSpace(sum.DueAmount.Money.Amount) != ""
	var repDueMin int64
	if hasDue {
		repDueMin, _ = parseMoneyCurrencyChecked(sum.DueAmount.Money, currency, 0, "InvoiceDetailSummary.DueAmount", &diags)
	}

	effTaxMin := sumTaxMin
	if out.IsTaxInLine && !hasSumTax {
		effTaxMin = lineTaxSum
	}
	effShipMin := shipMin
	if out.IsShippingInLine && !hasSumShip {
		effShipMin = lineShipSum
	}
	effHandMin := handMin
	if out.IsSpecialHandlingInLine && !hasSumHand {
		effHandMin = lineHandSum
	}
	effDiscMin := discMin
	if out.IsDiscountInLine && !hasSumDisc {
		effDiscMin = lineDiscSum
	}
	var sumChargesMin, sumAllowMin int64
	if sum.TotalCharges != nil {
		sumChargesMin, _ = parseMoneyCurrencyChecked(sum.TotalCharges.Money, currency, 0, "InvoiceDetailSummary.TotalCharges", &diags)
	}
	if sum.TotalAllowances != nil {
		sumAllowMin, _ = parseMoneyCurrencyChecked(sum.TotalAllowances.Money, currency, 0, "InvoiceDetailSummary.TotalAllowances", &diags)
	}
	// Subtract any TaxDetail entries marked isIncludedInPrice="yes" since they are already inside SubtotalAmount.
	var ovfErr error
	effTaxForTotal := effTaxMin
	if len(sumTaxDetails) > 0 {
		effTaxForTotal, ovfErr = subtractIncludedTax(effTaxMin, sumTaxDetails)
	} else if out.IsTaxInLine && lineIncludedTaxSum != 0 {
		effTaxForTotal, ovfErr = SubInt64Checked(effTaxMin, lineIncludedTaxSum)
	}

	var compGross int64
	if ovfErr == nil {
		compGross, ovfErr = AddInt64Checked(computedSub, effTaxForTotal)
	}
	if ovfErr == nil {
		compGross, ovfErr = AddInt64Checked(compGross, effShipMin)
	}
	if ovfErr == nil {
		compGross, ovfErr = AddInt64Checked(compGross, effHandMin)
	}
	if ovfErr == nil {
		compGross, ovfErr = AddInt64Checked(compGross, sumChargesMin)
	}
	var compNet, compDue int64
	if ovfErr == nil {
		compNet, ovfErr = SubInt64Checked(compGross, effDiscMin)
	}
	if ovfErr == nil {
		compNet, ovfErr = SubInt64Checked(compNet, sumAllowMin)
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
		HasTax:                hasSumTax,
		TaxMinor:              sumTaxMin,
		Tax:                   FormatMinor(sumTaxMin, currency),
		TaxDetails:            sumTaxDetails,
		HasShipping:           hasSumShip,
		ShippingMinor:         shipMin,
		Shipping:              FormatMinor(shipMin, currency),
		HasSpecialHandling:    hasSumHand,
		SpecialHandlingMinor:  handMin,
		SpecialHandling:       FormatMinor(handMin, currency),
		HasDiscount:           hasSumDisc,
		DiscountMinor:         discMin,
		Discount:              FormatMinor(discMin, currency),
		TotalChargesMinor:     sumChargesMin,
		TotalAllowancesMinor:  sumAllowMin,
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
		rawTaxCur := strings.ToUpper(strings.TrimSpace(td.TaxAmount.Money.Currency))
		cur := rawTaxCur
		if cur == "" {
			cur = currency
		}
		taxAmt, _ := parseMoneyCurrencyChecked(td.TaxAmount.Money, currency, line, "TaxDetail.TaxAmount", diags)
		var taxable int64
		if strings.TrimSpace(td.TaxableAmount.Money.Amount) != "" {
			taxable, _ = parseMoneyCurrencyChecked(td.TaxableAmount.Money, currency, line, "TaxDetail.TaxableAmount", diags)
		} else if rawTaxableCur := strings.ToUpper(strings.TrimSpace(td.TaxableAmount.Money.Currency)); rawTaxableCur != "" && currency != "" && rawTaxableCur != currency && diags != nil {
			*diags = append(*diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_CURRENCY_MISMATCH",
				Line:     line,
				Field:    "TaxDetail.TaxableAmount.Money.currency",
				Message:  fmt.Sprintf("TaxDetail.TaxableAmount currency %s does not match expected currency %s.", rawTaxableCur, currency),
			})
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
			Category:          strings.TrimSpace(td.Category),
			Purpose:           strings.TrimSpace(td.Purpose),
			PercentageRateE4:  rateE4,
			PercentageRate:    rateStr,
			IsIncludedInPrice: strings.EqualFold(strings.TrimSpace(td.IsIncludedInPrice), "yes"),
			TaxableMinor:      taxable,
			TaxAmountMinor:    taxAmt,
			TaxAmount:         FormatMinor(taxAmt, cur),
			Currency:          cur,
			Description:       strings.TrimSpace(td.Description.Text),
		})
	}
	return out
}

func parseMoneyCurrencyChecked(m xmlMoney, expectedCur string, line int, field string, diags *[]Diagnostic) (int64, error) {
	rawCur := strings.ToUpper(strings.TrimSpace(m.Currency))
	parseCur := expectedCur
	if rawCur != "" && expectedCur != "" && rawCur != expectedCur {
		parseCur = rawCur
		if diags != nil {
			*diags = append(*diags, Diagnostic{
				Severity: "error",
				Code:     "ERR_CURRENCY_MISMATCH",
				Line:     line,
				Field:    field + ".Money.currency",
				Message:  fmt.Sprintf("%s currency %s does not match expected currency %s.", field, rawCur, expectedCur),
			})
		}
	} else if parseCur == "" {
		parseCur = rawCur
	}
	return parseMoneyOrWarn(m.Amount, parseCur, line, field, diags)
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
