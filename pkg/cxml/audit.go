package cxml

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"
)

// AuditOptions controls cXML auditing behavior.
type AuditOptions struct {
	Rounding                RoundingMode
	AllowPositiveCreditMemo bool
}

func subtractIncludedTax(totalTax int64, details []TaxDetail) (int64, error) {
	var included int64
	for _, td := range details {
		if td.IsIncludedInPrice {
			var err error
			included, err = AddInt64Checked(included, td.TaxAmountMinor)
			if err != nil {
				return 0, err
			}
		}
	}
	if included == 0 {
		return totalTax, nil
	}
	return SubInt64Checked(totalTax, included)
}

func isValidCXMLTimestamp(ts string) bool {
	s := strings.TrimSpace(ts)
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999-0700",
		"2006-01-02T15:04:05-0700",
	} {
		if _, err := time.Parse(layout, s); err == nil {
			return true
		}
	}
	return false
}

// Audit runs deterministic structural and exact int64 mathematical verification on doc.
// Re-running Audit on a previously parsed document is idempotent.
func Audit(doc *Document, opts AuditOptions) []Diagnostic {
	if doc == nil {
		return nil
	}
	var diags []Diagnostic
	if doc.ParseDiagnostics != nil {
		diags = slices.Clone(doc.ParseDiagnostics)
	} else {
		diags = slices.Clone(doc.Diagnostics)
	}
	hasOverflow := false
	for _, d := range diags {
		if d.Code == "ERR_AMOUNT_OVERFLOW" {
			hasOverflow = true
			break
		}
	}

	if strings.TrimSpace(doc.PayloadID) == "" {
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_MISSING_PAYLOAD_ID",
			Field:    "cXML.payloadID",
			Message:  "cXML root element is missing required payloadID attribute.",
		})
	}
	if strings.TrimSpace(doc.Timestamp) == "" {
		diags = append(diags, Diagnostic{
			Severity: "warning",
			Code:     "WARN_MISSING_TIMESTAMP",
			Field:    "cXML.timestamp",
			Message:  "cXML root element is missing timestamp attribute.",
		})
	} else if !isValidCXMLTimestamp(doc.Timestamp) {
		diags = append(diags, Diagnostic{
			Severity: "warning",
			Code:     "WARN_INVALID_TIMESTAMP",
			Field:    "cXML.timestamp",
			Message:  fmt.Sprintf("cXML timestamp %q does not follow ISO 8601 format.", doc.Timestamp),
		})
	}

	if strings.TrimSpace(doc.SignatureVersion) != "" && (doc.Signature == nil || !doc.Signature.HasSignature) {
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_XMLDSIG_MISSING",
			Field:    "cXML.signatureVersion",
			Message:  fmt.Sprintf("cXML declares signatureVersion=%q without a <ds:Signature> element.", doc.SignatureVersion),
		})
	}
	for _, cred := range doc.Header.SenderCredentials {
		if mac := cred.CredentialMac; mac != nil {
			diags = append(diags, validateCredentialMacStruct(mac)...)
		}
	}
	if dtdFile := strings.TrimSpace(doc.DTDFile); dtdFile != "" && doc.DocType != "" && doc.DocType != DocUnsupported && !DTDSupportsDocType(dtdFile, doc.DocType) {
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_DTD_DOCTYPE_MISMATCH",
			Field:    "DOCTYPE",
			Message:  fmt.Sprintf("Declared DOCTYPE DTD %q does not define %s; expected %s.", dtdFile, doc.DocType, ExpectedDTDFile(doc.DocType)),
		})
	}

	switch doc.DocType {
	case DocPunchOutSetupRequest:
		if doc.PunchOutSetup != nil {
			if strings.TrimSpace(doc.PunchOutSetup.BuyerCookie) == "" {
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_MISSING_BUYER_COOKIE",
					Field:    "PunchOutSetupRequest.BuyerCookie",
					Message:  "PunchOutSetupRequest requires a non-empty BuyerCookie.",
				})
			}
			if strings.TrimSpace(doc.PunchOutSetup.BrowserFormPostURL) == "" {
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_MISSING_RETURN_URL",
					Field:    "PunchOutSetupRequest.BrowserFormPost.URL",
					Message:  "PunchOutSetupRequest requires BrowserFormPost/URL for cart return.",
				})
			}
		}

	case DocPunchOutOrderMessage:
		if po := doc.PunchOutOrder; po != nil {
			if strings.TrimSpace(po.BuyerCookie) == "" {
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_MISSING_BUYER_COOKIE",
					Field:    "PunchOutOrderMessage.BuyerCookie",
					Message:  "PunchOutOrderMessage requires a non-empty BuyerCookie.",
				})
			}
			for _, it := range po.Items {
				if it.Currency != "" && it.Currency != po.Currency {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_CURRENCY_MISMATCH",
						Line:     it.LineNumber,
						Field:    "ItemIn.ItemDetail.UnitPrice.Money.currency",
						Message:  fmt.Sprintf("Line %d currency %s does not match header currency %s.", it.LineNumber, it.Currency, po.Currency),
					})
				}
				if !it.HasInvalidQty && it.QuantityE4 <= 0 {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_NEGATIVE_QUANTITY",
						Line:     it.LineNumber,
						Field:    "ItemIn.quantity",
						Message:  fmt.Sprintf("Line %d quantity %s must be positive.", it.LineNumber, it.Quantity),
					})
				}
			}
			if !po.HasReportedTotal {
				po.Reconciled = false
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_MISSING_TOTAL",
					Field:    "PunchOutOrderMessageHeader.Total",
					Message:  "PunchOutOrderMessageHeader is missing required Total/Money amount.",
				})
			} else if !po.Reconciled || hasOverflow {
				po.Reconciled = false
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_SUMMARY_NET_MISMATCH",
					Field:    "PunchOutOrderMessageHeader.Total",
					Message: fmt.Sprintf(
						"Reported PunchOut total %s (%s) differs from computed line sum %s.",
						po.ReportedTotal, po.Currency, po.ComputedTotal,
					),
				})
			}
		}

	case DocOrderRequest:
		if ord := doc.Order; ord != nil {
			if strings.TrimSpace(ord.OrderID) == "" {
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_MISSING_ORDER_ID",
					Field:    "OrderRequestHeader.orderID",
					Message:  "OrderRequestHeader requires a non-empty orderID attribute.",
				})
			}
			isDelete := strings.EqualFold(ord.Type, "delete")
			isBlanket := strings.EqualFold(ord.OrderType, "blanket")
			for _, it := range ord.Items {
				if it.Currency != "" && it.Currency != ord.Currency {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_CURRENCY_MISMATCH",
						Line:     it.LineNumber,
						Field:    "ItemOut.ItemDetail.UnitPrice.Money.currency",
						Message:  fmt.Sprintf("Line %d currency %s does not match OrderRequest currency %s.", it.LineNumber, it.Currency, ord.Currency),
					})
				}
				if !it.HasInvalidQty && (it.QuantityE4 < 0 || (!isDelete && it.QuantityE4 == 0)) {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_NEGATIVE_QUANTITY",
						Line:     it.LineNumber,
						Field:    "ItemOut.quantity",
						Message:  fmt.Sprintf("Order line %d quantity %s must be positive.", it.LineNumber, it.Quantity),
					})
				}
			}
			if !ord.HasReportedTotal {
				ord.Reconciled = false
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_MISSING_TOTAL",
					Field:    "OrderRequestHeader.Total",
					Message:  "OrderRequestHeader is missing required Total/Money amount.",
				})
			} else if isBlanket && !hasOverflow {
				// cXML.dtd: For orderType="blanket", Total is the maximum commitment, not the line sum.
				ord.Reconciled = true
			} else if isDelete && (len(ord.Items) == 0 || ord.ReportedTotalMin == 0) && !hasOverflow {
				ord.Reconciled = true
			} else if ord.TotalIncludesCharges && !hasOverflow {
				ord.Reconciled = true
				diags = append(diags, Diagnostic{
					Severity: "warning",
					Code:     "WARN_ORDER_TOTAL_INCLUDES_CHARGES",
					Field:    "OrderRequestHeader.Total",
					Message: fmt.Sprintf(
						"OrderRequestHeader/Total %s (%s) includes header shipping %s and/or tax %s; per cXML 1.2 it should equal the sum of ItemOut subtotals %s.",
						ord.ReportedTotal, ord.Currency, ord.Shipping, ord.Tax, ord.ComputedSub,
					),
				})
			} else if !ord.Reconciled || hasOverflow {
				ord.Reconciled = false
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_SUMMARY_NET_MISMATCH",
					Field:    "OrderRequestHeader.Total",
					Message: fmt.Sprintf(
						"Reported OrderRequest total %s (%s) differs from computed ItemOut subtotal sum %s.",
						ord.ReportedTotal, ord.Currency, ord.ComputedSub,
					),
				})
			}
		}

	case DocConfirmationRequest:
		if conf := doc.Confirmation; conf != nil {
			if strings.TrimSpace(conf.Type) == "" {
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_MISSING_CONFIRMATION_TYPE",
					Field:    "ConfirmationHeader.type",
					Message:  "ConfirmationHeader requires a non-empty type attribute.",
				})
			}
			if strings.TrimSpace(conf.NoticeDate) == "" {
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_MISSING_NOTICE_DATE",
					Field:    "ConfirmationHeader.noticeDate",
					Message:  "ConfirmationHeader requires a non-empty noticeDate attribute.",
				})
			}
			for _, it := range conf.Items {
				if !it.HasInvalidQty && it.QuantityE4 <= 0 {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_NEGATIVE_QUANTITY",
						Line:     it.LineNumber,
						Field:    "ConfirmationItem.quantity",
						Message:  fmt.Sprintf("Confirmation line %d quantity %s must be positive.", it.LineNumber, it.Quantity),
					})
				}
				statuses := it.Statuses
				if len(statuses) == 0 && (it.StatusCount > 0 || it.StatusType != "" || it.StatusQuantityE4 != 0 || it.EstimatedDeliveryDate != "" || it.Comments != "") {
					statuses = []ConfirmationStatus{{
						Type:          it.StatusType,
						QuantityE4:    it.StatusQuantityE4,
						UnitOfMeasure: it.UnitOfMeasure,
					}}
				}
				if len(statuses) == 0 {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_MISSING_CONFIRMATION_STATUS",
						Line:     it.LineNumber,
						Field:    "ConfirmationItem.ConfirmationStatus",
						Message:  fmt.Sprintf("Confirmation line %d requires at least one ConfirmationStatus child.", it.LineNumber),
					})
					continue
				}
				var statusSum int64
				allMatchingUOM := true
				statusOverflow := false
				for _, st := range statuses {
					if !it.HasInvalidStatusQty && st.QuantityE4 < 0 {
						diags = append(diags, Diagnostic{
							Severity: "error",
							Code:     "ERR_NEGATIVE_QUANTITY",
							Line:     it.LineNumber,
							Field:    "ConfirmationStatus.quantity",
							Message:  fmt.Sprintf("Confirmation line %d status quantity cannot be negative.", it.LineNumber),
						})
					}
					if st.UnitOfMeasure != "" && it.UnitOfMeasure != "" && !strings.EqualFold(st.UnitOfMeasure, it.UnitOfMeasure) {
						allMatchingUOM = false
					}
					var sErr error
					statusSum, sErr = AddInt64Checked(statusSum, st.QuantityE4)
					if sErr != nil {
						statusOverflow = true
						diags = append(diags, Diagnostic{
							Severity: "error",
							Code:     "ERR_AMOUNT_OVERFLOW",
							Line:     it.LineNumber,
							Field:    "ConfirmationStatus.quantity",
							Message:  fmt.Sprintf("Confirmation line %d status quantity sum overflows int64: %v", it.LineNumber, sErr),
						})
					}
				}
				if !it.HasInvalidQty && !it.HasInvalidStatusQty && !statusOverflow && allMatchingUOM && statusSum != it.QuantityE4 {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_CONFIRMATION_QTY_MISMATCH",
						Line:     it.LineNumber,
						Field:    "ConfirmationItem.ConfirmationStatus.quantity",
						Message: fmt.Sprintf(
							"Confirmation line %d status quantities sum to %s, differing from ConfirmationItem quantity %s.",
							it.LineNumber, FormatE4(statusSum), FormatE4(it.QuantityE4),
						),
					})
				}
			}
		}

	case DocShipNoticeRequest:
		if sn := doc.ShipNotice; sn != nil {
			if strings.TrimSpace(sn.ShipmentID) == "" {
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_MISSING_SHIPMENT_ID",
					Field:    "ShipNoticeHeader.shipmentID",
					Message:  "ShipNoticeHeader requires a non-empty shipmentID attribute.",
				})
			}
			if strings.TrimSpace(sn.NoticeDate) == "" {
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_MISSING_NOTICE_DATE",
					Field:    "ShipNoticeHeader.noticeDate",
					Message:  "ShipNoticeHeader requires a non-empty noticeDate attribute.",
				})
			}
			items := sn.Items
			if len(items) == 0 && len(sn.Portions) > 0 {
				for _, p := range sn.Portions {
					items = append(items, p.Items...)
				}
			}
			for _, it := range items {
				if !it.HasInvalidQty && it.QuantityE4 <= 0 {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_NEGATIVE_QUANTITY",
						Line:     it.LineNumber,
						Field:    "ShipNoticeItem.quantity",
						Message:  fmt.Sprintf("ShipNotice line %d quantity %s must be positive.", it.LineNumber, it.Quantity),
					})
				}
			}
		}

	case DocInvoiceDetailRequest:
		if inv := doc.Invoice; inv != nil {
			isCredit := strings.EqualFold(inv.Purpose, "creditMemo") || strings.EqualFold(inv.Purpose, "lineLevelCreditMemo")
			isDelete := strings.EqualFold(inv.Operation, "delete")
			if strings.TrimSpace(inv.InvoiceID) == "" {
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_MISSING_INVOICE_ID",
					Field:    "InvoiceDetailRequestHeader.invoiceID",
					Message:  "InvoiceDetailRequestHeader requires a non-empty invoiceID attribute.",
				})
			}
			if len(inv.InvalidLineIndicatorAttrs) > 0 {
				diags = append(diags, Diagnostic{
					Severity: "warning",
					Code:     "WARN_DTD_LINE_INDICATOR",
					Field:    "InvoiceDetailRequestHeader.InvoiceDetailLineIndicator",
					Message:  fmt.Sprintf("InvoiceDetailLineIndicator attributes (%s) only permit \"yes\" in InvoiceDetail.dtd; omit attributes instead of setting \"no\".", strings.Join(inv.InvalidLineIndicatorAttrs, ", ")),
				})
			}
			reconciled := !hasOverflow
			hasDoubleNeg := false
			hasNegLine := false
			childNonZeroByParent := make(map[int]bool)
			for _, it := range inv.Items {
				if it.ParentLineNumber > 0 && (it.ReportedSubtotalMinor != 0 || it.TaxMinor != 0 || it.LineShippingMinor != 0 || it.LineSpecialHandlingMinor != 0 || it.LineDiscountMinor != 0) {
					childNonZeroByParent[it.ParentLineNumber] = true
				}
			}
			var lineTaxSum, lineShipSum, lineHandSum, lineDiscSum int64
			var hasItemTax, hasItemShip, hasItemHand, hasItemDisc bool
			for _, it := range inv.Items {
				if it.Currency != "" && it.Currency != inv.Currency {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_CURRENCY_MISMATCH",
						Line:     it.InvoiceLineNumber,
						Field:    "InvoiceDetailItem.UnitPrice.Money.currency",
						Message:  fmt.Sprintf("Invoice line %d currency %s does not match summary currency %s.", it.InvoiceLineNumber, it.Currency, inv.Currency),
					})
				}
				unitPriceNeg := it.UnitPriceE8 < 0 || (it.UnitPriceE8 == 0 && it.UnitPriceE4 < 0)
				if it.ReportedSubtotalMinor < 0 || it.QuantityE4 < 0 || unitPriceNeg {
					hasNegLine = true
				}
				if !it.HasInvalidQty && it.QuantityE4 < 0 && unitPriceNeg {
					hasDoubleNeg = true
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_DOUBLE_NEGATIVE_CREDIT",
						Line:     it.InvoiceLineNumber,
						Field:    "InvoiceDetailItem.UnitPrice",
						Message:  fmt.Sprintf("Invoice line %d has both negative quantity (%s) and negative UnitPrice (%s), multiplying to a positive charge.", it.InvoiceLineNumber, it.Quantity, it.UnitPrice),
					})
				} else if !isCredit && unitPriceNeg {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_NEGATIVE_UNIT_PRICE",
						Line:     it.InvoiceLineNumber,
						Field:    "InvoiceDetailItem.UnitPrice",
						Message:  fmt.Sprintf("Standard invoice line %d cannot have negative UnitPrice %s (use purpose=\"creditMemo\").", it.InvoiceLineNumber, it.UnitPrice),
					})
				}
				if !it.HasInvalidQty && !isCredit && it.QuantityE4 < 0 {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_NEGATIVE_QUANTITY",
						Line:     it.InvoiceLineNumber,
						Field:    "InvoiceDetailItem.quantity",
						Message:  fmt.Sprintf("Standard invoice line %d cannot have negative quantity %s (use purpose=\"creditMemo\").", it.InvoiceLineNumber, it.Quantity),
					})
				}
				if it.ReportedSubtotalMinor != it.ComputedSubtotalMinor {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_LINE_MATH_MISMATCH",
						Line:     it.InvoiceLineNumber,
						Field:    "InvoiceDetailItem.SubtotalAmount",
						Message: fmt.Sprintf(
							"Line %d reported subtotal %s (%s) differs from qty %s * unit_price %s = %s.",
							it.InvoiceLineNumber,
							FormatMinor(it.ReportedSubtotalMinor, it.Currency),
							it.Currency,
							it.Quantity,
							it.UnitPrice,
							FormatMinor(it.ComputedSubtotalMinor, it.Currency),
						),
					})
				}
				if len(it.TaxDetails) > 0 {
					var tdSum int64
					var tdErr error
					for _, td := range it.TaxDetails {
						tdSum, tdErr = AddInt64Checked(tdSum, td.TaxAmountMinor)
						if tdErr != nil {
							break
						}
					}
					if tdErr != nil {
						hasOverflow = true
						reconciled = false
						diags = append(diags, Diagnostic{
							Severity: "error",
							Code:     "ERR_AMOUNT_OVERFLOW",
							Line:     it.InvoiceLineNumber,
							Field:    "InvoiceDetailItem.Tax.TaxDetail",
							Message:  fmt.Sprintf("Line %d TaxDetail amounts overflow int64: %v", it.InvoiceLineNumber, tdErr),
						})
					} else if tdSum != it.TaxMinor {
						reconciled = false
						diags = append(diags, Diagnostic{
							Severity: "error",
							Code:     "ERR_LINE_TAX_MISMATCH",
							Line:     it.InvoiceLineNumber,
							Field:    "InvoiceDetailItem.Tax",
							Message: fmt.Sprintf(
								"Line %d Tax (%s) differs from sum of TaxDetail entries (%s).",
								it.InvoiceLineNumber, FormatMinor(it.TaxMinor, it.Currency), FormatMinor(tdSum, it.Currency),
							),
						})
					}
				}
				expectedGross, gErr := AddInt64Checked(it.ReportedSubtotalMinor, it.LineShippingMinor)
				if gErr == nil {
					var taxForGross int64
					taxForGross, gErr = subtractIncludedTax(it.TaxMinor, it.TaxDetails)
					if gErr == nil {
						expectedGross, gErr = AddInt64Checked(expectedGross, taxForGross)
					}
				}
				if gErr == nil {
					expectedGross, gErr = AddInt64Checked(expectedGross, it.LineSpecialHandlingMinor)
				}
				if gErr == nil {
					expectedGross, gErr = AddInt64Checked(expectedGross, it.TotalChargesMinor)
				}
				if it.HasGross {
					if gErr != nil {
						hasOverflow = true
						diags = append(diags, Diagnostic{
							Severity: "error",
							Code:     "ERR_AMOUNT_OVERFLOW",
							Line:     it.InvoiceLineNumber,
							Field:    "InvoiceDetailItem.GrossAmount",
							Message:  fmt.Sprintf("Line %d gross amount overflows int64: %v", it.InvoiceLineNumber, gErr),
						})
					} else if it.ReportedGrossMinor != expectedGross {
						diags = append(diags, Diagnostic{
							Severity: "error",
							Code:     "ERR_LINE_MATH_MISMATCH",
							Line:     it.InvoiceLineNumber,
							Field:    "InvoiceDetailItem.GrossAmount",
							Message: fmt.Sprintf(
								"Line %d reported gross %s differs from subtotal + tax + shipping + handling (%s).",
								it.InvoiceLineNumber,
								FormatMinor(it.ReportedGrossMinor, it.Currency),
								FormatMinor(expectedGross, it.Currency),
							),
						})
					}
				}
				if it.HasNet {
					var expectedNet int64
					nErr := gErr
					if nErr == nil {
						expectedNet, nErr = SubInt64Checked(expectedGross, it.LineDiscountMinor)
					}
					if nErr == nil {
						expectedNet, nErr = SubInt64Checked(expectedNet, it.TotalAllowancesMinor)
					}
					if nErr != nil {
						hasOverflow = true
						diags = append(diags, Diagnostic{
							Severity: "error",
							Code:     "ERR_AMOUNT_OVERFLOW",
							Line:     it.InvoiceLineNumber,
							Field:    "InvoiceDetailItem.NetAmount",
							Message:  fmt.Sprintf("Line %d net amount overflows int64: %v", it.InvoiceLineNumber, nErr),
						})
					} else if it.ReportedNetMinor != expectedNet {
						diags = append(diags, Diagnostic{
							Severity: "error",
							Code:     "ERR_LINE_MATH_MISMATCH",
							Line:     it.InvoiceLineNumber,
							Field:    "InvoiceDetailItem.NetAmount",
							Message: fmt.Sprintf(
								"Line %d reported net %s differs from gross - discount (%s).",
								it.InvoiceLineNumber,
								FormatMinor(it.ReportedNetMinor, it.Currency),
								FormatMinor(expectedNet, it.Currency),
							),
						})
					}
				}

				if !(strings.EqualFold(it.ItemType, "composite") && childNonZeroByParent[it.InvoiceLineNumber]) {
					if it.HasTax || it.TaxMinor != 0 || len(it.TaxDetails) > 0 {
						hasItemTax = true
						lineTaxSum, _ = AddInt64Checked(lineTaxSum, it.TaxMinor)
					}
					if it.HasLineShipping || it.LineShippingMinor != 0 {
						hasItemShip = true
						lineShipSum, _ = AddInt64Checked(lineShipSum, it.LineShippingMinor)
					}
					if it.HasLineSpecialHandling || it.LineSpecialHandlingMinor != 0 {
						hasItemHand = true
						lineHandSum, _ = AddInt64Checked(lineHandSum, it.LineSpecialHandlingMinor)
					}
					if it.HasLineDiscount || it.LineDiscountMinor != 0 {
						hasItemDisc = true
						lineDiscSum, _ = AddInt64Checked(lineDiscSum, it.LineDiscountMinor)
					}
				}
			}

			sum := &inv.Summary
			if len(sum.TaxDetails) > 0 {
				var tdSum int64
				var tdErr error
				for _, td := range sum.TaxDetails {
					tdSum, tdErr = AddInt64Checked(tdSum, td.TaxAmountMinor)
					if tdErr != nil {
						break
					}
				}
				if tdErr != nil {
					hasOverflow = true
					reconciled = false
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_AMOUNT_OVERFLOW",
						Field:    "InvoiceDetailSummary.Tax.TaxDetail",
						Message:  fmt.Sprintf("Summary TaxDetail amounts overflow int64: %v", tdErr),
					})
				} else if tdSum != sum.TaxMinor {
					reconciled = false
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_SUMMARY_TAX_MISMATCH",
						Field:    "InvoiceDetailSummary.Tax",
						Message: fmt.Sprintf(
							"Summary Tax (%s) differs from sum of TaxDetail entries (%s).",
							FormatMinor(sum.TaxMinor, sum.Currency), FormatMinor(tdSum, sum.Currency),
						),
					})
				}
			}
			if inv.IsTaxInLine && hasItemTax && sum.HasTax && lineTaxSum != sum.TaxMinor {
				reconciled = false
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_SUMMARY_TAX_MISMATCH",
					Field:    "InvoiceDetailSummary.Tax",
					Message: fmt.Sprintf(
						"Summary Tax (%s) differs from sum of line-item taxes (%s).",
						FormatMinor(sum.TaxMinor, sum.Currency), FormatMinor(lineTaxSum, sum.Currency),
					),
				})
			}
			if inv.IsShippingInLine && hasItemShip && sum.HasShipping && lineShipSum != sum.ShippingMinor {
				reconciled = false
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_SUMMARY_SHIPPING_MISMATCH",
					Field:    "InvoiceDetailSummary.ShippingAmount",
					Message: fmt.Sprintf(
						"Summary ShippingAmount (%s) differs from sum of line-item shipping (%s).",
						FormatMinor(sum.ShippingMinor, sum.Currency), FormatMinor(lineShipSum, sum.Currency),
					),
				})
			}
			if inv.IsSpecialHandlingInLine && hasItemHand && sum.HasSpecialHandling && lineHandSum != sum.SpecialHandlingMinor {
				reconciled = false
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_SUMMARY_HANDLING_MISMATCH",
					Field:    "InvoiceDetailSummary.SpecialHandlingAmount",
					Message: fmt.Sprintf(
						"Summary SpecialHandlingAmount (%s) differs from sum of line-item handling (%s).",
						FormatMinor(sum.SpecialHandlingMinor, sum.Currency), FormatMinor(lineHandSum, sum.Currency),
					),
				})
			}
			if inv.IsDiscountInLine && hasItemDisc && sum.HasDiscount && lineDiscSum != sum.DiscountMinor {
				reconciled = false
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_SUMMARY_DISCOUNT_MISMATCH",
					Field:    "InvoiceDetailSummary.InvoiceDetailDiscount",
					Message: fmt.Sprintf(
						"Summary discount (%s) differs from sum of line-item discounts (%s).",
						FormatMinor(sum.DiscountMinor, sum.Currency), FormatMinor(lineDiscSum, sum.Currency),
					),
				})
			}

			if strings.EqualFold(inv.Purpose, "creditMemo") && sum.ComputedSubtotalMinor > 0 && !(isDelete && len(inv.Items) == 0) {
				if !opts.AllowPositiveCreditMemo || hasDoubleNeg || hasNegLine {
					diags = append(diags, Diagnostic{
						Severity: "error",
						Code:     "ERR_CREDIT_MEMO_POSITIVE_SUBTOTAL",
						Field:    "InvoiceDetailSummary.SubtotalAmount",
						Message: fmt.Sprintf(
							"Credit memo invoice %q has positive computed subtotal %s; credit memo totals must be negative or zero.",
							inv.InvoiceID, FormatMinor(sum.ComputedSubtotalMinor, sum.Currency),
						),
					})
				}
			}
			if strings.EqualFold(inv.Purpose, "lineLevelCreditMemo") && sum.HasDue && sum.ReportedDueMinor > 0 {
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_CREDIT_MEMO_POSITIVE_DUE",
					Field:    "InvoiceDetailSummary.DueAmount",
					Message: fmt.Sprintf(
						"Line-level credit memo %q has positive DueAmount %s; credit memo totals must be negative or zero.",
						inv.InvoiceID, FormatMinor(sum.ReportedDueMinor, sum.Currency),
					),
				})
			}
			if strings.EqualFold(inv.Purpose, "debitMemo") && sum.ComputedSubtotalMinor < 0 && !(isDelete && len(inv.Items) == 0) {
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_DEBIT_MEMO_NEGATIVE_SUBTOTAL",
					Field:    "InvoiceDetailSummary.SubtotalAmount",
					Message: fmt.Sprintf(
						"Debit memo invoice %q has negative computed subtotal %s; debit memo totals must be non-negative.",
						inv.InvoiceID, FormatMinor(sum.ComputedSubtotalMinor, sum.Currency),
					),
				})
			}
			if hasOverflow {
				reconciled = false
			}
			if !((inv.IsHeaderLevel && len(inv.HeaderOrders) == 0 || isDelete) && len(inv.Items) == 0) && sum.ReportedSubtotalMinor != sum.ComputedSubtotalMinor {
				reconciled = false
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_SUMMARY_SUBTOTAL_MISMATCH",
					Field:    "InvoiceDetailSummary.SubtotalAmount",
					Message: fmt.Sprintf(
						"Summary SubtotalAmount %s differs from sum of line subtotals %s.",
						FormatMinor(sum.ReportedSubtotalMinor, sum.Currency),
						FormatMinor(sum.ComputedSubtotalMinor, sum.Currency),
					),
				})
			}
			if sum.HasGross && sum.ReportedGrossMinor != sum.ComputedGrossMinor {
				reconciled = false
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_SUMMARY_NET_MISMATCH",
					Field:    "InvoiceDetailSummary.GrossAmount",
					Message: fmt.Sprintf(
						"Summary GrossAmount %s differs from computed gross %s.",
						FormatMinor(sum.ReportedGrossMinor, sum.Currency),
						FormatMinor(sum.ComputedGrossMinor, sum.Currency),
					),
				})
			}
			if sum.HasNet && sum.ReportedNetMinor != sum.ComputedNetMinor {
				reconciled = false
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_SUMMARY_NET_MISMATCH",
					Field:    "InvoiceDetailSummary.NetAmount",
					Message: fmt.Sprintf(
						"Summary NetAmount %s differs from computed net %s.",
						FormatMinor(sum.ReportedNetMinor, sum.Currency),
						FormatMinor(sum.ComputedNetMinor, sum.Currency),
					),
				})
			}
			if sum.HasDue && sum.ReportedDueMinor != sum.ComputedDueMinor {
				reconciled = false
				diags = append(diags, Diagnostic{
					Severity: "error",
					Code:     "ERR_SUMMARY_DUE_MISMATCH",
					Field:    "InvoiceDetailSummary.DueAmount",
					Message: fmt.Sprintf(
						"Summary DueAmount %s differs from computed due %s.",
						FormatMinor(sum.ReportedDueMinor, sum.Currency),
						FormatMinor(sum.ComputedDueMinor, sum.Currency),
					),
				})
			}
			sum.Reconciled = reconciled
		}
	}

	return diags
}

// ExpectedDTDFile returns the canonical cXML 1.2 DTD filename for dt.
func ExpectedDTDFile(dt DocType) string {
	switch dt {
	case DocInvoiceDetailRequest:
		return "InvoiceDetail.dtd"
	case DocConfirmationRequest, DocShipNoticeRequest:
		return "Fulfill.dtd"
	default:
		return "cXML.dtd"
	}
}

// DTDSupportsDocType reports whether the given cXML 1.2 DTD filename defines dt.
func DTDSupportsDocType(dtdFile string, dt DocType) bool {
	dtd := strings.ToLower(strings.TrimSpace(dtdFile))
	switch dt {
	case DocInvoiceDetailRequest:
		return dtd == "invoicedetail.dtd"
	case DocConfirmationRequest, DocShipNoticeRequest:
		return dtd == "fulfill.dtd"
	case DocProfileRequest:
		return dtd == "cxml.dtd"
	case DocOrderRequest, DocPunchOutSetupRequest, DocPunchOutOrderMessage, DocPunchOutSetupResponse, DocStatusUpdateRequest, DocResponse:
		return dtd == "cxml.dtd" || dtd == "fulfill.dtd" || dtd == "invoicedetail.dtd"
	default:
		return false
	}
}

func validateCredentialMacStruct(mac *CredentialMac) []Diagnostic {
	var diags []Diagnostic
	if mac == nil {
		return nil
	}
	if _, _, err := macAlgorithmSpec(mac.Algorithm); err != nil {
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_INVALID_CREDENTIAL_MAC",
			Field:    "Header.Sender.Credential.CredentialMac.algorithm",
			Message:  fmt.Sprintf("Invalid CredentialMac algorithm: %v", err),
		})
	}
	var created, expires time.Time
	var cErr, eErr error
	created, cErr = parseCredentialMacTime(mac.CreationDate)
	if cErr != nil {
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_INVALID_CREDENTIAL_MAC",
			Field:    "Header.Sender.Credential.CredentialMac.creationDate",
			Message:  fmt.Sprintf("Invalid CredentialMac creationDate: %v", cErr),
		})
	}
	expires, eErr = parseCredentialMacTime(mac.ExpirationDate)
	if eErr != nil {
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_INVALID_CREDENTIAL_MAC",
			Field:    "Header.Sender.Credential.CredentialMac.expirationDate",
			Message:  fmt.Sprintf("Invalid CredentialMac expirationDate: %v", eErr),
		})
	}
	if cErr == nil && eErr == nil && !expires.After(created) {
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_INVALID_CREDENTIAL_MAC",
			Field:    "Header.Sender.Credential.CredentialMac.expirationDate",
			Message:  "CredentialMac expirationDate must be after creationDate.",
		})
	}
	val := strings.TrimSpace(mac.Value)
	if val == "" {
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_INVALID_CREDENTIAL_MAC",
			Field:    "Header.Sender.Credential.CredentialMac",
			Message:  "CredentialMac value must be non-empty base64.",
		})
	} else if _, err := base64.StdEncoding.DecodeString(val); err != nil {
		diags = append(diags, Diagnostic{
			Severity: "error",
			Code:     "ERR_INVALID_CREDENTIAL_MAC",
			Field:    "Header.Sender.Credential.CredentialMac",
			Message:  "CredentialMac value is not valid base64.",
		})
	}
	return diags
}
