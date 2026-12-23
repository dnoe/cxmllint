package cxml

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"html"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

const DefaultDTDURL = "http://xml.cxml.org/schemas/cXML/1.2.061/cXML.dtd"

// Marshal serializes a Document back to deterministic cXML 1.2 XML.
func Marshal(doc *Document) ([]byte, error) {
	if doc == nil {
		return nil, fmt.Errorf("nil cXML document")
	}
	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	dtdVer := strings.TrimSpace(doc.DTDVersion)
	if dtdVer == "" {
		dtdVer = "1.2.061"
	}
	dtdFile := strings.TrimSpace(doc.DTDFile)
	if dtdFile == "" || (doc.DocType != "" && doc.DocType != DocUnsupported && !DTDSupportsDocType(dtdFile, doc.DocType)) {
		dtdFile = ExpectedDTDFile(doc.DocType)
	}
	buf.WriteString(fmt.Sprintf(`<!DOCTYPE cXML SYSTEM "http://xml.cxml.org/schemas/cXML/%s/%s">`+"\n", xmlEscapeAttr(dtdVer), xmlEscapeAttr(dtdFile)))

	lang := strings.TrimSpace(doc.Lang)
	if lang == "" {
		lang = "en-US"
	}
	buf.WriteString(fmt.Sprintf(`<cXML payloadID="%s" timestamp="%s" xml:lang="%s">`+"\n",
		xmlEscapeAttr(doc.PayloadID), xmlEscapeAttr(doc.Timestamp), xmlEscapeAttr(lang)))

	if doc.DocType != DocResponse && doc.DocType != DocPunchOutSetupResponse {
		writeHeader(&buf, doc.Header)
	}

	mode := strings.TrimSpace(doc.DeploymentMode)
	if mode == "" {
		mode = "production"
	}

	switch doc.DocType {
	case DocPunchOutSetupRequest:
		if doc.PunchOutSetup == nil {
			return nil, fmt.Errorf("missing PunchOutSetup payload")
		}
		buf.WriteString(fmt.Sprintf(`  <Request deploymentMode="%s">`+"\n", xmlEscapeAttr(mode)))
		writePunchOutSetup(&buf, doc.PunchOutSetup, lang)
		buf.WriteString("  </Request>\n")

	case DocPunchOutOrderMessage:
		if doc.PunchOutOrder == nil {
			return nil, fmt.Errorf("missing PunchOutOrder payload")
		}
		buf.WriteString(fmt.Sprintf(`  <Message deploymentMode="%s">`+"\n", xmlEscapeAttr(mode)))
		writePunchOutOrderMessage(&buf, doc.PunchOutOrder, lang)
		buf.WriteString("  </Message>\n")

	case DocOrderRequest:
		if doc.Order == nil {
			return nil, fmt.Errorf("missing Order payload")
		}
		buf.WriteString(fmt.Sprintf(`  <Request deploymentMode="%s">`+"\n", xmlEscapeAttr(mode)))
		writeOrderRequest(&buf, doc.Order, lang)
		buf.WriteString("  </Request>\n")

	case DocConfirmationRequest:
		if doc.Confirmation == nil {
			return nil, fmt.Errorf("missing Confirmation payload")
		}
		buf.WriteString(fmt.Sprintf(`  <Request deploymentMode="%s">`+"\n", xmlEscapeAttr(mode)))
		writeConfirmationRequest(&buf, doc.Confirmation, lang)
		buf.WriteString("  </Request>\n")

	case DocShipNoticeRequest:
		if doc.ShipNotice == nil {
			return nil, fmt.Errorf("missing ShipNotice payload")
		}
		buf.WriteString(fmt.Sprintf(`  <Request deploymentMode="%s">`+"\n", xmlEscapeAttr(mode)))
		writeShipNoticeRequest(&buf, doc.ShipNotice, lang)
		buf.WriteString("  </Request>\n")

	case DocInvoiceDetailRequest:
		if doc.Invoice == nil {
			return nil, fmt.Errorf("missing Invoice payload")
		}
		buf.WriteString(fmt.Sprintf(`  <Request deploymentMode="%s">`+"\n", xmlEscapeAttr(mode)))
		writeInvoiceDetailRequest(&buf, doc.Invoice, lang)
		buf.WriteString("  </Request>\n")

	case DocStatusUpdateRequest:
		if doc.StatusUpdate == nil {
			return nil, fmt.Errorf("missing StatusUpdate payload")
		}
		buf.WriteString(fmt.Sprintf(`  <Request deploymentMode="%s">`+"\n", xmlEscapeAttr(mode)))
		buf.WriteString("    <StatusUpdateRequest>\n")
		if doc.StatusUpdate.DocumentPayloadID != "" {
			buf.WriteString(fmt.Sprintf(`      <DocumentReference payloadID="%s"/>`+"\n", xmlEscapeAttr(doc.StatusUpdate.DocumentPayloadID)))
		}
		buf.WriteString(fmt.Sprintf(`      <Status code="%d" text="%s">%s</Status>`+"\n",
			doc.StatusUpdate.Code, xmlEscapeAttr(doc.StatusUpdate.Text), xmlEscapeText(doc.StatusUpdate.Message)))
		if strings.TrimSpace(doc.StatusUpdate.InvoiceStatusType) != "" {
			buf.WriteString(fmt.Sprintf(`      <InvoiceStatus type="%s"/>`+"\n", xmlEscapeAttr(strings.TrimSpace(doc.StatusUpdate.InvoiceStatusType))))
		}
		if strings.TrimSpace(doc.StatusUpdate.PaymentStatusType) != "" {
			buf.WriteString(fmt.Sprintf(`      <PaymentStatus type="%s"/>`+"\n", xmlEscapeAttr(strings.TrimSpace(doc.StatusUpdate.PaymentStatusType))))
		}
		buf.WriteString("    </StatusUpdateRequest>\n")
		buf.WriteString("  </Request>\n")

	case DocProfileRequest:
		buf.WriteString(fmt.Sprintf(`  <Request deploymentMode="%s">`+"\n", xmlEscapeAttr(mode)))
		buf.WriteString("    <ProfileRequest/>\n")
		buf.WriteString("  </Request>\n")

	case DocResponse, DocPunchOutSetupResponse:
		if doc.Response == nil {
			return nil, fmt.Errorf("missing Response payload")
		}
		writeResponseXML(&buf, doc.Response)

	default:
		return nil, fmt.Errorf("unsupported DocType %q", doc.DocType)
	}

	buf.WriteString("</cXML>\n")
	return buf.Bytes(), nil
}

// MarshalResponse synthesizes a compliant synchronous cXML <Response> document.
func MarshalResponse(payloadID, ts string, code int, text, body, startURL string) []byte {
	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	buf.WriteString(`<!DOCTYPE cXML SYSTEM "` + DefaultDTDURL + `">` + "\n")
	buf.WriteString(fmt.Sprintf(`<cXML payloadID="%s" timestamp="%s">`+"\n", xmlEscapeAttr(payloadID), xmlEscapeAttr(ts)))
	writeResponseXML(&buf, &Response{
		StatusCode: code,
		StatusText: text,
		StatusBody: body,
		StartURL:   startURL,
	})
	buf.WriteString("</cXML>\n")
	return buf.Bytes()
}

// MarshalProfileResponse synthesizes a compliant cXML <ProfileResponse> reply to <ProfileRequest/>.
func MarshalProfileResponse(payloadID, ts, effectiveDate string, transactions []ProfileTransaction) []byte {
	if strings.TrimSpace(effectiveDate) == "" {
		effectiveDate = ts
	}
	txs := transactions
	if len(txs) == 0 {
		txs = []ProfileTransaction{{
			RequestName: "OrderRequest",
			URL:         "https://api.cxmlhook.dev/v1/inbound/cxml",
		}}
	}
	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	buf.WriteString(`<!DOCTYPE cXML SYSTEM "` + DefaultDTDURL + `">` + "\n")
	buf.WriteString(fmt.Sprintf(`<cXML payloadID="%s" timestamp="%s">`+"\n", xmlEscapeAttr(payloadID), xmlEscapeAttr(ts)))
	writeResponseXML(&buf, &Response{
		StatusCode:   200,
		StatusText:   "OK",
		EffectiveAt:  effectiveDate,
		LastRefresh:  ts,
		Transactions: txs,
	})
	buf.WriteString("</cXML>\n")
	return buf.Bytes()
}

// MarshalPunchOutFormHTML generates a self-submitting HTML form carrying cXML-urlencoded or cXML-base64.
func MarshalPunchOutFormHTML(returnURL, encoding string, cxmlBytes []byte) (string, map[string]string, error) {
	u, err := url.Parse(strings.TrimSpace(returnURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", nil, fmt.Errorf("invalid BrowserFormPost return URL %q", returnURL)
	}
	fieldName := "cXML-urlencoded"
	fieldValue := string(cxmlBytes)
	enc := strings.ToLower(strings.TrimSpace(encoding))
	if enc == "base64" || enc == "cxml-base64" {
		fieldName = "cXML-base64"
		fieldValue = base64.StdEncoding.EncodeToString(cxmlBytes)
	}
	fields := map[string]string{fieldName: fieldValue}

	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Returning Cart</title></head><body>\n")
	b.WriteString(fmt.Sprintf(`<form id="cxml_punchout_form" method="POST" action="%s" enctype="application/x-www-form-urlencoded" accept-charset="UTF-8">`+"\n", html.EscapeString(u.String())))
	b.WriteString(fmt.Sprintf(`  <input type="hidden" name="%s" value="%s"/>`+"\n", html.EscapeString(fieldName), html.EscapeString(fieldValue)))
	b.WriteString(`  <noscript><button type="submit">Return to Procurement System</button></noscript>` + "\n")
	b.WriteString("</form>\n")
	b.WriteString("<script>document.getElementById('cxml_punchout_form').submit();</script>\n")
	b.WriteString("</body></html>")
	return b.String(), fields, nil
}

func writeResponseXML(buf *bytes.Buffer, r *Response) {
	buf.WriteString("  <Response>\n")
	if r.StatusBody != "" {
		buf.WriteString(fmt.Sprintf(`    <Status code="%d" text="%s">%s</Status>`+"\n",
			r.StatusCode, xmlEscapeAttr(r.StatusText), xmlEscapeText(r.StatusBody)))
	} else {
		buf.WriteString(fmt.Sprintf(`    <Status code="%d" text="%s"/>`+"\n",
			r.StatusCode, xmlEscapeAttr(r.StatusText)))
	}
	if r.StartURL != "" {
		buf.WriteString("    <PunchOutSetupResponse>\n")
		buf.WriteString(fmt.Sprintf("      <StartPage><URL>%s</URL></StartPage>\n", xmlEscapeText(r.StartURL)))
		buf.WriteString("    </PunchOutSetupResponse>\n")
	} else if r.EffectiveAt != "" || len(r.Transactions) > 0 {
		eff := strings.TrimSpace(r.EffectiveAt)
		attrs := fmt.Sprintf(`effectiveDate="%s"`, xmlEscapeAttr(eff))
		if strings.TrimSpace(r.LastRefresh) != "" {
			attrs += fmt.Sprintf(` lastRefresh="%s"`, xmlEscapeAttr(strings.TrimSpace(r.LastRefresh)))
		}
		buf.WriteString("    <ProfileResponse " + attrs + ">\n")
		txs := r.Transactions
		if len(txs) == 0 {
			txs = []ProfileTransaction{{RequestName: "OrderRequest", URL: "https://api.cxmlhook.dev/v1/inbound/cxml"}}
		}
		for _, tx := range txs {
			reqName := strings.TrimSpace(tx.RequestName)
			if reqName == "" {
				continue
			}
			buf.WriteString(fmt.Sprintf(`      <Transaction requestName="%s">`+"\n", xmlEscapeAttr(reqName)))
			buf.WriteString(fmt.Sprintf("        <URL>%s</URL>\n", xmlEscapeText(strings.TrimSpace(tx.URL))))
			if len(tx.Options) > 0 {
				optKeys := make([]string, 0, len(tx.Options))
				for k := range tx.Options {
					optKeys = append(optKeys, k)
				}
				slices.Sort(optKeys)
				for _, k := range optKeys {
					buf.WriteString(fmt.Sprintf(`        <Option name="%s">%s</Option>`+"\n", xmlEscapeAttr(k), xmlEscapeText(tx.Options[k])))
				}
			}
			buf.WriteString("      </Transaction>\n")
		}
		buf.WriteString("    </ProfileResponse>\n")
	}
	buf.WriteString("  </Response>\n")
}

func credAttrs(c Credential) string {
	attrs := fmt.Sprintf(`domain="%s"`, xmlEscapeAttr(c.Domain))
	if c.Type != "" {
		attrs += fmt.Sprintf(` type="%s"`, xmlEscapeAttr(c.Type))
	}
	return attrs
}

func writeHeader(buf *bytes.Buffer, h Header) {
	buf.WriteString("  <Header>\n")
	buf.WriteString("    <From>\n")
	for _, c := range h.FromCredentials {
		buf.WriteString(fmt.Sprintf(`      <Credential %s><Identity>%s</Identity></Credential>`+"\n",
			credAttrs(c), xmlEscapeText(c.Identity)))
	}
	buf.WriteString("    </From>\n")
	buf.WriteString("    <To>\n")
	for _, c := range h.ToCredentials {
		buf.WriteString(fmt.Sprintf(`      <Credential %s><Identity>%s</Identity></Credential>`+"\n",
			credAttrs(c), xmlEscapeText(c.Identity)))
	}
	buf.WriteString("    </To>\n")
	buf.WriteString("    <Sender>\n")
	for _, c := range h.SenderCredentials {
		buf.WriteString(fmt.Sprintf(`      <Credential %s>`+"\n", credAttrs(c)))
		buf.WriteString(fmt.Sprintf("        <Identity>%s</Identity>\n", xmlEscapeText(c.Identity)))
		if c.CredentialMac != nil && strings.TrimSpace(c.CredentialMac.Value) != "" {
			macType := strings.TrimSpace(c.CredentialMac.Type)
			if macType == "" {
				macType = "FromSenderCredentials"
			}
			alg := strings.TrimSpace(c.CredentialMac.Algorithm)
			if alg == "" {
				alg = "HMAC-SHA1-96"
			}
			buf.WriteString(fmt.Sprintf(`        <CredentialMac type="%s" algorithm="%s" creationDate="%s" expirationDate="%s">%s</CredentialMac>`+"\n",
				xmlEscapeAttr(macType),
				xmlEscapeAttr(alg),
				xmlEscapeAttr(strings.TrimSpace(c.CredentialMac.CreationDate)),
				xmlEscapeAttr(strings.TrimSpace(c.CredentialMac.ExpirationDate)),
				xmlEscapeText(strings.TrimSpace(c.CredentialMac.Value))))
		} else if c.SharedSecret != "" {
			buf.WriteString(fmt.Sprintf("        <SharedSecret>%s</SharedSecret>\n", xmlEscapeText(c.SharedSecret)))
		}
		buf.WriteString("      </Credential>\n")
	}
	ua := strings.TrimSpace(h.UserAgent)
	if ua == "" {
		ua = "cxmllint/0.1"
	}
	buf.WriteString(fmt.Sprintf("      <UserAgent>%s</UserAgent>\n", xmlEscapeText(ua)))
	buf.WriteString("    </Sender>\n")
	buf.WriteString("  </Header>\n")
}

func writePunchOutSetup(buf *bytes.Buffer, p *PunchOutSetup, lang string) {
	op := p.Operation
	if op == "" {
		op = "create"
	}
	buf.WriteString(fmt.Sprintf(`    <PunchOutSetupRequest operation="%s">`+"\n", xmlEscapeAttr(op)))
	buf.WriteString(fmt.Sprintf("      <BuyerCookie>%s</BuyerCookie>\n", xmlEscapeText(p.BuyerCookie)))
	writeExtrinsics(buf, "      ", p.Extrinsics)
	if p.BrowserFormPostURL != "" {
		buf.WriteString(fmt.Sprintf("      <BrowserFormPost><URL>%s</URL></BrowserFormPost>\n", xmlEscapeText(p.BrowserFormPostURL)))
	}
	for _, c := range p.Contacts {
		writeContact(buf, "      ", c, lang)
	}
	if p.SupplierSetupURL != "" {
		buf.WriteString(fmt.Sprintf("      <SupplierSetup><URL>%s</URL></SupplierSetup>\n", xmlEscapeText(p.SupplierSetupURL)))
	}
	if p.ShipTo != nil {
		buf.WriteString("      <ShipTo>\n")
		writeAddress(buf, "        ", p.ShipTo, lang)
		buf.WriteString("      </ShipTo>\n")
	}
	if p.SelectedPartID != "" {
		buf.WriteString("      <SelectedItem><ItemID>\n")
		buf.WriteString(fmt.Sprintf("        <SupplierPartID>%s</SupplierPartID>\n", xmlEscapeText(p.SelectedPartID)))
		if p.SelectedPartAuxID != "" {
			buf.WriteString(fmt.Sprintf("        <SupplierPartAuxiliaryID>%s</SupplierPartAuxiliaryID>\n", xmlEscapeText(p.SelectedPartAuxID)))
		}
		buf.WriteString("      </ItemID></SelectedItem>\n")
	}
	buf.WriteString("    </PunchOutSetupRequest>\n")
}

func writePunchOutOrderMessage(buf *bytes.Buffer, po *PunchOutOrder, lang string) {
	buf.WriteString("    <PunchOutOrderMessage>\n")
	buf.WriteString(fmt.Sprintf("      <BuyerCookie>%s</BuyerCookie>\n", xmlEscapeText(po.BuyerCookie)))
	opAllowed := po.OperationAllowed
	if opAllowed == "" {
		opAllowed = "create"
	}
	totalStr := FormatMinor(po.ComputedTotalMin, po.Currency)
	if po.HasReportedTotal || po.ReportedTotalMin != 0 {
		totalStr = FormatMinor(po.ReportedTotalMin, po.Currency)
	}
	buf.WriteString(fmt.Sprintf(`      <PunchOutOrderMessageHeader operationAllowed="%s">`+"\n", xmlEscapeAttr(opAllowed)))
	buf.WriteString(fmt.Sprintf(`        <Total><Money currency="%s">%s</Money></Total>`+"\n", xmlEscapeAttr(po.Currency), xmlEscapeText(totalStr)))
	buf.WriteString("      </PunchOutOrderMessageHeader>\n")
	for _, it := range po.Items {
		itemAttrs := fmt.Sprintf(`quantity="%s"`, xmlEscapeAttr(trimDecimalZeroes(FormatE4(it.QuantityE4))))
		if it.LineNumber > 0 {
			itemAttrs += fmt.Sprintf(` lineNumber="%d"`, it.LineNumber)
		}
		if it.ItemType != "" {
			itemAttrs += fmt.Sprintf(` itemType="%s"`, xmlEscapeAttr(it.ItemType))
		}
		if it.ParentLineNumber > 0 {
			itemAttrs += fmt.Sprintf(` parentLineNumber="%d"`, it.ParentLineNumber)
		}
		buf.WriteString("      <ItemIn " + itemAttrs + ">\n")
		buf.WriteString("        <ItemID>\n")
		buf.WriteString(fmt.Sprintf("          <SupplierPartID>%s</SupplierPartID>\n", xmlEscapeText(it.SupplierPartID)))
		if it.SupplierPartAuxID != "" {
			buf.WriteString(fmt.Sprintf("          <SupplierPartAuxiliaryID>%s</SupplierPartAuxiliaryID>\n", xmlEscapeText(it.SupplierPartAuxID)))
		}
		buf.WriteString("        </ItemID>\n")
		buf.WriteString("        <ItemDetail>\n")
		cur := it.Currency
		if cur == "" {
			cur = po.Currency
		}
		buf.WriteString(fmt.Sprintf(`          <UnitPrice><Money currency="%s">%s</Money></UnitPrice>`+"\n",
			xmlEscapeAttr(cur), xmlEscapeText(formatUnitPriceMarshal(it.UnitPriceE8, it.UnitPriceE4))))
		buf.WriteString(fmt.Sprintf(`          <Description xml:lang="%s">%s</Description>`+"\n", xmlEscapeAttr(lang), xmlEscapeText(it.Description)))
		buf.WriteString(fmt.Sprintf("          <UnitOfMeasure>%s</UnitOfMeasure>\n", xmlEscapeText(it.UnitOfMeasure)))
		pbqUOM := it.PriceBasisUnitOfMeasure
		if pbqUOM == "" {
			pbqUOM = it.UnitOfMeasure
		}
		writePriceBasisQty(buf, "          ", it.PriceBasisQuantityE4, it.ConversionFactorE4, pbqUOM)
		dom := it.ClassificationDom
		if dom == "" {
			dom = "UNSPSC"
		}
		buf.WriteString(fmt.Sprintf(`          <Classification domain="%s">%s</Classification>`+"\n", xmlEscapeAttr(dom), xmlEscapeText(it.UNSPSC)))
		if it.ManufacturerPartID != "" {
			buf.WriteString(fmt.Sprintf("          <ManufacturerPartID>%s</ManufacturerPartID>\n", xmlEscapeText(it.ManufacturerPartID)))
		}
		if it.ManufacturerName != "" {
			buf.WriteString(fmt.Sprintf("          <ManufacturerName>%s</ManufacturerName>\n", xmlEscapeText(it.ManufacturerName)))
		}
		if it.LeadTimeDays > 0 {
			buf.WriteString(fmt.Sprintf("          <LeadTime>%d</LeadTime>\n", it.LeadTimeDays))
		}
		writeExtrinsics(buf, "          ", it.Extrinsics)
		buf.WriteString("        </ItemDetail>\n")
		buf.WriteString("      </ItemIn>\n")
	}
	buf.WriteString("    </PunchOutOrderMessage>\n")
}

func writeOrderRequest(buf *bytes.Buffer, o *Order, lang string) {
	buf.WriteString("    <OrderRequest>\n")
	typ := o.Type
	if typ == "" {
		typ = "new"
	}
	ordType := o.OrderType
	if ordType == "" {
		ordType = "regular"
	}
	ordAttrs := fmt.Sprintf(`orderID="%s" orderDate="%s" type="%s" orderType="%s"`,
		xmlEscapeAttr(o.OrderID), xmlEscapeAttr(o.OrderDate), xmlEscapeAttr(typ), xmlEscapeAttr(ordType))
	if o.OrderVersion != "" {
		ordAttrs += fmt.Sprintf(` orderVersion="%s"`, xmlEscapeAttr(o.OrderVersion))
	}
	buf.WriteString("      <OrderRequestHeader " + ordAttrs + ">\n")
	totalStr := FormatMinor(o.ComputedTotalMin, o.Currency)
	if o.HasReportedTotal || o.ReportedTotalMin != 0 {
		totalStr = FormatMinor(o.ReportedTotalMin, o.Currency)
	}
	buf.WriteString(fmt.Sprintf(`        <Total><Money currency="%s">%s</Money></Total>`+"\n", xmlEscapeAttr(o.Currency), xmlEscapeText(totalStr)))
	if o.ShipTo != nil {
		buf.WriteString("        <ShipTo>\n")
		writeAddress(buf, "          ", o.ShipTo, lang)
		buf.WriteString("        </ShipTo>\n")
	}
	billTo := o.BillTo
	if billTo == nil {
		if o.ShipTo != nil {
			billTo = o.ShipTo
		} else {
			billTo = &Address{Name: "Accounts Payable"}
		}
	}
	buf.WriteString("        <BillTo>\n")
	writeAddress(buf, "          ", billTo, lang)
	buf.WriteString("        </BillTo>\n")
	if o.ShippingMinor != 0 {
		buf.WriteString(fmt.Sprintf(`        <Shipping><Money currency="%s">%s</Money><Description xml:lang="%s">Shipping</Description></Shipping>`+"\n",
			xmlEscapeAttr(o.Currency), xmlEscapeText(FormatMinor(o.ShippingMinor, o.Currency)), xmlEscapeAttr(lang)))
	}
	if o.TaxMinor != 0 {
		buf.WriteString(fmt.Sprintf(`        <Tax><Money currency="%s">%s</Money><Description xml:lang="%s">Tax</Description></Tax>`+"\n",
			xmlEscapeAttr(o.Currency), xmlEscapeText(FormatMinor(o.TaxMinor, o.Currency)), xmlEscapeAttr(lang)))
	}
	if o.PaymentTermDays > 0 {
		buf.WriteString(fmt.Sprintf(`        <PaymentTerm payInNumberOfDays="%d"/>`+"\n", o.PaymentTermDays))
	}
	for _, c := range o.Contacts {
		writeContact(buf, "        ", c, lang)
	}
	if o.Comments != "" {
		buf.WriteString(fmt.Sprintf(`        <Comments xml:lang="%s">%s</Comments>`+"\n", xmlEscapeAttr(lang), xmlEscapeText(o.Comments)))
	}
	writeExtrinsics(buf, "        ", o.Extrinsics)
	buf.WriteString("      </OrderRequestHeader>\n")

	for _, it := range o.Items {
		attrs := fmt.Sprintf(`quantity="%s" lineNumber="%d"`, xmlEscapeAttr(trimDecimalZeroes(FormatE4(it.QuantityE4))), it.LineNumber)
		if it.ItemType != "" {
			attrs += fmt.Sprintf(` itemType="%s"`, xmlEscapeAttr(it.ItemType))
		}
		if it.ParentLineNumber > 0 {
			attrs += fmt.Sprintf(` parentLineNumber="%d"`, it.ParentLineNumber)
		}
		if it.RequestedDeliveryDate != "" {
			attrs += fmt.Sprintf(` requestedDeliveryDate="%s"`, xmlEscapeAttr(it.RequestedDeliveryDate))
		}
		buf.WriteString("      <ItemOut " + attrs + ">\n")
		buf.WriteString("        <ItemID>\n")
		buf.WriteString(fmt.Sprintf("          <SupplierPartID>%s</SupplierPartID>\n", xmlEscapeText(it.SupplierPartID)))
		if it.SupplierPartAuxID != "" {
			buf.WriteString(fmt.Sprintf("          <SupplierPartAuxiliaryID>%s</SupplierPartAuxiliaryID>\n", xmlEscapeText(it.SupplierPartAuxID)))
		}
		buf.WriteString("        </ItemID>\n")
		buf.WriteString("        <ItemDetail>\n")
		cur := it.Currency
		if cur == "" {
			cur = o.Currency
		}
		buf.WriteString(fmt.Sprintf(`          <UnitPrice><Money currency="%s">%s</Money></UnitPrice>`+"\n",
			xmlEscapeAttr(cur), xmlEscapeText(formatUnitPriceMarshal(it.UnitPriceE8, it.UnitPriceE4))))
		buf.WriteString(fmt.Sprintf(`          <Description xml:lang="%s">%s</Description>`+"\n", xmlEscapeAttr(lang), xmlEscapeText(it.Description)))
		buf.WriteString(fmt.Sprintf("          <UnitOfMeasure>%s</UnitOfMeasure>\n", xmlEscapeText(it.UnitOfMeasure)))
		pbqUOM := it.PriceBasisUnitOfMeasure
		if pbqUOM == "" {
			pbqUOM = it.UnitOfMeasure
		}
		writePriceBasisQty(buf, "          ", it.PriceBasisQuantityE4, it.ConversionFactorE4, pbqUOM)
		dom := it.ClassificationDom
		if dom == "" {
			dom = "UNSPSC"
		}
		buf.WriteString(fmt.Sprintf(`          <Classification domain="%s">%s</Classification>`+"\n", xmlEscapeAttr(dom), xmlEscapeText(it.UNSPSC)))
		if it.ManufacturerPartID != "" {
			buf.WriteString(fmt.Sprintf("          <ManufacturerPartID>%s</ManufacturerPartID>\n", xmlEscapeText(it.ManufacturerPartID)))
		}
		if it.ManufacturerName != "" {
			buf.WriteString(fmt.Sprintf("          <ManufacturerName>%s</ManufacturerName>\n", xmlEscapeText(it.ManufacturerName)))
		}
		writeExtrinsics(buf, "          ", it.Extrinsics)
		buf.WriteString("        </ItemDetail>\n")
		if it.HasShipping || it.ShippingMinor != 0 {
			buf.WriteString(fmt.Sprintf(`        <Shipping><Money currency="%s">%s</Money><Description xml:lang="%s">Shipping</Description></Shipping>`+"\n",
				xmlEscapeAttr(cur), xmlEscapeText(FormatMinor(it.ShippingMinor, cur)), xmlEscapeAttr(lang)))
		}
		if it.HasTax || it.TaxMinor != 0 || len(it.TaxDetails) > 0 {
			writeTaxDesc(buf, "        ", cur, it.TaxMinor, it.TaxDetails, lang, "")
		}
		if it.Comments != "" {
			buf.WriteString(fmt.Sprintf(`        <Comments xml:lang="%s">%s</Comments>`+"\n", xmlEscapeAttr(lang), xmlEscapeText(it.Comments)))
		}
		buf.WriteString("      </ItemOut>\n")
	}
	buf.WriteString("    </OrderRequest>\n")
}

func writeConfirmationRequest(buf *bytes.Buffer, c *Confirmation, lang string) {
	buf.WriteString("    <ConfirmationRequest>\n")
	hdrAttrs := fmt.Sprintf(`confirmID="%s" noticeDate="%s" type="%s"`,
		xmlEscapeAttr(c.ConfirmID), xmlEscapeAttr(c.NoticeDate), xmlEscapeAttr(c.Type))
	if c.Operation != "" {
		hdrAttrs += fmt.Sprintf(` operation="%s"`, xmlEscapeAttr(c.Operation))
	}
	buf.WriteString("      <ConfirmationHeader " + hdrAttrs + ">\n")
	if c.Comments != "" {
		buf.WriteString(fmt.Sprintf(`        <Comments xml:lang="%s">%s</Comments>`+"\n", xmlEscapeAttr(lang), xmlEscapeText(c.Comments)))
	}
	writeExtrinsics(buf, "        ", c.Extrinsics)
	buf.WriteString("      </ConfirmationHeader>\n")
	writeOrderReference(buf, "      ", c.OrderID, c.OrderDate, c.PayloadRef)
	for _, it := range c.Items {
		buf.WriteString(fmt.Sprintf(`      <ConfirmationItem quantity="%s" lineNumber="%d">`+"\n",
			xmlEscapeAttr(trimDecimalZeroes(FormatE4(it.QuantityE4))), it.LineNumber))
		buf.WriteString(fmt.Sprintf("        <UnitOfMeasure>%s</UnitOfMeasure>\n", xmlEscapeText(it.UnitOfMeasure)))
		statuses := it.Statuses
		if len(statuses) == 0 {
			statuses = []ConfirmationStatus{{
				Type:                  it.StatusType,
				QuantityE4:            it.StatusQuantityE4,
				EstimatedDeliveryDate: it.EstimatedDeliveryDate,
				UnitOfMeasure:         it.UnitOfMeasure,
				Comments:              it.Comments,
			}}
		}
		for _, st := range statuses {
			deliv := ""
			if st.EstimatedDeliveryDate != "" {
				deliv = fmt.Sprintf(` deliveryDate="%s"`, xmlEscapeAttr(st.EstimatedDeliveryDate))
			}
			buf.WriteString(fmt.Sprintf(`        <ConfirmationStatus type="%s" quantity="%s"%s>`+"\n",
				xmlEscapeAttr(st.Type), xmlEscapeAttr(trimDecimalZeroes(FormatE4(st.QuantityE4))), deliv))
			uom := st.UnitOfMeasure
			if uom == "" {
				uom = it.UnitOfMeasure
			}
			buf.WriteString(fmt.Sprintf("          <UnitOfMeasure>%s</UnitOfMeasure>\n", xmlEscapeText(uom)))
			if st.Comments != "" {
				buf.WriteString(fmt.Sprintf(`          <Comments xml:lang="%s">%s</Comments>`+"\n", xmlEscapeAttr(lang), xmlEscapeText(st.Comments)))
			}
			buf.WriteString("        </ConfirmationStatus>\n")
		}
		buf.WriteString("      </ConfirmationItem>\n")
	}
	buf.WriteString("    </ConfirmationRequest>\n")
}

func writeShipNoticeRequest(buf *bytes.Buffer, s *ShipNotice, lang string) {
	buf.WriteString("    <ShipNoticeRequest>\n")
	attrs := fmt.Sprintf(`shipmentID="%s" noticeDate="%s"`, xmlEscapeAttr(s.ShipmentID), xmlEscapeAttr(s.NoticeDate))
	if s.DeliveryDate != "" {
		attrs += fmt.Sprintf(` deliveryDate="%s"`, xmlEscapeAttr(s.DeliveryDate))
	}
	if s.Operation != "" {
		attrs += fmt.Sprintf(` operation="%s"`, xmlEscapeAttr(s.Operation))
	}
	buf.WriteString("      <ShipNoticeHeader " + attrs + ">\n")
	if s.Comments != "" {
		buf.WriteString(fmt.Sprintf(`        <Comments xml:lang="%s">%s</Comments>`+"\n", xmlEscapeAttr(lang), xmlEscapeText(s.Comments)))
	}
	writeExtrinsics(buf, "        ", s.Extrinsics)
	buf.WriteString("      </ShipNoticeHeader>\n")
	if s.CarrierIdentifier != "" || s.TrackingNumber != "" {
		buf.WriteString("      <ShipControl>\n")
		dom := s.CarrierDomain
		carrierID := strings.TrimSpace(s.CarrierIdentifier)
		if carrierID == "" {
			dom = "companyName"
			carrierID = "Unknown"
		} else if dom == "" {
			dom = "SCAC"
		}
		buf.WriteString(fmt.Sprintf(`        <CarrierIdentifier domain="%s">%s</CarrierIdentifier>`+"\n",
			xmlEscapeAttr(dom), xmlEscapeText(carrierID)))
		shipID := strings.TrimSpace(s.TrackingNumber)
		if shipID == "" {
			shipID = strings.TrimSpace(s.ShipmentID)
		}
		if shipID == "" {
			shipID = "UNKNOWN"
		}
		buf.WriteString(fmt.Sprintf("        <ShipmentIdentifier>%s</ShipmentIdentifier>\n", xmlEscapeText(shipID)))
		buf.WriteString("      </ShipControl>\n")
	}
	portions := s.Portions
	if len(portions) == 0 {
		portions = []ShipNoticePortion{{
			OrderID:    s.OrderID,
			OrderDate:  s.OrderDate,
			PayloadRef: s.PayloadRef,
			Items:      s.Items,
		}}
	}
	for _, port := range portions {
		buf.WriteString("      <ShipNoticePortion>\n")
		writeOrderReference(buf, "        ", port.OrderID, port.OrderDate, port.PayloadRef)
		for _, it := range port.Items {
			buf.WriteString(fmt.Sprintf(`        <ShipNoticeItem lineNumber="%d" quantity="%s">`+"\n",
				it.LineNumber, xmlEscapeAttr(trimDecimalZeroes(FormatE4(it.QuantityE4)))))
			buf.WriteString(fmt.Sprintf("          <UnitOfMeasure>%s</UnitOfMeasure>\n", xmlEscapeText(it.UnitOfMeasure)))
			buf.WriteString("        </ShipNoticeItem>\n")
		}
		buf.WriteString("      </ShipNoticePortion>\n")
	}
	buf.WriteString("    </ShipNoticeRequest>\n")
}

func writeInvoiceDetailRequest(buf *bytes.Buffer, inv *Invoice, lang string) {
	purpose := inv.Purpose
	if purpose == "" {
		purpose = "standard"
	}
	op := inv.Operation
	if op == "" {
		op = "new"
	}
	invAttrs := fmt.Sprintf(`invoiceID="%s" purpose="%s" operation="%s" invoiceDate="%s"`,
		xmlEscapeAttr(inv.InvoiceID), xmlEscapeAttr(purpose), xmlEscapeAttr(op), xmlEscapeAttr(inv.InvoiceDate))
	if inv.IsInformationOnly {
		invAttrs += ` isInformationOnly="yes"`
	}
	buf.WriteString("    <InvoiceDetailRequest>\n")
	buf.WriteString("      <InvoiceDetailRequestHeader " + invAttrs + ">\n")
	if inv.IsHeaderLevel {
		buf.WriteString(`        <InvoiceDetailHeaderIndicator isHeaderInvoice="yes"/>` + "\n")
	} else {
		buf.WriteString("        <InvoiceDetailHeaderIndicator/>\n")
	}
	hasSpecialHandlingInLine := false
	hasDiscountInLine := false
	for _, it := range inv.Items {
		if it.LineSpecialHandlingMinor != 0 {
			hasSpecialHandlingInLine = true
		}
		if it.LineDiscountMinor != 0 {
			hasDiscountInLine = true
		}
	}
	for _, ord := range inv.Orders {
		for _, it := range ord.Items {
			if it.LineSpecialHandlingMinor != 0 {
				hasSpecialHandlingInLine = true
			}
			if it.LineDiscountMinor != 0 {
				hasDiscountInLine = true
			}
		}
	}
	sumHasHand := inv.Summary.HasSpecialHandling || inv.Summary.SpecialHandlingMinor != 0
	sumHasDisc := inv.Summary.HasDiscount || inv.Summary.DiscountMinor != 0
	var lineIndAttrs string
	if inv.IsTaxInLine {
		lineIndAttrs += ` isTaxInLine="yes"`
	}
	if inv.IsSpecialHandlingInLine || (hasSpecialHandlingInLine && !sumHasHand) {
		lineIndAttrs += ` isSpecialHandlingInLine="yes"`
	}
	if inv.IsShippingInLine {
		lineIndAttrs += ` isShippingInLine="yes"`
	}
	if inv.IsDiscountInLine || (hasDiscountInLine && !sumHasDisc) {
		lineIndAttrs += ` isDiscountInLine="yes"`
	}
	buf.WriteString("        <InvoiceDetailLineIndicator" + lineIndAttrs + "/>\n")
	for _, p := range inv.Partners {
		buf.WriteString("        <InvoicePartner>\n")
		writeContact(buf, "          ", p, lang)
		if strings.TrimSpace(p.ID) != "" {
			dom := strings.TrimSpace(p.IDDomain)
			if dom == "" {
				dom = "NetworkId"
			}
			buf.WriteString(fmt.Sprintf(`          <IdReference domain="%s" identifier="%s"/>`+"\n", xmlEscapeAttr(dom), xmlEscapeAttr(strings.TrimSpace(p.ID))))
		}
		buf.WriteString("        </InvoicePartner>\n")
	}
	if inv.PaymentTermDays > 0 {
		buf.WriteString(fmt.Sprintf(`        <PaymentTerm payInNumberOfDays="%d"/>`+"\n", inv.PaymentTermDays))
	}
	if inv.Comments != "" {
		buf.WriteString(fmt.Sprintf(`        <Comments xml:lang="%s">%s</Comments>`+"\n", xmlEscapeAttr(lang), xmlEscapeText(inv.Comments)))
	}
	writeExtrinsics(buf, "        ", inv.Extrinsics)
	buf.WriteString("      </InvoiceDetailRequestHeader>\n")

	sum := inv.Summary
	cur := sum.Currency
	if cur == "" {
		cur = inv.Currency
	}

	if inv.IsHeaderLevel && len(inv.Items) == 0 {
		headerOrders := inv.HeaderOrders
		if len(headerOrders) == 0 {
			hdrSub := sum.ReportedSubtotalMinor
			if hdrSub == 0 {
				hdrSub = sum.ComputedSubtotalMinor
			}
			headerOrders = []InvoiceOrder{{
				OrderID:         inv.OrderID,
				OrderDate:       inv.OrderDate,
				OrderPayloadRef: inv.OrderPayloadRef,
				AgreementID:     inv.AgreementID,
				Items:           []InvoiceItem{{ReportedSubtotalMinor: hdrSub}},
			}}
		}
		for idx, hOrd := range headerOrders {
			buf.WriteString("      <InvoiceDetailHeaderOrder>\n")
			ordAgree := hOrd.AgreementID
			if ordAgree == "" {
				ordAgree = inv.AgreementID
			}
			writeInvoiceDetailOrderInfo(buf, "        ", hOrd.OrderID, hOrd.OrderDate, hOrd.OrderPayloadRef, ordAgree, inv.InvoiceID)
			hdrSub := int64(0)
			for _, it := range hOrd.Items {
				hdrSub += it.ReportedSubtotalMinor
			}
			if hdrSub == 0 && len(headerOrders) == 1 {
				hdrSub = sum.ReportedSubtotalMinor
				if hdrSub == 0 {
					hdrSub = sum.ComputedSubtotalMinor
				}
			}
			buf.WriteString(fmt.Sprintf(`        <InvoiceDetailOrderSummary invoiceLineNumber="%d">`+"\n", idx+1))
			buf.WriteString(fmt.Sprintf(`          <SubtotalAmount><Money currency="%s">%s</Money></SubtotalAmount>`+"\n",
				xmlEscapeAttr(cur), xmlEscapeText(FormatMinor(hdrSub, cur))))
			buf.WriteString("        </InvoiceDetailOrderSummary>\n")
			buf.WriteString("      </InvoiceDetailHeaderOrder>\n")
		}
	} else {
		orders := inv.Orders
		if len(orders) == 0 {
			orders = []InvoiceOrder{{
				OrderID:         inv.OrderID,
				OrderDate:       inv.OrderDate,
				OrderPayloadRef: inv.OrderPayloadRef,
				Items:           inv.Items,
			}}
		}
		for _, ord := range orders {
			buf.WriteString("      <InvoiceDetailOrder>\n")
			ordAgree := ord.AgreementID
			if ordAgree == "" {
				ordAgree = inv.AgreementID
			}
			writeInvoiceDetailOrderInfo(buf, "        ", ord.OrderID, ord.OrderDate, ord.OrderPayloadRef, ordAgree, inv.InvoiceID)
			for _, it := range ord.Items {
				itCur := it.Currency
				if itCur == "" {
					itCur = inv.Currency
				}
				refLN := it.ReferenceLineNumber
				if refLN <= 0 {
					refLN = it.InvoiceLineNumber
				}
				pbqUOM := it.PriceBasisUnitOfMeasure
				if pbqUOM == "" {
					pbqUOM = it.UnitOfMeasure
				}
				if it.IsServiceItem {
					buf.WriteString(fmt.Sprintf(`        <InvoiceDetailServiceItem invoiceLineNumber="%d" quantity="%s">`+"\n",
						it.InvoiceLineNumber, xmlEscapeAttr(trimDecimalZeroes(FormatE4(it.QuantityE4)))))
					buf.WriteString(fmt.Sprintf(`          <InvoiceDetailServiceItemReference lineNumber="%d">`+"\n", refLN))
					if it.SupplierPartID != "" {
						buf.WriteString(fmt.Sprintf("            <ItemID><SupplierPartID>%s</SupplierPartID></ItemID>\n", xmlEscapeText(it.SupplierPartID)))
					}
					if it.Description != "" {
						buf.WriteString(fmt.Sprintf(`            <Description xml:lang="%s">%s</Description>`+"\n", xmlEscapeAttr(lang), xmlEscapeText(it.Description)))
					}
					buf.WriteString("          </InvoiceDetailServiceItemReference>\n")
					buf.WriteString(fmt.Sprintf(`          <SubtotalAmount><Money currency="%s">%s</Money></SubtotalAmount>`+"\n",
						xmlEscapeAttr(itCur), xmlEscapeText(FormatMinor(it.ReportedSubtotalMinor, itCur))))
					if it.UnitOfMeasure != "" || it.UnitPriceE4 != 0 || it.UnitPriceE8 != 0 {
						uom := it.UnitOfMeasure
						if uom == "" {
							uom = "EA"
						}
						if pbqUOM == "" {
							pbqUOM = uom
						}
						buf.WriteString(fmt.Sprintf("          <UnitOfMeasure>%s</UnitOfMeasure>\n", xmlEscapeText(uom)))
						buf.WriteString(fmt.Sprintf(`          <UnitPrice><Money currency="%s">%s</Money></UnitPrice>`+"\n",
							xmlEscapeAttr(itCur), xmlEscapeText(formatUnitPriceMarshal(it.UnitPriceE8, it.UnitPriceE4))))
						writePriceBasisQty(buf, "          ", it.PriceBasisQuantityE4, it.ConversionFactorE4, pbqUOM)
					}
					if it.HasTax || it.TaxMinor != 0 || len(it.TaxDetails) > 0 {
						writeTaxDesc(buf, "          ", itCur, it.TaxMinor, it.TaxDetails, lang, "")
					}
					if it.HasGross {
						buf.WriteString(fmt.Sprintf(`          <GrossAmount><Money currency="%s">%s</Money></GrossAmount>`+"\n",
							xmlEscapeAttr(itCur), xmlEscapeText(FormatMinor(it.ReportedGrossMinor, itCur))))
					}
					if it.LineDiscountMinor != 0 {
						buf.WriteString(fmt.Sprintf(`          <InvoiceDetailDiscount><Money currency="%s">%s</Money></InvoiceDetailDiscount>`+"\n",
							xmlEscapeAttr(itCur), xmlEscapeText(FormatMinor(it.LineDiscountMinor, itCur))))
					}
					if it.TotalChargesMinor != 0 {
						buf.WriteString(fmt.Sprintf(`          <TotalCharges><Money currency="%s">%s</Money></TotalCharges>`+"\n",
							xmlEscapeAttr(itCur), xmlEscapeText(FormatMinor(it.TotalChargesMinor, itCur))))
					}
					if it.TotalAllowancesMinor != 0 {
						buf.WriteString(fmt.Sprintf(`          <TotalAllowances><Money currency="%s">%s</Money></TotalAllowances>`+"\n",
							xmlEscapeAttr(itCur), xmlEscapeText(FormatMinor(it.TotalAllowancesMinor, itCur))))
					}
					writeExtrinsics(buf, "          ", it.Extrinsics)
					buf.WriteString("        </InvoiceDetailServiceItem>\n")
					continue
				}

				itemAttrs := fmt.Sprintf(`invoiceLineNumber="%d" quantity="%s"`,
					it.InvoiceLineNumber, xmlEscapeAttr(trimDecimalZeroes(FormatE4(it.QuantityE4))))
				if it.ItemType != "" {
					itemAttrs += fmt.Sprintf(` itemType="%s"`, xmlEscapeAttr(it.ItemType))
				}
				if it.ParentLineNumber > 0 {
					itemAttrs += fmt.Sprintf(` parentInvoiceLineNumber="%d"`, it.ParentLineNumber)
				}
				buf.WriteString("        <InvoiceDetailItem " + itemAttrs + ">\n")
				buf.WriteString(fmt.Sprintf("          <UnitOfMeasure>%s</UnitOfMeasure>\n", xmlEscapeText(it.UnitOfMeasure)))
				buf.WriteString(fmt.Sprintf(`          <UnitPrice><Money currency="%s">%s</Money></UnitPrice>`+"\n",
					xmlEscapeAttr(itCur), xmlEscapeText(formatUnitPriceMarshal(it.UnitPriceE8, it.UnitPriceE4))))
				writePriceBasisQty(buf, "          ", it.PriceBasisQuantityE4, it.ConversionFactorE4, pbqUOM)
				buf.WriteString(fmt.Sprintf(`          <InvoiceDetailItemReference lineNumber="%d">`+"\n", refLN))
				buf.WriteString(fmt.Sprintf("            <ItemID><SupplierPartID>%s</SupplierPartID></ItemID>\n", xmlEscapeText(it.SupplierPartID)))
				buf.WriteString(fmt.Sprintf(`            <Description xml:lang="%s">%s</Description>`+"\n", xmlEscapeAttr(lang), xmlEscapeText(it.Description)))
				buf.WriteString("          </InvoiceDetailItemReference>\n")
				buf.WriteString(fmt.Sprintf(`          <SubtotalAmount><Money currency="%s">%s</Money></SubtotalAmount>`+"\n",
					xmlEscapeAttr(itCur), xmlEscapeText(FormatMinor(it.ReportedSubtotalMinor, itCur))))
				if it.HasTax || it.TaxMinor != 0 || len(it.TaxDetails) > 0 {
					writeTaxDesc(buf, "          ", itCur, it.TaxMinor, it.TaxDetails, lang, "")
				}
				if it.LineSpecialHandlingMinor != 0 {
					buf.WriteString("          <InvoiceDetailLineSpecialHandling>\n")
					buf.WriteString(fmt.Sprintf(`            <Description xml:lang="%s">Special Handling</Description>`+"\n", xmlEscapeAttr(lang)))
					buf.WriteString(fmt.Sprintf(`            <Money currency="%s">%s</Money>`+"\n",
						xmlEscapeAttr(itCur), xmlEscapeText(FormatMinor(it.LineSpecialHandlingMinor, itCur))))
					buf.WriteString("          </InvoiceDetailLineSpecialHandling>\n")
				}
				if it.LineShippingMinor != 0 {
					buf.WriteString("          <InvoiceDetailLineShipping>\n")
					buf.WriteString("            <InvoiceDetailShipping>\n")
					buf.WriteString(fmt.Sprintf(`              <Contact role="shipFrom"><Name xml:lang="%s">Ship From</Name></Contact>`+"\n", xmlEscapeAttr(lang)))
					buf.WriteString(fmt.Sprintf(`              <Contact role="shipTo"><Name xml:lang="%s">Ship To</Name></Contact>`+"\n", xmlEscapeAttr(lang)))
					buf.WriteString("            </InvoiceDetailShipping>\n")
					buf.WriteString(fmt.Sprintf(`            <Money currency="%s">%s</Money>`+"\n",
						xmlEscapeAttr(itCur), xmlEscapeText(FormatMinor(it.LineShippingMinor, itCur))))
					buf.WriteString("          </InvoiceDetailLineShipping>\n")
				}
				if it.HasGross {
					buf.WriteString(fmt.Sprintf(`          <GrossAmount><Money currency="%s">%s</Money></GrossAmount>`+"\n",
						xmlEscapeAttr(itCur), xmlEscapeText(FormatMinor(it.ReportedGrossMinor, itCur))))
				}
				if it.LineDiscountMinor != 0 {
					buf.WriteString(fmt.Sprintf(`          <InvoiceDetailDiscount><Money currency="%s">%s</Money></InvoiceDetailDiscount>`+"\n",
						xmlEscapeAttr(itCur), xmlEscapeText(FormatMinor(it.LineDiscountMinor, itCur))))
				}
				if it.HasNet {
					buf.WriteString(fmt.Sprintf(`          <NetAmount><Money currency="%s">%s</Money></NetAmount>`+"\n",
						xmlEscapeAttr(itCur), xmlEscapeText(FormatMinor(it.ReportedNetMinor, itCur))))
				}
				writeExtrinsics(buf, "          ", it.Extrinsics)
				buf.WriteString("        </InvoiceDetailItem>\n")
			}
			buf.WriteString("      </InvoiceDetailOrder>\n")
		}
	}
	buf.WriteString("      <InvoiceDetailSummary>\n")
	buf.WriteString(fmt.Sprintf(`        <SubtotalAmount><Money currency="%s">%s</Money></SubtotalAmount>`+"\n",
		xmlEscapeAttr(cur), xmlEscapeText(FormatMinor(sum.ReportedSubtotalMinor, cur))))
	writeTaxDesc(buf, "        ", cur, sum.TaxMinor, sum.TaxDetails, lang, inv.TaxDescription)
	if sum.SpecialHandlingMinor != 0 {
		buf.WriteString(fmt.Sprintf(`        <SpecialHandlingAmount><Money currency="%s">%s</Money></SpecialHandlingAmount>`+"\n",
			xmlEscapeAttr(cur), xmlEscapeText(FormatMinor(sum.SpecialHandlingMinor, cur))))
	}
	if sum.ShippingMinor != 0 {
		buf.WriteString(fmt.Sprintf(`        <ShippingAmount><Money currency="%s">%s</Money></ShippingAmount>`+"\n",
			xmlEscapeAttr(cur), xmlEscapeText(FormatMinor(sum.ShippingMinor, cur))))
	}
	if sum.HasGross {
		buf.WriteString(fmt.Sprintf(`        <GrossAmount><Money currency="%s">%s</Money></GrossAmount>`+"\n",
			xmlEscapeAttr(cur), xmlEscapeText(FormatMinor(sum.ReportedGrossMinor, cur))))
	}
	if sum.DiscountMinor != 0 {
		buf.WriteString(fmt.Sprintf(`        <InvoiceDetailDiscount><Money currency="%s">%s</Money></InvoiceDetailDiscount>`+"\n",
			xmlEscapeAttr(cur), xmlEscapeText(FormatMinor(sum.DiscountMinor, cur))))
	}
	if sum.TotalChargesMinor != 0 {
		buf.WriteString(fmt.Sprintf(`        <TotalCharges><Money currency="%s">%s</Money></TotalCharges>`+"\n",
			xmlEscapeAttr(cur), xmlEscapeText(FormatMinor(sum.TotalChargesMinor, cur))))
	}
	if sum.TotalAllowancesMinor != 0 {
		buf.WriteString(fmt.Sprintf(`        <TotalAllowances><Money currency="%s">%s</Money></TotalAllowances>`+"\n",
			xmlEscapeAttr(cur), xmlEscapeText(FormatMinor(sum.TotalAllowancesMinor, cur))))
	}
	netOut := sum.ComputedNetMinor
	if sum.HasNet {
		netOut = sum.ReportedNetMinor
	}
	buf.WriteString(fmt.Sprintf(`        <NetAmount><Money currency="%s">%s</Money></NetAmount>`+"\n",
		xmlEscapeAttr(cur), xmlEscapeText(FormatMinor(netOut, cur))))
	if sum.DepositMinor != 0 {
		buf.WriteString(fmt.Sprintf(`        <DepositAmount><Money currency="%s">%s</Money></DepositAmount>`+"\n",
			xmlEscapeAttr(cur), xmlEscapeText(FormatMinor(sum.DepositMinor, cur))))
	}
	if sum.HasDue {
		buf.WriteString(fmt.Sprintf(`        <DueAmount><Money currency="%s">%s</Money></DueAmount>`+"\n",
			xmlEscapeAttr(cur), xmlEscapeText(FormatMinor(sum.ReportedDueMinor, cur))))
	}
	buf.WriteString("      </InvoiceDetailSummary>\n")
	buf.WriteString("    </InvoiceDetailRequest>\n")
}

func formatUnitPriceMarshal(priceE8, priceE4 int64) string {
	if priceE8 != 0 {
		return trimPriceMin2(FormatE8OrE4(priceE8))
	}
	return trimPriceMin2(FormatE4(priceE4))
}

func writePriceBasisQty(buf *bytes.Buffer, indent string, basisQtyE4, convFactorE4 int64, uom string) {
	if basisQtyE4 <= 0 && convFactorE4 <= 0 {
		return
	}
	q := basisQtyE4
	if q <= 0 {
		q = 10000
	}
	c := convFactorE4
	if c <= 0 {
		c = 10000
	}
	unit := strings.TrimSpace(uom)
	if unit == "" {
		unit = "EA"
	}
	buf.WriteString(fmt.Sprintf(`%s<PriceBasisQuantity quantity="%s" conversionFactor="%s"><UnitOfMeasure>%s</UnitOfMeasure></PriceBasisQuantity>`+"\n",
		indent, xmlEscapeAttr(trimDecimalZeroes(FormatE4(q))), xmlEscapeAttr(trimDecimalZeroes(FormatE4(c))), xmlEscapeText(unit)))
}

func writeTaxDesc(buf *bytes.Buffer, indent, currency string, taxMinor int64, details []TaxDetail, lang, desc string) {
	if desc == "" {
		desc = "Tax"
	}
	buf.WriteString(indent + "<Tax>\n")
	buf.WriteString(fmt.Sprintf(`%s  <Money currency="%s">%s</Money>`+"\n",
		indent, xmlEscapeAttr(currency), xmlEscapeText(FormatMinor(taxMinor, currency))))
	buf.WriteString(fmt.Sprintf(`%s  <Description xml:lang="%s">%s</Description>`+"\n", indent, xmlEscapeAttr(lang), xmlEscapeText(desc)))
	for _, td := range details {
		cur := td.Currency
		if cur == "" {
			cur = currency
		}
		attrs := ""
		if td.Category != "" {
			attrs += fmt.Sprintf(` category="%s"`, xmlEscapeAttr(td.Category))
		}
		if td.Purpose != "" {
			attrs += fmt.Sprintf(` purpose="%s"`, xmlEscapeAttr(td.Purpose))
		}
		if td.PercentageRateE4 != 0 {
			attrs += fmt.Sprintf(` percentageRate="%s"`, xmlEscapeAttr(trimPriceMin2(FormatE4(td.PercentageRateE4))))
		}
		if td.IsIncludedInPrice {
			attrs += ` isIncludedInPrice="yes"`
		}
		buf.WriteString(indent + "  <TaxDetail" + attrs + ">\n")
		if td.TaxableMinor != 0 {
			buf.WriteString(fmt.Sprintf(`%s    <TaxableAmount><Money currency="%s">%s</Money></TaxableAmount>`+"\n",
				indent, xmlEscapeAttr(cur), xmlEscapeText(FormatMinor(td.TaxableMinor, cur))))
		}
		buf.WriteString(fmt.Sprintf(`%s    <TaxAmount><Money currency="%s">%s</Money></TaxAmount>`+"\n",
			indent, xmlEscapeAttr(cur), xmlEscapeText(FormatMinor(td.TaxAmountMinor, cur))))
		if td.Description != "" {
			buf.WriteString(fmt.Sprintf(`%s    <Description xml:lang="%s">%s</Description>`+"\n",
				indent, xmlEscapeAttr(lang), xmlEscapeText(td.Description)))
		}
		buf.WriteString(indent + "  </TaxDetail>\n")
	}
	buf.WriteString(indent + "</Tax>\n")
}

func writeInvoiceDetailOrderInfo(buf *bytes.Buffer, indent, orderID, orderDate, payloadRef, agreementID, invoiceID string) {
	buf.WriteString(indent + "<InvoiceDetailOrderInfo>\n")
	inner := indent + "  "
	switch {
	case orderID != "" && payloadRef != "":
		writeOrderReference(buf, inner, orderID, orderDate, payloadRef)
		if agreementID != "" {
			buf.WriteString(fmt.Sprintf(`%s<MasterAgreementIDInfo agreementID="%s"/>`+"\n", inner, xmlEscapeAttr(agreementID)))
		}
	case orderID != "":
		if agreementID != "" {
			buf.WriteString(fmt.Sprintf(`%s<MasterAgreementIDInfo agreementID="%s"/>`+"\n", inner, xmlEscapeAttr(agreementID)))
		}
		attrs := fmt.Sprintf(`orderID="%s"`, xmlEscapeAttr(orderID))
		if orderDate != "" {
			attrs += fmt.Sprintf(` orderDate="%s"`, xmlEscapeAttr(orderDate))
		}
		buf.WriteString(inner + "<OrderIDInfo " + attrs + "/>\n")
	case agreementID != "":
		buf.WriteString(fmt.Sprintf(`%s<MasterAgreementIDInfo agreementID="%s"/>`+"\n", inner, xmlEscapeAttr(agreementID)))
	default:
		refID := strings.TrimSpace(invoiceID)
		if refID == "" {
			refID = "NON-PO"
		}
		buf.WriteString(fmt.Sprintf(`%s<SupplierOrderInfo orderID="%s"/>`+"\n", inner, xmlEscapeAttr(refID)))
	}
	buf.WriteString(indent + "</InvoiceDetailOrderInfo>\n")
}

func writeOrderReference(buf *bytes.Buffer, indent, orderID, orderDate, payloadRef string) {
	attrs := fmt.Sprintf(`orderID="%s"`, xmlEscapeAttr(orderID))
	if orderDate != "" {
		attrs += fmt.Sprintf(` orderDate="%s"`, xmlEscapeAttr(orderDate))
	}
	buf.WriteString(indent + "<OrderReference " + attrs + ">\n")
	buf.WriteString(fmt.Sprintf(`%s  <DocumentReference payloadID="%s"/>`+"\n", indent, xmlEscapeAttr(payloadRef)))
	buf.WriteString(indent + "</OrderReference>\n")
}

func writeContact(buf *bytes.Buffer, indent string, c Contact, lang string) {
	if strings.TrimSpace(c.Role) != "" {
		buf.WriteString(fmt.Sprintf(`%s<Contact role="%s">`+"\n", indent, xmlEscapeAttr(strings.TrimSpace(c.Role))))
	} else {
		buf.WriteString(indent + "<Contact>\n")
	}
	buf.WriteString(fmt.Sprintf(`%s  <Name xml:lang="%s">%s</Name>`+"\n", indent, xmlEscapeAttr(lang), xmlEscapeText(c.Name)))
	if c.Address != nil {
		writePostalAddress(buf, indent+"  ", c.Address, lang)
	}
	if c.Email != "" {
		buf.WriteString(fmt.Sprintf("%s  <Email>%s</Email>\n", indent, xmlEscapeText(c.Email)))
	}
	if strings.TrimSpace(c.Phone) != "" {
		writePhone(buf, indent+"  ", c.Phone)
	}
	buf.WriteString(indent + "</Contact>\n")
}

func writeAddress(buf *bytes.Buffer, indent string, a *Address, lang string) {
	if a.AddressID != "" {
		buf.WriteString(fmt.Sprintf(`%s<Address addressID="%s">`+"\n", indent, xmlEscapeAttr(a.AddressID)))
	} else {
		buf.WriteString(indent + "<Address>\n")
	}
	buf.WriteString(fmt.Sprintf(`%s  <Name xml:lang="%s">%s</Name>`+"\n", indent, xmlEscapeAttr(lang), xmlEscapeText(a.Name)))
	writePostalAddress(buf, indent+"  ", a, lang)
	if a.Email != "" {
		buf.WriteString(fmt.Sprintf("%s  <Email>%s</Email>\n", indent, xmlEscapeText(a.Email)))
	}
	if strings.TrimSpace(a.Phone) != "" {
		writePhone(buf, indent+"  ", a.Phone)
	}
	buf.WriteString(indent + "</Address>\n")
}

func writePhone(buf *bytes.Buffer, indent, phone string) {
	raw := strings.TrimSpace(phone)
	if raw == "" {
		return
	}
	var cc, area, num string
	if strings.HasPrefix(raw, "+") {
		parts := strings.SplitN(strings.TrimPrefix(raw, "+"), "-", 3)
		switch len(parts) {
		case 3:
			cc, area, num = parts[0], parts[1], parts[2]
		case 2:
			cc, num = parts[0], parts[1]
		default:
			num = parts[0]
		}
	} else {
		parts := strings.SplitN(raw, "-", 2)
		if len(parts) == 2 && len(parts[0]) == 3 {
			area, num = parts[0], parts[1]
		} else {
			num = raw
		}
	}
	iso := ""
	if cc == "1" {
		iso = "US"
	}
	buf.WriteString(indent + "<Phone><TelephoneNumber>\n")
	if iso != "" {
		buf.WriteString(fmt.Sprintf(`%s  <CountryCode isoCountryCode="%s">%s</CountryCode>`+"\n", indent, xmlEscapeAttr(iso), xmlEscapeText(cc)))
	} else {
		buf.WriteString(fmt.Sprintf(`%s  <CountryCode isoCountryCode="US">%s</CountryCode>`+"\n", indent, xmlEscapeText(cc)))
	}
	buf.WriteString(fmt.Sprintf("%s  <AreaOrCityCode>%s</AreaOrCityCode>\n", indent, xmlEscapeText(area)))
	buf.WriteString(fmt.Sprintf("%s  <Number>%s</Number>\n", indent, xmlEscapeText(num)))
	buf.WriteString(indent + "</TelephoneNumber></Phone>\n")
}

func writePostalAddress(buf *bytes.Buffer, indent string, a *Address, lang string) {
	if len(a.DeliverTo) == 0 && len(a.Street) == 0 && a.City == "" && a.State == "" && a.Postal == "" && a.Country == "" {
		return
	}
	buf.WriteString(indent + "<PostalAddress>\n")
	for _, d := range a.DeliverTo {
		buf.WriteString(fmt.Sprintf("%s  <DeliverTo>%s</DeliverTo>\n", indent, xmlEscapeText(d)))
	}
	if len(a.Street) == 0 && (a.City != "" || a.Country != "") {
		buf.WriteString(fmt.Sprintf("%s  <Street>N/A</Street>\n", indent))
	}
	for _, st := range a.Street {
		buf.WriteString(fmt.Sprintf("%s  <Street>%s</Street>\n", indent, xmlEscapeText(st)))
	}
	if a.City != "" {
		buf.WriteString(fmt.Sprintf("%s  <City>%s</City>\n", indent, xmlEscapeText(a.City)))
	} else {
		buf.WriteString(fmt.Sprintf("%s  <City>N/A</City>\n", indent))
	}
	if a.State != "" {
		buf.WriteString(fmt.Sprintf("%s  <State>%s</State>\n", indent, xmlEscapeText(a.State)))
	}
	if a.Postal != "" {
		buf.WriteString(fmt.Sprintf("%s  <PostalCode>%s</PostalCode>\n", indent, xmlEscapeText(a.Postal)))
	}
	if a.Country != "" {
		c := strings.TrimSpace(a.Country)
		if len(c) == 2 && c[0] >= 'A' && c[0] <= 'Z' && c[1] >= 'A' && c[1] <= 'Z' {
			buf.WriteString(fmt.Sprintf(`%s  <Country isoCountryCode="%s">%s</Country>`+"\n",
				indent, xmlEscapeAttr(c), xmlEscapeText(c)))
		} else {
			buf.WriteString(fmt.Sprintf(`%s  <Country isoCountryCode="US">%s</Country>`+"\n", indent, xmlEscapeText(c)))
		}
	} else {
		buf.WriteString(fmt.Sprintf(`%s  <Country isoCountryCode="US">US</Country>`+"\n", indent))
	}
	buf.WriteString(indent + "</PostalAddress>\n")
}

func writeExtrinsics(buf *bytes.Buffer, indent string, m map[string]string) {
	if len(m) == 0 {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		buf.WriteString(fmt.Sprintf(`%s<Extrinsic name="%s">%s</Extrinsic>`+"\n",
			indent, xmlEscapeAttr(k), xmlEscapeText(m[k])))
	}
}

func xmlEscapeAttr(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func xmlEscapeText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func trimDecimalZeroes(s string) string {
	if !strings.Contains(s, ".") {
		return s
	}
	s = strings.TrimRight(s, "0")
	s = strings.TrimRight(s, ".")
	return s
}

func trimPriceMin2(s string) string {
	dot := strings.IndexByte(s, '.')
	if dot < 0 {
		return s + ".00"
	}
	intPart := s[:dot]
	frac := strings.TrimRight(s[dot+1:], "0")
	for len(frac) < 2 {
		frac += "0"
	}
	return intPart + "." + frac
}

// ParseLineNumber parses positive 1-based line numbers safely.
func ParseLineNumber(s string, fallback int) int {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}
