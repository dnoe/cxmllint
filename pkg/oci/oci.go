package oci

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/dnoe/cxmllint/pkg/cxml"
)

// SetupRequest captures normalized SAP OCI 4.0 / 5.0 inbound PunchOut query/form parameters.
type SetupRequest struct {
	HookURL        string            `json:"hook_url"`
	OCIVersion     string            `json:"oci_version"`
	Username       string            `json:"username,omitempty"`
	Password       string            `json:"password,omitempty"`
	Function       string            `json:"function,omitempty"`
	BuyerWorkspace string            `json:"buyer_workspace,omitempty"`
	SearchString   string            `json:"search_string,omitempty"`
	Target         string            `json:"target,omitempty"`
	Extras         map[string]string `json:"extras,omitempty"`
}

// CartItem represents one line item returned to SAP via OCI HTML Form POST.
type CartItem struct {
	LineNumber   int    `json:"line_number"`
	Description  string `json:"description"`
	LongText     string `json:"long_text,omitempty"`
	QuantityE4   int64  `json:"quantity_e4"`
	Quantity     string `json:"quantity"`
	UnitPriceE8  int64  `json:"-"`
	UnitPriceE4  int64  `json:"unit_price_e4"`
	UnitPrice    string `json:"unit_price"`
	PriceUnit    int    `json:"price_unit,omitempty"`
	Currency     string `json:"currency"`
	Unit         string `json:"unit"`
	VendorMat    string `json:"vendormat"`
	MatGroup     string `json:"matgroup,omitempty"`
	ExtProductID string `json:"ext_product_id,omitempty"`
	LeadTimeDays int    `json:"lead_time_days,omitempty"`
}

// ParseSetupParams parses SAP OCI 4.0/5.0 setup parameters case-insensitively on standard SAP keys.
func ParseSetupParams(values url.Values) (*SetupRequest, error) {
	get := func(keys ...string) string {
		for _, want := range keys {
			if v := strings.TrimSpace(values.Get(want)); v != "" {
				return v
			}
			for k, vals := range values {
				if strings.EqualFold(strings.TrimSpace(k), want) && len(vals) > 0 {
					if v := strings.TrimSpace(vals[0]); v != "" {
						return v
					}
				}
			}
		}
		return ""
	}

	hookRaw := get("HOOK_URL")
	if hookRaw == "" {
		return nil, fmt.Errorf("missing required SAP OCI HOOK_URL parameter")
	}
	u, err := url.Parse(hookRaw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("invalid SAP OCI HOOK_URL %q", hookRaw)
	}

	ver := get("OCI_VERSION")
	if ver == "" {
		ver = "5.0"
	}

	known := map[string]bool{
		"HOOK_URL": true, "OCI_VERSION": true, "USERNAME": true, "PASSWORD": true,
		"FUNCTION": true, "BUYER_WORKSPACE": true, "SEARCHSTRING": true, "TARGET": true,
	}
	var extras map[string]string
	for k, vals := range values {
		upper := strings.ToUpper(strings.TrimSpace(k))
		if known[upper] || len(vals) == 0 {
			continue
		}
		if extras == nil {
			extras = make(map[string]string)
		}
		extras[k] = strings.TrimSpace(vals[0])
	}

	return &SetupRequest{
		HookURL:        u.String(),
		OCIVersion:     ver,
		Username:       get("USERNAME"),
		Password:       get("PASSWORD"),
		Function:       get("FUNCTION"),
		BuyerWorkspace: get("BUYER_WORKSPACE"),
		SearchString:   get("SEARCHSTRING"),
		Target:         get("TARGET"),
		Extras:         extras,
	}, nil
}

// MarshalCartForm builds SAP OCI NEW_ITEM-*[n] fields and an auto-submitting HTML POST form.
// In OCI 4.0 (or versions starting with "4"), NEW_ITEM-DESCRIPTION[n] is capped at 40 chars
// with overflow written to NEW_ITEM-LONGTEXT_<n>:132[] and WARN_OCI_DESC_TRUNCATED_40 emitted.
func MarshalCartForm(hookURL string, items []CartItem, version string) (string, map[string]string, []cxml.Diagnostic, error) {
	u, err := url.Parse(strings.TrimSpace(hookURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", nil, nil, fmt.Errorf("invalid SAP OCI HOOK_URL %q", hookURL)
	}
	if len(items) == 0 {
		return "", nil, nil, fmt.Errorf("SAP OCI cart requires at least 1 item")
	}

	ver := strings.TrimSpace(version)
	isOCI4 := strings.HasPrefix(ver, "4")
	descLimit := 255
	if isOCI4 {
		descLimit = 40
	}

	fields := make(map[string]string)
	var diags []cxml.Diagnostic
	var keysOrder []string
	addField := func(k, v string) {
		if _, exists := fields[k]; !exists {
			keysOrder = append(keysOrder, k)
		}
		fields[k] = v
	}

	for idx, it := range items {
		n := idx + 1
		desc := strings.TrimSpace(it.Description)
		longText := strings.TrimSpace(it.LongText)
		runes := []rune(desc)
		if len(runes) > descLimit {
			if longText == "" {
				longText = desc
			} else if !strings.Contains(longText, desc) {
				longText = desc + "\n" + longText
			}
			desc = string(runes[:descLimit])
			if isOCI4 {
				diags = append(diags, cxml.Diagnostic{
					Severity: "warning",
					Code:     "WARN_OCI_DESC_TRUNCATED_40",
					Line:     n,
					Field:    fmt.Sprintf("NEW_ITEM-DESCRIPTION[%d]", n),
					Message:  fmt.Sprintf("Item %d description exceeds 40 characters for SAP OCI 4.0; truncated and preserved in NEW_ITEM-LONGTEXT_%d:132[].", n, n),
				})
			} else {
				diags = append(diags, cxml.Diagnostic{
					Severity: "warning",
					Code:     "WARN_OCI_DESC_TRUNCATED_255",
					Line:     n,
					Field:    fmt.Sprintf("NEW_ITEM-DESCRIPTION[%d]", n),
					Message:  fmt.Sprintf("Item %d description exceeds 255 characters for SAP OCI 5.0; truncated and preserved in NEW_ITEM-LONGTEXT_%d:132[].", n, n),
				})
			}
		}

		cur := strings.ToUpper(strings.TrimSpace(it.Currency))
		if cur == "" {
			cur = "USD"
		}
		unit := strings.TrimSpace(it.Unit)
		if unit == "" {
			unit = "EA"
		}
		priceUnit := it.PriceUnit
		if priceUnit <= 0 {
			priceUnit = 1
		}

		addField(fmt.Sprintf("NEW_ITEM-DESCRIPTION[%d]", n), desc)
		addField(fmt.Sprintf("NEW_ITEM-QUANTITY[%d]", n), trimZeroes(cxml.FormatE4(it.QuantityE4)))
		addField(fmt.Sprintf("NEW_ITEM-UNIT[%d]", n), unit)
		priceStr := cxml.FormatE4(it.UnitPriceE4)
		if it.UnitPriceE8 != 0 {
			priceStr = cxml.FormatE8OrE4(it.UnitPriceE8)
		}
		addField(fmt.Sprintf("NEW_ITEM-PRICE[%d]", n), trimPriceMin2(priceStr))
		addField(fmt.Sprintf("NEW_ITEM-PRICEUNIT[%d]", n), strconv.Itoa(priceUnit))
		addField(fmt.Sprintf("NEW_ITEM-CURRENCY[%d]", n), cur)
		if it.VendorMat != "" {
			addField(fmt.Sprintf("NEW_ITEM-VENDORMAT[%d]", n), it.VendorMat)
		}
		if it.MatGroup != "" {
			addField(fmt.Sprintf("NEW_ITEM-MATGROUP[%d]", n), it.MatGroup)
		}
		if it.ExtProductID != "" {
			addField(fmt.Sprintf("NEW_ITEM-EXT_PRODUCT_ID[%d]", n), it.ExtProductID)
		}
		if it.LeadTimeDays > 0 {
			addField(fmt.Sprintf("NEW_ITEM-LEADTIME[%d]", n), strconv.Itoa(it.LeadTimeDays))
		}
		if longText != "" {
			addField(fmt.Sprintf("NEW_ITEM-LONGTEXT_%d:132[]", n), longText)
		}
	}

	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Returning SAP OCI Cart</title></head><body>\n")
	b.WriteString(fmt.Sprintf(`<form id="oci_cart_form" method="POST" action="%s">`+"\n", html.EscapeString(u.String())))
	for _, k := range keysOrder {
		b.WriteString(fmt.Sprintf(`  <input type="hidden" name="%s" value="%s"/>`+"\n", html.EscapeString(k), html.EscapeString(fields[k])))
	}
	b.WriteString(`  <noscript><button type="submit">Return Cart to SAP</button></noscript>` + "\n")
	b.WriteString("</form>\n")
	b.WriteString("<script>document.getElementById('oci_cart_form').submit();</script>\n")
	b.WriteString("</body></html>")
	return b.String(), fields, diags, nil
}

var (
	ociFieldRe    = regexp.MustCompile(`^NEW_ITEM-([A-Z0-9_]+)\[([0-9]+)\]$`)
	ociLongTextRe = regexp.MustCompile(`^NEW_ITEM-LONGTEXT_([0-9]+):132\[\]$`)
)

// ParseCartForm parses SAP OCI NEW_ITEM-*[n] POST form values back into CartItem slices.
func ParseCartForm(values url.Values) ([]CartItem, error) {
	byIdx := make(map[int]map[string]string)
	for k, vals := range values {
		if len(vals) == 0 {
			continue
		}
		upperKey := strings.ToUpper(strings.TrimSpace(k))
		if m := ociLongTextRe.FindStringSubmatch(upperKey); m != nil {
			idx, _ := strconv.Atoi(m[1])
			if idx > 0 {
				if byIdx[idx] == nil {
					byIdx[idx] = make(map[string]string)
				}
				var parts []string
				for _, v := range vals {
					if t := strings.TrimSpace(v); t != "" {
						parts = append(parts, t)
					}
				}
				if len(parts) > 0 {
					byIdx[idx]["LONGTEXT"] = strings.Join(parts, "\n")
				}
			}
			continue
		}
		val := strings.TrimSpace(vals[0])
		if m := ociFieldRe.FindStringSubmatch(upperKey); m != nil {
			idx, _ := strconv.Atoi(m[2])
			if idx > 0 {
				if byIdx[idx] == nil {
					byIdx[idx] = make(map[string]string)
				}
				byIdx[idx][m[1]] = val
			}
		}
	}
	if len(byIdx) == 0 {
		return nil, fmt.Errorf("no NEW_ITEM-*[n] SAP OCI fields found")
	}

	indices := make([]int, 0, len(byIdx))
	for idx := range byIdx {
		indices = append(indices, idx)
	}
	slices.Sort(indices)

	items := make([]CartItem, 0, len(indices))
	for _, idx := range indices {
		f := byIdx[idx]
		qtyE4, err := cxml.ParseDecimalE4(f["QUANTITY"])
		if err != nil {
			return nil, fmt.Errorf("NEW_ITEM-QUANTITY[%d]: %w", idx, err)
		}
		priceE4, err := cxml.ParseDecimalE4(f["PRICE"])
		if err != nil {
			return nil, fmt.Errorf("NEW_ITEM-PRICE[%d]: %w", idx, err)
		}
		pu := 1
		if rawPU := f["PRICEUNIT"]; rawPU != "" {
			if parsed, pErr := strconv.Atoi(rawPU); pErr == nil && parsed > 0 {
				pu = parsed
			}
		}
		lt, _ := strconv.Atoi(f["LEADTIME"])
		items = append(items, CartItem{
			LineNumber:   idx,
			Description:  f["DESCRIPTION"],
			LongText:     f["LONGTEXT"],
			QuantityE4:   qtyE4,
			Quantity:     cxml.FormatE4(qtyE4),
			UnitPriceE4:  priceE4,
			UnitPrice:    cxml.FormatE4(priceE4),
			PriceUnit:    pu,
			Currency:     strings.ToUpper(f["CURRENCY"]),
			Unit:         f["UNIT"],
			VendorMat:    f["VENDORMAT"],
			MatGroup:     f["MATGROUP"],
			ExtProductID: f["EXT_PRODUCT_ID"],
			LeadTimeDays: lt,
		})
	}
	return items, nil
}

func trimZeroes(s string) string {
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
