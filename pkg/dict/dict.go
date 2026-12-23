package dict

import (
	"slices"
	"strings"
)

// Entry represents a procurement dictionary match returned by Explain / lookups.
type Entry struct {
	Kind        string `json:"kind"`
	Code        string `json:"code"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Standard    string `json:"standard,omitempty"`
}

var statusCodes = map[string]Entry{
	"200": {Kind: "status_code", Code: "200", Name: "OK", Description: "cXML document accepted and processed synchronously.", Standard: "cXML 1.2"},
	"201": {Kind: "status_code", Code: "201", Name: "Accepted", Description: "cXML document accepted for asynchronous downstream processing.", Standard: "cXML 1.2"},
	"204": {Kind: "status_code", Code: "204", Name: "No Content", Description: "Acknowledged with no body payload required.", Standard: "cXML 1.2"},
	"280": {Kind: "status_code", Code: "280", Name: "Temporary Failure", Description: "Transient processing error; buyer network should retry later.", Standard: "cXML 1.2"},
	"281": {Kind: "status_code", Code: "281", Name: "Temporarily Unavailable", Description: "Receiver temporarily unavailable for queued/async delivery; retry later.", Standard: "cXML 1.2"},
	"400": {Kind: "status_code", Code: "400", Name: "Bad Request", Description: "Malformed XML, DTD violation, or missing required cXML elements.", Standard: "cXML 1.2"},
	"401": {Kind: "status_code", Code: "401", Name: "Unauthorized", Description: "Invalid Header/Sender/Credential Identity or SharedSecret.", Standard: "cXML 1.2"},
	"402": {Kind: "status_code", Code: "402", Name: "Payment Required", Description: "Account quota, billing, or payment check prevented processing.", Standard: "cXML 1.2"},
	"403": {Kind: "status_code", Code: "403", Name: "Forbidden", Description: "Sender is authenticated but not permitted for target partner or operation.", Standard: "cXML 1.2"},
	"404": {Kind: "status_code", Code: "404", Name: "Not Found", Description: "Referenced OrderID, PayloadID, or PunchOut session not found.", Standard: "cXML 1.2"},
	"406": {Kind: "status_code", Code: "406", Name: "Not Acceptable", Description: "Business rule, 3-way match math, UOM, or profile pre-flight check failed (Coupa/Ariba rejection).", Standard: "cXML 1.2"},
	"409": {Kind: "status_code", Code: "409", Name: "Conflict", Description: "Duplicate InvoiceID or conflicting document state.", Standard: "cXML 1.2"},
	"412": {Kind: "status_code", Code: "412", Name: "Precondition Failed", Description: "Document cannot transition in current PO/shipment lifecycle state.", Standard: "cXML 1.2"},
	"413": {Kind: "status_code", Code: "413", Name: "Payload Too Large", Description: "cXML request payload exceeds receiver size limit.", Standard: "cXML 1.2"},
	"415": {Kind: "status_code", Code: "415", Name: "Unsupported Media Type", Description: "Unsupported Content-Type or encoding on cXML request.", Standard: "cXML 1.2"},
	"417": {Kind: "status_code", Code: "417", Name: "Expectation Failed", Description: "Requested cXML DTD version or capability unsupported.", Standard: "cXML 1.2"},
	"450": {Kind: "status_code", Code: "450", Name: "Not Implemented", Description: "Receiver does not implement this cXML Request type.", Standard: "cXML 1.2"},
	"451": {Kind: "status_code", Code: "451", Name: "Service Unavailable", Description: "Receiver temporarily unable to handle this Request type.", Standard: "cXML 1.2"},
	"475": {Kind: "status_code", Code: "475", Name: "Signature Required", Description: "Digital signature required on cXML document.", Standard: "cXML 1.2"},
	"476": {Kind: "status_code", Code: "476", Name: "Signature Verification Failed", Description: "Digital signature verification failed on signed cXML document.", Standard: "cXML 1.2"},
	"477": {Kind: "status_code", Code: "477", Name: "Signature Unacceptable", Description: "Digital signature or signer certificate is untrusted, expired, or unacceptable.", Standard: "cXML 1.2"},
	"500": {Kind: "status_code", Code: "500", Name: "Internal Server Error", Description: "Receiver encountered an unexpected server fault.", Standard: "cXML 1.2"},
	"550": {Kind: "status_code", Code: "550", Name: "Unable to reach cXML server", Description: "Transient network or routing failure reaching the target cXML server; retry later.", Standard: "cXML 1.2"},
	"551": {Kind: "status_code", Code: "551", Name: "Unable to reach downstream server", Description: "Transient network failure reaching downstream ERP or buyer endpoint; retry later.", Standard: "cXML 1.2"},
	"560": {Kind: "status_code", Code: "560", Name: "Temporary Downstream Failure", Description: "Downstream ERP temporarily unavailable; retry safe.", Standard: "cXML 1.2"},
}

var uomCodes = map[string]Entry{
	"EA":  {Kind: "uom", Code: "EA", Name: "Each", Description: "Individual unit / piece (UN/CEFACT C62, ANSI X12 EA).", Standard: "UN/CEFACT / ANSI"},
	"C62": {Kind: "uom", Code: "C62", Name: "Unit / Piece", Description: "Dimensionless unit/piece (preferred UN/CEFACT Rec 20 code in SAP Ariba).", Standard: "UN/CEFACT"},
	"PC":  {Kind: "uom", Code: "PC", Name: "Piece", Description: "Piece (common in Coupa & ANSI X12; maps to C62).", Standard: "ANSI / Coupa"},
	"PCE": {Kind: "uom", Code: "PCE", Name: "Piece", Description: "Piece (SAP/UN/CEFACT alias).", Standard: "UN/CEFACT"},
	"BX":  {Kind: "uom", Code: "BX", Name: "Box", Description: "Box packaging unit.", Standard: "UN/CEFACT / ANSI"},
	"CA":  {Kind: "uom", Code: "CA", Name: "Case", Description: "Case (ANSI X12 / Coupa; UN/CEFACT CS).", Standard: "ANSI"},
	"CS":  {Kind: "uom", Code: "CS", Name: "Case", Description: "Case (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"CT":  {Kind: "uom", Code: "CT", Name: "Carton", Description: "Carton.", Standard: "UN/CEFACT"},
	"PK":  {Kind: "uom", Code: "PK", Name: "Pack", Description: "Pack / package.", Standard: "UN/CEFACT / ANSI"},
	"PA":  {Kind: "uom", Code: "PA", Name: "Packet / Pair", Description: "Packet (UN/CEFACT) or Pair (SAP OCI legacy).", Standard: "UN/CEFACT"},
	"PR":  {Kind: "uom", Code: "PR", Name: "Pair", Description: "Pair of items.", Standard: "UN/CEFACT / ANSI"},
	"DZ":  {Kind: "uom", Code: "DZ", Name: "Dozen", Description: "Twelve units.", Standard: "UN/CEFACT / ANSI"},
	"RL":  {Kind: "uom", Code: "RL", Name: "Roll", Description: "Roll.", Standard: "UN/CEFACT / ANSI"},
	"SET": {Kind: "uom", Code: "SET", Name: "Set", Description: "Set of components.", Standard: "UN/CEFACT / ANSI"},
	"BG":  {Kind: "uom", Code: "BG", Name: "Bag", Description: "Bag.", Standard: "UN/CEFACT / ANSI"},
	"BT":  {Kind: "uom", Code: "BT", Name: "Bottle", Description: "Bottle.", Standard: "UN/CEFACT / ANSI"},
	"CN":  {Kind: "uom", Code: "CN", Name: "Can", Description: "Can.", Standard: "UN/CEFACT"},
	"PL":  {Kind: "uom", Code: "PL", Name: "Pallet / Pail", Description: "Pallet or pail depending on partner mapping (PF preferred for Pallet).", Standard: "ANSI"},
	"PF":  {Kind: "uom", Code: "PF", Name: "Pallet", Description: "Pallet (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"KT":  {Kind: "uom", Code: "KT", Name: "Kit", Description: "Kit.", Standard: "UN/CEFACT / ANSI"},
	"DRM": {Kind: "uom", Code: "DRM", Name: "Drum", Description: "Drum container.", Standard: "UN/CEFACT"},
	"KG":  {Kind: "uom", Code: "KG", Name: "Kilogram", Description: "Kilogram (UN/CEFACT KGM).", Standard: "ISO / ANSI"},
	"KGM": {Kind: "uom", Code: "KGM", Name: "Kilogram", Description: "Kilogram (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"GRM": {Kind: "uom", Code: "GRM", Name: "Gram", Description: "Gram (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"G":   {Kind: "uom", Code: "G", Name: "Gram", Description: "Gram.", Standard: "SI"},
	"LB":  {Kind: "uom", Code: "LB", Name: "Pound", Description: "Pound mass (UN/CEFACT LBR).", Standard: "ANSI"},
	"LBR": {Kind: "uom", Code: "LBR", Name: "Pound", Description: "Pound mass (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"OZ":  {Kind: "uom", Code: "OZ", Name: "Ounce", Description: "Ounce (UN/CEFACT ONZ).", Standard: "ANSI"},
	"ONZ": {Kind: "uom", Code: "ONZ", Name: "Ounce", Description: "Ounce (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"MTR": {Kind: "uom", Code: "MTR", Name: "Meter", Description: "Meter length (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"FT":  {Kind: "uom", Code: "FT", Name: "Foot", Description: "Foot length (UN/CEFACT FOT).", Standard: "ANSI"},
	"FOT": {Kind: "uom", Code: "FOT", Name: "Foot", Description: "Foot length (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"IN":  {Kind: "uom", Code: "IN", Name: "Inch", Description: "Inch length (UN/CEFACT INH).", Standard: "ANSI"},
	"INH": {Kind: "uom", Code: "INH", Name: "Inch", Description: "Inch length (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"YD":  {Kind: "uom", Code: "YD", Name: "Yard", Description: "Yard length (UN/CEFACT YRD).", Standard: "ANSI"},
	"LTR": {Kind: "uom", Code: "LTR", Name: "Liter", Description: "Liter volume (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"L":   {Kind: "uom", Code: "L", Name: "Liter", Description: "Liter volume.", Standard: "SI"},
	"GAL": {Kind: "uom", Code: "GAL", Name: "Gallon (US)", Description: "US Gallon (UN/CEFACT GLL).", Standard: "ANSI"},
	"GLL": {Kind: "uom", Code: "GLL", Name: "Gallon (US)", Description: "US Gallon (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"MLT": {Kind: "uom", Code: "MLT", Name: "Milliliter", Description: "Milliliter (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"HR":  {Kind: "uom", Code: "HR", Name: "Hour", Description: "Hour of service (ANSI X12 / Coupa; UN/CEFACT HUR).", Standard: "ANSI"},
	"HUR": {Kind: "uom", Code: "HUR", Name: "Hour", Description: "Hour (UN/CEFACT Rec 20; preferred in SAP Ariba).", Standard: "UN/CEFACT"},
	"DAY": {Kind: "uom", Code: "DAY", Name: "Day", Description: "Day.", Standard: "UN/CEFACT"},
	"WK":  {Kind: "uom", Code: "WK", Name: "Week", Description: "Week (UN/CEFACT WEE).", Standard: "ANSI"},
	"WEE": {Kind: "uom", Code: "WEE", Name: "Week", Description: "Week (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"MO":  {Kind: "uom", Code: "MO", Name: "Month", Description: "Month (UN/CEFACT MON).", Standard: "ANSI"},
	"MON": {Kind: "uom", Code: "MON", Name: "Month", Description: "Month (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"YR":  {Kind: "uom", Code: "YR", Name: "Year", Description: "Year (UN/CEFACT ANN).", Standard: "ANSI"},
	"ANN": {Kind: "uom", Code: "ANN", Name: "Year", Description: "Year (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"LO":  {Kind: "uom", Code: "LO", Name: "Lot", Description: "Lot / lump sum service.", Standard: "ANSI"},
	"LS":  {Kind: "uom", Code: "LS", Name: "Lump Sum", Description: "Lump sum service unit.", Standard: "UN/CEFACT"},
	"SH":  {Kind: "uom", Code: "SH", Name: "Sheet", Description: "Sheet.", Standard: "ANSI"},
	"RM":  {Kind: "uom", Code: "RM", Name: "Ream", Description: "Ream (500 sheets).", Standard: "ANSI"},
	"PRN": {Kind: "uom", Code: "PRN", Name: "Print", Description: "Print unit.", Standard: "Custom"},
	"TON": {Kind: "uom", Code: "TON", Name: "Short Ton", Description: "Short ton (2000 lb).", Standard: "ANSI"},
	"TNE": {Kind: "uom", Code: "TNE", Name: "Metric Ton", Description: "Metric tonne (1000 kg).", Standard: "UN/CEFACT"},
	"SQF": {Kind: "uom", Code: "SQF", Name: "Square Foot", Description: "Square foot (UN/CEFACT FTK).", Standard: "ANSI"},
	"FTK": {Kind: "uom", Code: "FTK", Name: "Square Foot", Description: "Square foot (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"MTK": {Kind: "uom", Code: "MTK", Name: "Square Meter", Description: "Square meter (UN/CEFACT Rec 20).", Standard: "UN/CEFACT"},
	"KWH": {Kind: "uom", Code: "KWH", Name: "Kilowatt Hour", Description: "Kilowatt-hour energy unit.", Standard: "UN/CEFACT"},
	"AU":  {Kind: "uom", Code: "AU", Name: "Activity Unit", Description: "SAP activity unit for service/fee lines.", Standard: "SAP"},
	"LE":  {Kind: "uom", Code: "LE", Name: "Activity Unit", Description: "SAP LE activity unit.", Standard: "SAP"},
}

var unspscSegments = map[string]string{
	"10": "Live Plant and Animal Material and Accessories and Supplies",
	"11": "Mineral and Textile and Inedible Plant and Animal Materials",
	"12": "Chemicals including Bio Chemicals and Gas Materials",
	"13": "Resin and Rosin and Rubber and Foam and Film and Elastomeric Materials",
	"14": "Paper Materials and Products",
	"15": "Fuels and Fuel Additives and Lubricants and Anti corrosive Materials",
	"20": "Mining and Well Drilling Machinery and Accessories",
	"21": "Farming and Fishing and Forestry and Wildlife Machinery and Accessories",
	"22": "Building and Construction Machinery and Accessories",
	"23": "Industrial Manufacturing and Processing Machinery and Accessories",
	"24": "Material Handling and Conditioning and Storage Machinery and Accessories",
	"25": "Commercial and Military and Private Vehicles and Accessories",
	"26": "Power Generation and Distribution Machinery and Accessories",
	"27": "Tools and General Machinery",
	"30": "Structures and Building and Construction and Manufacturing Components",
	"31": "Manufacturing Components and Supplies",
	"32": "Electronic Components and Supplies",
	"39": "Lighting Fixtures and Accessories and Electrical Equipment",
	"40": "Distribution and Conditioning Systems and Equipment and Components",
	"41": "Laboratory and Measuring and Observing and Testing Equipment",
	"42": "Medical Equipment and Accessories and Supplies",
	"43": "Information Technology Broadcasting and Telecommunications",
	"44": "Office Equipment and Accessories and Supplies",
	"45": "Printing and Photographic and Audio and Visual Equipment",
	"46": "Defense and Law Enforcement and Security and Safety Equipment",
	"47": "Cleaning Equipment and Supplies",
	"48": "Service Industry Machinery and Equipment and Supplies",
	"49": "Sports and Recreational Equipment and Supplies",
	"50": "Food Beverage and Tobacco Products",
	"51": "Drugs and Pharmaceutical Products",
	"52": "Domestic Appliances and Supplies and Consumer Electronic Products",
	"53": "Apparel and Luggage and Personal Care Products",
	"54": "Timepieces and Jewelry and Gemstone Products",
	"55": "Published Products",
	"56": "Furniture and Furnishings",
	"60": "Musical Instruments and Games and Toys and Arts and Crafts",
	"64": "Financial Instruments, Products, Contracts and Agreements",
	"70": "Farming and Fishing and Forestry and Wildlife Contracting Services",
	"71": "Mining and Oil and Gas Services",
	"72": "Building and Facility Construction and Maintenance Services",
	"73": "Industrial Production and Manufacturing Services",
	"76": "Industrial Cleaning Services",
	"77": "Environmental Services",
	"78": "Transportation and Storage and Mail Services",
	"80": "Management and Business Professionals and Administrative Services",
	"81": "Engineering and Research and Technology Based Services",
	"82": "Editorial and Design and Graphic and Fine Art Services",
	"83": "Public Utilities and Public Sector Related Services",
	"84": "Financial and Insurance Services",
	"85": "Healthcare Services",
	"86": "Education and Training Services",
	"90": "Travel and Food and Lodging and Entertainment Services",
	"91": "Personal and Domestic Services",
	"92": "National Defense and Public Order and Security and Safety Services",
	"93": "Politics and Civic Affairs Services",
	"94": "Organizations and Clubs",
	"95": "Land and Buildings and Structures and Thoroughfares",
}

var unspscCommon = map[string]Entry{
	"43211500": {Kind: "unspsc", Code: "43211500", Name: "Computers", Description: "Desktop, laptop, and workstation computing hardware.", Standard: "UNSPSC"},
	"43211503": {Kind: "unspsc", Code: "43211503", Name: "Notebook computers", Description: "Laptop / notebook computers.", Standard: "UNSPSC"},
	"43211900": {Kind: "unspsc", Code: "43211900", Name: "Computer displays", Description: "Monitors and flat-panel displays.", Standard: "UNSPSC"},
	"43230000": {Kind: "unspsc", Code: "43230000", Name: "Software", Description: "Commercial packaged and SaaS software licenses.", Standard: "UNSPSC"},
	"43231500": {Kind: "unspsc", Code: "43231500", Name: "Business function specific software", Description: "Enterprise & B2B SaaS applications.", Standard: "UNSPSC"},
	"44121600": {Kind: "unspsc", Code: "44121600", Name: "Desk supplies", Description: "General office stationery and desk supplies.", Standard: "UNSPSC"},
	"46181500": {Kind: "unspsc", Code: "46181500", Name: "Safety apparel", Description: "Personal protective equipment and safety wear.", Standard: "UNSPSC"},
	"46181700": {Kind: "unspsc", Code: "46181700", Name: "Head protection", Description: "Hard hats and industrial safety helmets.", Standard: "UNSPSC"},
	"41111500": {Kind: "unspsc", Code: "41111500", Name: "Weight measuring instruments", Description: "Scales and precision weighing apparatus.", Standard: "UNSPSC"},
	"41121800": {Kind: "unspsc", Code: "41121800", Name: "Laboratory glassware and plasticware", Description: "Pipettes, vials, beakers, and lab consumables.", Standard: "UNSPSC"},
	"24112400": {Kind: "unspsc", Code: "24112400", Name: "Corrugated boxes", Description: "Shipping cartons and custom packaging boxes.", Standard: "UNSPSC"},
	"73152100": {Kind: "unspsc", Code: "73152100", Name: "Machine shop services", Description: "Custom CNC machining and metal fabrication.", Standard: "UNSPSC"},
	"81112500": {Kind: "unspsc", Code: "81112500", Name: "Computer software licensing rental or leasing service", Description: "Cloud & SaaS subscription services.", Standard: "UNSPSC"},
}

var extrinsicDocs = map[string]Entry{
	"CostCenter":            {Kind: "extrinsic", Code: "CostCenter", Name: "Cost Center", Description: "Buyer GL cost center / department code propagated from PunchOut/PO.", Standard: "Ariba / Coupa"},
	"UserEmail":             {Kind: "extrinsic", Code: "UserEmail", Name: "Requisitioner Email", Description: "Email of the employee initiating the PunchOut session.", Standard: "Ariba / Coupa"},
	"UniqueName":            {Kind: "extrinsic", Code: "UniqueName", Name: "Requisitioner Username", Description: "Unique buyer user identifier on SAP Ariba or Coupa.", Standard: "Ariba / Coupa"},
	"AccountingSegment":     {Kind: "extrinsic", Code: "AccountingSegment", Name: "Accounting Segment", Description: "Chart-of-accounts allocation string.", Standard: "Coupa"},
	"SupplierOrderInfo":     {Kind: "extrinsic", Code: "SupplierOrderInfo", Name: "Supplier Order Info", Description: "Vendor-side order/quote reference attached to cart or invoice.", Standard: "cXML 1.2"},
	"PaymentTermsCode":      {Kind: "extrinsic", Code: "PaymentTermsCode", Name: "Payment Terms Code", Description: "Coupa/Ariba payment terms key (e.g. NET30).", Standard: "Coupa"},
	"invoiceSourceDocument": {Kind: "extrinsic", Code: "invoiceSourceDocument", Name: "Invoice Source Document", Description: "Ariba indicator such as PurchaseOrder or Contract.", Standard: "SAP Ariba"},
}

// LookupStatusCode returns a cXML status code entry.
func LookupStatusCode(code string) (Entry, bool) {
	e, ok := statusCodes[strings.TrimSpace(code)]
	return e, ok
}

// LookupUOM returns a unit of measure entry (case-insensitive).
func LookupUOM(code string) (Entry, bool) {
	e, ok := uomCodes[strings.ToUpper(strings.TrimSpace(code))]
	return e, ok
}

// LookupUNSPSC resolves exact 8-digit codes or falls back to the 2-digit UNSPSC segment.
func LookupUNSPSC(code string) (Entry, bool) {
	c := strings.TrimSpace(code)
	if e, ok := unspscCommon[c]; ok {
		return e, true
	}
	if len(c) == 8 && isDigits(c) {
		if seg, ok := unspscSegments[c[:2]]; ok {
			return Entry{
				Kind:        "unspsc",
				Code:        c,
				Name:        seg,
				Description: "8-digit UNSPSC commodity code in segment " + c[:2] + " (" + seg + ").",
				Standard:    "UNSPSC",
			}, true
		}
	}
	if len(c) == 2 && isDigits(c) {
		if seg, ok := unspscSegments[c]; ok {
			return Entry{
				Kind:        "unspsc_segment",
				Code:        c,
				Name:        seg,
				Description: "UNSPSC top-level segment " + c + "000000.",
				Standard:    "UNSPSC",
			}, true
		}
	}
	return Entry{}, false
}

// Explain searches status codes, UOMs, UNSPSC codes, and extrinsics matching query.
func Explain(query string) []Entry {
	q := strings.TrimSpace(query)
	if q == "" {
		return nil
	}
	var out []Entry
	seen := make(map[string]bool)
	add := func(e Entry) {
		k := e.Kind + ":" + e.Code
		if !seen[k] {
			seen[k] = true
			out = append(out, e)
		}
	}

	if e, ok := LookupStatusCode(q); ok {
		add(e)
	}
	if e, ok := LookupUOM(q); ok {
		add(e)
	}
	if e, ok := LookupUNSPSC(q); ok {
		add(e)
	}
	if e, ok := extrinsicDocs[q]; ok {
		add(e)
	}

	ql := strings.ToLower(q)
	for _, m := range []map[string]Entry{statusCodes, uomCodes, unspscCommon, extrinsicDocs} {
		for _, e := range m {
			if strings.Contains(strings.ToLower(e.Code), ql) ||
				strings.Contains(strings.ToLower(e.Name), ql) ||
				strings.Contains(strings.ToLower(e.Description), ql) {
				add(e)
			}
		}
	}

	slices.SortFunc(out, func(a, b Entry) int {
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		return strings.Compare(a.Code, b.Code)
	})
	return out
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}
