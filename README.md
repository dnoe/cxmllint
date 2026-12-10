# `cxmllint` — Zero-Dependency cXML 1.2 & SAP OCI Validator, Virtual Buyer & MCP Server

Public MIT Go module and CLI (`github.com/dnoe/cxmllint`) powering [`cxmlhook.dev`](https://cxmlhook.dev).

## Features

- **Zero External Dependencies (`CGO_ENABLED=0`):** Pure Go standard library.
- **Zero Float Arithmetic:** All quantities (`10^-4`), unit prices (`10^-4`), tax rates, and ISO 4217 currency minor units (`JPY` 0-dec, `USD`/`EUR` 2-dec, `KWD` 3-dec) use exact `int64` / `math/big.Int` math.
- **XXE / DTD Firewall (`InspectProlog`):** Whitelists canonical `xml.cxml.org` DTDs while rejecting `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST`, internal DTD subsets (`[`), undeclared entity references, and nesting depths `> 32`.
- **RFC 2387 `multipart/related` Unpacker:** Extracts root cXML XML plus metadata-only attachment `SHA-256` fingerprints without touching disk.
- **SAP OCI 4.0 & 5.0 Support (`pkg/oci`):** Parses `HOOK_URL` setup requests, enforces 40-char OCI 4.0 description truncation with `NEW_ITEM-LONGTEXT_n:132[]` overflow, and round-trips `NEW_ITEM-*[n]` forms.
- **Secret- & PII-Safe Math-Preserving Redactor (`pkg/redact`):** Masks `SharedSecret`, `Identity`, `BuyerCookie`, `Contact`, `PostalAddress`, and `Comments` while preserving exact mathematical audit parity.
- **Virtual Buyer Simulator (`cxmllint sim`):** Fires `ProfileRequest`, `PunchOutSetupRequest`, and `OrderRequest` against any target cXML receiver and verifies synchronous `200` receipts.
- **Golden Conformance Suite & Native Go Fuzzers:** 22 golden sample fixtures (`conformance/testdata`) plus `FuzzInspectProlog`, `FuzzParseAndRoundTrip`, `FuzzUnpackMultipartRelated`, `FuzzParseDecimalAndMoney`, and `FuzzParseAndMarshalOCI`.

## Verification

```sh
PATH="/Users/dpn/.local/go/bin:$PATH" gofmt -l .
PATH="/Users/dpn/.local/go/bin:$PATH" go vet ./...
PATH="/Users/dpn/.local/go/bin:$PATH" go test -race -count=1 -v ./...
PATH="/Users/dpn/.local/go/bin:$PATH" go run ./cmd/cxmlconform
```
