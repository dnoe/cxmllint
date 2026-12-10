# `cxmllint` — Zero-Dependency cXML 1.2 & SAP OCI Validator, Virtual Buyer & MCP Server

Public MIT Go module and CLI (`github.com/dnoe/cxmllint`) powering **[cxmlhook.dev](https://cxmlhook.dev)** — serverless SAP Ariba, Coupa, Jaggaer, Oracle, and SAP OCI webhooks without $15k/yr middleware.

**[cxmlhook.dev](https://cxmlhook.dev)** (Live Pre-Flight Workbench) · **[Integration Docs](https://cxmlhook.dev/docs)** · **[LLMs.txt](https://cxmlhook.dev/llms.txt)**

## Install

```bash
brew install dnoe/tap/cxmllint
# or
go install github.com/dnoe/cxmllint/cmd/cxmllint@latest
go install github.com/dnoe/cxmllint/cmd/cxmlconform@latest
```

## Subcommands (`cxmllint`)

```bash
# Offline byte-0 DTD/XXE firewall, schema check, and zero-float half_up/half_even math check
cxmllint check --json --rounding half_up invoice.xml

# Offline procurement dictionary lookup (errors, UN/CEFACT vs ANSI UOMs, UNSPSC codes)
cxmllint explain HUR
cxmllint explain 43230000

# Scrub SharedSecret, Identity, BuyerCookie, Contact & PostalAddress while keeping math intact
cxmllint redact prod_order.xml -o safe_fixture.xml

# Virtual Ariba/Coupa buyer sending ProfileRequest, PunchOutSetupRequest, and OrderRequest
cxmllint sim --url http://127.0.0.1:8080/v1/inbound/tnt_dev/cxml --secret dev-secret --json

# Optional hosted API bridge (https://api.cxmlhook.dev)
export CXMLHOOK_API_KEY="cxml_live_..."
cxmllint parse --api --profile coupa invoice.xml
cxmllint generate --api --profile ariba order.json

# Model Context Protocol (stdio JSON-RPC 2.0) server for AI coding agents
cxmllint mcp
```

## Features

- **Zero External Dependencies (`CGO_ENABLED=0`):** Pure Go standard library.
- **Zero Float Arithmetic:** All quantities (`10^-4`), unit prices (`10^-4`), tax rates, and ISO 4217 currency minor units (`JPY` 0-dec, `USD`/`EUR` 2-dec, `KWD` 3-dec) use exact `int64` / `math/big.Int` math.
- **XXE / DTD Firewall (`InspectProlog`):** Whitelists canonical `xml.cxml.org` DTDs while rejecting `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST`, internal DTD subsets (`[`), undeclared entity references, and nesting depths `> 32`.
- **RFC 2387 `multipart/related` Unpacker:** Extracts root cXML XML plus metadata-only attachment `SHA-256` fingerprints without touching disk.
- **SAP OCI 4.0 & 5.0 Support (`pkg/oci`):** Parses `HOOK_URL` setup requests, enforces 40-char OCI 4.0 description truncation with `NEW_ITEM-LONGTEXT_n:132[]` overflow, and round-trips `NEW_ITEM-*[n]` forms.
- **Secret- & PII-Safe Math-Preserving Redactor (`pkg/redact`):** Masks `SharedSecret`, `Identity`, `BuyerCookie`, `Contact`, `PostalAddress`, and `Comments` while preserving exact mathematical audit parity.
- **Virtual Buyer Simulator (`cxmllint sim`):** Fires `ProfileRequest`, `PunchOutSetupRequest`, and `OrderRequest` against any target cXML receiver and verifies synchronous `200` receipts.
- **Golden Conformance Suite & Native Go Fuzzers:** 24 golden sample fixtures (`conformance/testdata`) plus `FuzzInspectProlog`, `FuzzParseAndRoundTrip`, `FuzzUnpackMultipartRelated`, `FuzzParseDecimalAndMoney`, and `FuzzParseAndMarshalOCI`.

## Protocol Reference Guides (`cxmlhook.dev/docs`)

- [cXMLHook vs. Boomi, Orderful & PunchOut2Go](https://cxmlhook.dev/docs/cxmlhook-vs-boomi-orderful-punchout2go)
- [cXML 1.2 Specification & XXE/DTD Security Firewall](https://cxmlhook.dev/docs/cxml-1-2-specification-and-dtd-security)
- [Coupa cXML `InvoiceDetailRequest` & HTTP 406 Rejection Codes](https://cxmlhook.dev/docs/coupa-cxml-invoicing-406-errors)
- [SAP Business Network (Ariba) `OrderRequest` & PO-Flip Guide](https://cxmlhook.dev/docs/sap-ariba-network-orderrequest-and-po-flip)
- [Stateless cXML PunchOut Setup & Cart Return (`urlencoded` & `base64`)](https://cxmlhook.dev/docs/cxml-punchout-setup-and-cart-return)
- [SAP OCI 4.0 & 5.0 PunchOut `HOOK_URL` Integration Guide](https://cxmlhook.dev/docs/sap-oci-4-5-punchout-hook-url-guide)
- [Why Floating-Point Math Breaks cXML 3-Way Match Invoices](https://cxmlhook.dev/docs/floating-point-rounding-in-cxml-invoices)
- [Complete cXML & SAP OCI Docs Index](https://cxmlhook.dev/docs) · [LLMs.txt](https://cxmlhook.dev/llms.txt)

## Free Local CLI (`cxmllint`) vs. Hosted API (`cxmlhook.dev`)

| Capability | `cxmllint` (MIT CLI / MCP, `$0`) | `cxmlhook.dev` Hosted Gateway |
| --- | --- | --- |
| Best for | Offline CI cXML/OCI validation, dictionary lookup, secret redaction, `cxmllint sim` buyer tests & `cxmllint mcp` | Production Ariba/Coupa/Jaggaer/Oracle/SAP OCI webhooks, Stripe PO-Flips & SMTP intake |
| Stateful Flows & Bridges | Local simulation & syntax checks only | Sealed AES-256-GCM PunchOut return tokens, Stripe `invoice.finalized` 3-way PO-Flip bridge, zero-disk `@in.cxmlhook.dev` SMTP webhooks |
| Pricing & OEM Rights | `$0` (MIT open source) | `$0/mo` Sandbox (50 units/mo, 1 partner, 1 SMTP route); `$49/mo` (`$490/yr`) Metered Pro (1,000 incl); `$199/mo` (`$1,990/yr`) Platform/OEM (15,000 incl); `$0/yr` SaaS/OEM embedding |

## Verification

```sh
gofmt -l .
go vet ./...
go test -race -count=1 -v ./...
go run ./cmd/cxmlconform
```
