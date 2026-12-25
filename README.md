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
export CXMLHOOK_API_KEY="cxl_live_..."
cxmllint parse --api --profile coupa invoice.xml
cxmllint generate --api --profile ariba order.json

# Model Context Protocol (stdio JSON-RPC 2.0) server for AI coding agents
cxmllint mcp
```

## GitHub Action (Offline CI/CD)

Validate cXML 1.2 invoices, purchase orders, ASNs, and PunchOut fixtures directly in GitHub Actions — **100% offline** inside the runner with **zero API keys** and **zero network egress** (payloads never leave your runner).

```yaml
name: Lint cXML
on: [push, pull_request]

jobs:
  cxmllint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dnoe/cxmllint@v0
        with:
          files: |
            fixtures/**/*.xml
            testdata/coupa_invoice.xml
          rounding: half_up
```

- **PR annotations & Job Summary:** Emits inline `::error` / `::warning` annotations (with XML line numbers when available) and publishes a Markdown results table to `$GITHUB_STEP_SUMMARY`.
- **Outputs:** `checked` (total files linted) and `failed` (number of failing files).

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `files` | Yes | — | Newline- or space-separated file paths, directories, or globs (`**` supported). |
| `rounding` | No | `""` | Optional rounding mode passed to `--rounding` (`half_up` or `half_even`). |
| `content-type` | No | `""` | Optional MIME Content-Type passed to `--content-type` (e.g. `multipart/related`). |
| `extra-args` | No | `""` | Additional flags passed to `cxmllint check`. |
| `version` | No | `latest` | Release tag (e.g. `v0.1.4`), `latest`, or `source` to build from source. |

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

## Free Local CLI & GitHub Action (`cxmllint`) vs. Hosted API (`cxmlhook.dev`)

| Capability | `cxmllint` (MIT CLI / GitHub Action / MCP, `$0`) | [`cxmlhook.dev`](https://cxmlhook.dev) Hosted Gateway |
| --- | --- | --- |
| Best for | Offline CI/CD linting (`dnoe/cxmllint@v0`), dictionary lookup, secret redaction, `cxmllint sim` buyer tests & `cxmllint mcp` | Production Ariba/Coupa/Jaggaer/Oracle/SAP OCI webhooks, Stripe PO-Flips & SMTP intake |
| Stateful Flows & Bridges | Local simulation & syntax checks only | Sealed AES-256-GCM PunchOut return tokens, Stripe `invoice.finalized` 3-way PO-Flip bridge, zero-disk `@in.cxmlhook.dev` SMTP webhooks |
| Pricing & OEM Rights | `$0` (MIT open source) | `$0/mo` Sandbox (50 units/mo, 1 partner, 1 SMTP route); `$79/mo` (`$790/yr`) Metered Pro (1,000 incl); `$299/mo` (`$2,990/yr`) Platform/OEM (15,000 incl); `$0/yr` SaaS/OEM embedding |

## Verification

```sh
gofmt -l .
go vet ./...
go test -race -count=1 -v ./...
go run ./cmd/cxmlconform
```

## Composable Webhook Pipeline & Related Tools

`cxmllint` and [`cxmlhook.dev`](https://cxmlhook.dev) are part of the [isomerica.net](https://isomerica.net) suite of single-purpose protocol and webhook tools:

- **Webhook Pipeline Mix-ins:** [`sievehook.dev`](https://sievehook.dev) / [`sievelint`](https://github.com/dnoe/sievelint) (JSONPath filtering, deduplication & HMAC verification) · [`maphook.dev`](https://maphook.dev) / [`maplint`](https://github.com/dnoe/maplint) (deterministic JSON-to-JSON schema mapping) · [`spoolhook.dev`](https://spoolhook.dev) / [`spoolctl`](https://github.com/dnoe/spoolctl) (durable webhook buffering, retries & replay)
- **EDI, Transport & Procurement:** [`x12hook.dev`](https://x12hook.dev) ([`x12lint`](https://github.com/dnoe/x12lint)) · [`edifacthook.dev`](https://edifacthook.dev) ([`edifactlint`](https://github.com/dnoe/edifactlint)) · [`as2hook.dev`](https://as2hook.dev) ([`as2send`](https://github.com/dnoe/as2send)) · [`zughook.dev`](https://zughook.dev)
- **Logistics, Industrial & Finance:** [`cargohook.dev`](https://cargohook.dev) ([`cargolint`](https://github.com/dnoe/cargolint)) · [`gpshook.dev`](https://gpshook.dev) ([`gpslint`](https://github.com/dnoe/gpslint)) · [`ocpphook.dev`](https://ocpphook.dev) ([`ocpplint`](https://github.com/dnoe/ocpplint)) · [`ledeshook.dev`](https://ledeshook.dev) ([`ledeslint`](https://github.com/dnoe/ledeslint)) · [`xerhook.dev`](https://xerhook.dev) ([`xerlint`](https://github.com/dnoe/xerlint))

## E-Commerce PunchOut Connectors (MIT)

- [`connectors/shopify`](connectors/shopify): Drop-in `shopify-bridge.js` storefront script for `?punchout_token=` cart capture and auto-POST return.
- [`connectors/woocommerce`](connectors/woocommerce): Single-file `cxmlhook-woocommerce.php` WordPress/WooCommerce plugin with `WC()->session` tracking and HMAC-verified `OrderRequest` webhook ingestion.
