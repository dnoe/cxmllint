=== cxmlhook PunchOut & cXML Connector ===
Contributors: isomerica
Tags: woocommerce, cxml, punchout, ariba, coupa
Requires at least: 6.2
Tested up to: 6.8
Requires PHP: 7.4
WC requires at least: 8.0
WC tested up to: 9.8
Stable tag: 1.1.0
License: MIT
License URI: https://opensource.org/licenses/MIT

Connect WooCommerce storefronts to SAP Ariba, Coupa, Jaggaer, Oracle, and SAP OCI 5.0 via stateless cXML PunchOut, PO webhooks, and outbound ASN/Invoice push.

== Description ==

**cxmlhook PunchOut & cXML Connector** turns any WooCommerce store into an enterprise B2B PunchOut supplier without running middleware servers or storing buyer credentials in WordPress.

* **HPOS Compatible:** Declares full compatibility with WooCommerce High-Performance Order Storage (`custom_order_tables`) and uses CRUD/meta_query APIs exclusively.
* **Stateless PunchOut Cart Return:** Captures signed PunchOut session tokens and posts normalized cart items back to the buyer's procurement portal (`SAP Ariba`, `Coupa`, `Jaggaer`, `Oracle`, `SAP OCI 5.0`).
* **HMAC-Verified OrderRequest Webhooks:** Receives incoming purchase orders over `/wp-json/cxmlhook/v1/order-webhook` with constant-time timestamped HMAC-SHA256 verification and idempotency deduplication.
* **Outbound Confirmation, ASN & Invoice Push:** Automatically generates and optionally delivers cXML `ConfirmationRequest` on order processing, plus `ShipNoticeRequest` (ASN) and `InvoiceDetailRequest` on order completion.

== External Service Disclosure ==

This plugin connects to the external **cxmlhook.dev** API (`https://api.cxmlhook.dev` by default, configurable in plugin settings) to convert WooCommerce carts into cXML PunchOut return forms, generate outbound cXML fulfillment documents (`ConfirmationRequest`, `ShipNoticeRequest`, `InvoiceDetailRequest`), and optionally transmit cXML payloads to your buyer's procurement endpoint.

* Service Website: https://cxmlhook.dev
* Terms of Service: https://cxmlhook.dev/terms
* Privacy Policy: https://cxmlhook.dev/privacy
* Support: support@isomerica.net

No buyer cart or order data is transmitted until you configure an API key and either initiate a PunchOut session or explicitly enable outbound fulfillment.

== Installation ==

1. Upload the plugin folder to `/wp-content/plugins/cxmlhook-punchout` or install via WordPress Plugins -> Add New -> Upload Plugin.
2. Activate the plugin through the **Plugins** menu in WordPress.
3. Navigate to **Settings -> cxmlhook PunchOut** and enter your API Key, Webhook Signing Secret, and optional outbound buyer cXML settings.
4. Configure your cxmlhook route webhook URL to `https://your-store.example/wp-json/cxmlhook/v1/order-webhook`.

== Frequently Asked Questions ==

= Does this plugin support WooCommerce HPOS? =
Yes. Version 1.1.0 declares `custom_order_tables` compatibility and performs all order metadata lookups via WooCommerce CRUD APIs.

= Does it send cXML ASNs and Invoices back to Ariba or Coupa? =
Yes. Enable **Outbound Fulfillment** in Settings -> cxmlhook PunchOut to generate and optionally transmit `ConfirmationRequest` (on processing), `ShipNoticeRequest` (ASN), and `InvoiceDetailRequest` (on completion) for orders linked to a `_cxml_po_number`.

= Are API keys stored safely when saving settings? =
Yes. Blank password fields preserve the existing stored secret so credentials are never accidentally wiped or echoed back into HTML.

== Changelog ==

= 1.1.0 =
* Added WooCommerce HPOS (`custom_order_tables`) compatibility declaration and switched duplicate order lookup to `meta_query`.
* Added outbound `ConfirmationRequest` (on processing), `ShipNoticeRequest` (ASN), and `InvoiceDetailRequest` (on completion) hooks with configurable buyer cXML credentials and order notes.
* Added WordPress.org Plugin Directory metadata and external service disclosure.

= 1.0.0 =
* Initial PunchOut cart return and HMAC-verified cXML OrderRequest webhook release.
