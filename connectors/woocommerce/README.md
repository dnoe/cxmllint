# WooCommerce PunchOut Connector (MIT License)

Single-file WordPress / WooCommerce plugin (`cxmlhook-woocommerce.php`) connecting WooCommerce stores to **SAP Ariba, Coupa, Jaggaer, Oracle, and SAP OCI 5.0** via `cxmlhook.dev`.

## Quick Setup
1. Copy `cxmlhook-woocommerce.php` to `wp-content/plugins/cxmlhook-woocommerce/cxmlhook-woocommerce.php` and activate it in **Plugins**.
2. Open **Settings → cxmlhook PunchOut** and configure your API Base URL (`https://api.cxmlhook.dev`), API Key, and Webhook Signing Secret.
3. Point your inbound `OrderRequest` webhook route to `https://<your-store>/wp-json/cxmlhook/v1/order-webhook`.
4. Launch shoppers with `?punchout_token=ptok_v1_...` — the plugin stores the token in `WC()->session`, displays the procurement return bar, and posts the cart to `POST /v1/connectors/woocommerce/cart-return`.
