# Shopify PunchOut Connector (`CxmlHook PunchOut for Ariba & Coupa`)

Turnkey Shopify App + drop-in Theme App Extension (`shopify-bridge.js`) for turning a Shopify store into a **SAP Ariba, Coupa, Jaggaer, Oracle, or SAP OCI 5.0** PunchOut catalog via `cxmlhook.dev`.

## Quick Setup (Custom / Theme Script)
1. Host `shopify-bridge.js` on your Shopify theme (or load `https://cxmlhook.dev/connectors/shopify-bridge.js`).
2. Add the tag to `theme.liquid`:
   ```html
   <script src="https://cxmlhook.dev/connectors/shopify-bridge.js"
           data-return-endpoint="/apps/cxmlhook/return"
           data-button-label="Transfer Cart to Procurement"
           defer></script>
   ```
3. Proxy `/apps/cxmlhook/return` through the signed App Proxy (`POST https://api.cxmlhook.dev/v1/connectors/shopify/app-proxy/return` -> `POST https://api.cxmlhook.dev/v1/connectors/shopify/cart-return`). **Never expose your API key in storefront HTML.**
4. Convert inbound `cxml.received` `OrderRequest` webhooks into Shopify Admin Draft Orders via `POST https://api.cxmlhook.dev/v1/connectors/shopify/draft-order`.

## Shopify App Store Deployment (`shopify.app.toml`)
1. Create an app in the [Shopify Partner Dashboard](https://partners.shopify.com/) and replace `client_id` in `shopify.app.toml`.
2. Store the Partner App Client Secret in GCP Secret Manager (mounted as `/run/secrets/shopify_app_client_secret`) and set `SHOPIFY_APP_CLIENT_ID` on `cxmlhook`.
3. Deploy the app config and Theme App Extension (`extensions/punchout-bar/`):
   ```bash
   shopify app deploy
   ```
4. Verify mandatory GDPR compliance webhooks (`customers/data_request`, `customers/redact`, `shop/redact`) target `https://api.cxmlhook.dev/v1/connectors/shopify/webhooks/compliance` (fails closed `401` on invalid HMAC, returns `200` zero-retention acknowledgment when signed).
5. Billing uses Shopify Billing API (`appSubscriptionCreate` — `$39.00/mo USD`, 14-day free trial, 0% Shopify rev share on first `$1M`).

Operated by [isomerica labs](https://isomerica.net) · [Terms](https://cxmlhook.dev/terms) · [Privacy](https://cxmlhook.dev/privacy) · [Refunds](https://cxmlhook.dev/terms#refunds)
