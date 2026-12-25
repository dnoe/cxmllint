# Shopify PunchOut Connector (MIT License)

Turnkey drop-in storefront script (`shopify-bridge.js`) for turning a Shopify store into a **SAP Ariba, Coupa, Jaggaer, Oracle, or SAP OCI 5.0** PunchOut catalog via `cxmlhook.dev`.

## Quick Setup
1. Host `shopify-bridge.js` on your Shopify theme (or load `https://cxmlhook.dev/connectors/shopify-bridge.js`).
2. Add the tag to `theme.liquid`:
   ```html
   <script src="https://cxmlhook.dev/connectors/shopify-bridge.js"
           data-return-endpoint="/apps/cxmlhook/return"
           data-button-label="Transfer Cart to Procurement"
           defer></script>
   ```
3. Implement a lightweight App Proxy route at `/apps/cxmlhook/return` that forwards `{ punchout_token, cart }` with `Authorization: Bearer <CXMLHOOK_API_KEY>` to `POST https://api.cxmlhook.dev/v1/connectors/shopify/cart-return`. **Never expose your API key in storefront HTML.**
4. Convert inbound `cxml.received` `OrderRequest` webhooks into Shopify Admin Draft Orders via `POST https://api.cxmlhook.dev/v1/connectors/shopify/draft-order`.
