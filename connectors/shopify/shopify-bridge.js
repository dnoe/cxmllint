/**
 * cxmlhook Shopify PunchOut Bridge (MIT License)
 * Drop-in storefront script for Shopify themes / App Proxy pages.
 *
 * Usage:
 *   <script src="https://cxmlhook.dev/connectors/shopify-bridge.js"
 *           data-return-endpoint="https://YOUR-APP-PROXY/punchout/return"
 *           data-button-label="Transfer Cart to Procurement"
 *           defer></script>
 *
 * Note: Never embed your cxmlhook Live API Key in storefront HTML.
 * Proxy POST /punchout/return through your Shopify App Proxy or backend to
 * https://api.cxmlhook.dev/v1/connectors/shopify/cart-return with Bearer auth.
 */
(function () {
  'use strict';

  var STORAGE_KEY = 'cxmlhook_punchout_token';
  var TOKEN_RE = /^ptok_v1_[A-Za-z0-9_-]{16,4096}$/;

  function captureTokenFromLocation(search) {
    try {
      var params = new URLSearchParams(search || (typeof location !== 'undefined' ? location.search : ''));
      var tok = (params.get('punchout_token') || '').trim();
      if (TOKEN_RE.test(tok)) {
        if (typeof sessionStorage !== 'undefined') {
          sessionStorage.setItem(STORAGE_KEY, tok);
        }
        return tok;
      }
      if (typeof sessionStorage !== 'undefined') {
        var saved = (sessionStorage.getItem(STORAGE_KEY) || '').trim();
        if (TOKEN_RE.test(saved)) return saved;
      }
    } catch (_) {
      return '';
    }
    return '';
  }

  function clearToken() {
    try {
      if (typeof sessionStorage !== 'undefined') sessionStorage.removeItem(STORAGE_KEY);
    } catch (_) {}
  }

  function normalizeShopifyCartPayload(shopifyCart) {
    if (!shopifyCart || !Array.isArray(shopifyCart.items) || shopifyCart.items.length === 0) {
      throw new Error('Shopify cart is empty.');
    }
    return {
      currency: String(shopifyCart.currency || 'USD').toUpperCase(),
      items: shopifyCart.items.map(function (it) {
        return {
          id: it.id,
          product_id: it.product_id,
          variant_id: it.variant_id,
          sku: it.sku || '',
          title: it.title || it.product_title || '',
          variant_title: it.variant_title || '',
          quantity: it.quantity,
          price: it.price,
          vendor: it.vendor || '',
          properties: it.properties && typeof it.properties === 'object' ? it.properties : undefined
        };
      })
    };
  }

  function submitAutoPostForm(actionURL, formFields) {
    if (!actionURL || !formFields || typeof formFields !== 'object') {
      throw new Error('Invalid PunchOut return response.');
    }
    var parsed = new URL(actionURL);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new Error('Refusing non-HTTP(S) PunchOut return URL.');
    }
    var form = document.createElement('form');
    form.method = 'POST';
    form.action = parsed.toString();
    form.style.display = 'none';
    Object.keys(formFields).forEach(function (k) {
      var input = document.createElement('input');
      input.type = 'hidden';
      input.name = k;
      input.value = String(formFields[k] == null ? '' : formFields[k]);
      form.appendChild(input);
    });
    document.body.appendChild(form);
    form.submit();
  }

  async function transferCart(opts) {
    var token = (opts && opts.token) || captureTokenFromLocation();
    if (!TOKEN_RE.test(token)) {
      throw new Error('No active PunchOut session token found.');
    }
    var endpoint = (opts && opts.returnEndpoint) || '';
    if (!endpoint) {
      throw new Error('Missing data-return-endpoint.');
    }
    var cartRes = await fetch('/cart.js', { credentials: 'same-origin' });
    if (!cartRes.ok) {
      throw new Error('Failed to load Shopify /cart.js (HTTP ' + cartRes.status + ')');
    }
    var rawCart = await cartRes.json();
    var cart = normalizeShopifyCartPayload(rawCart);
    var res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({ punchout_token: token, cart: cart })
    });
    var data = await res.json();
    if (!res.ok) {
      throw new Error((data && data.error) || ('PunchOut return failed (HTTP ' + res.status + ')'));
    }
    clearToken();
    submitAutoPostForm(data.return_url, data.form_fields);
    return data;
  }

  function mountBanner() {
    if (typeof document === 'undefined') return;
    var token = captureTokenFromLocation();
    if (!token) return;
    var scriptEl = document.querySelector('script[src*="shopify-bridge.js"]');
    var returnEndpoint = (scriptEl && scriptEl.getAttribute('data-return-endpoint')) || '/apps/cxmlhook/return';
    var btnLabel = (scriptEl && scriptEl.getAttribute('data-button-label')) || 'Transfer Cart to Procurement';

    if (document.getElementById('cxmlhook-punchout-bar')) return;
    var bar = document.createElement('div');
    bar.id = 'cxmlhook-punchout-bar';
    bar.setAttribute('role', 'region');
    bar.setAttribute('aria-label', 'Procurement PunchOut Session');
    bar.style.cssText = 'position:fixed;bottom:0;left:0;right:0;z-index:99999;background:#0b0d10;color:#e6edf3;border-top:2px solid #58a6ff;padding:12px 18px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;font-size:14px;';

    var msg = document.createElement('span');
    msg.textContent = 'PunchOut session active — add items, then transfer your requisition back to procurement.';
    var status = document.createElement('span');
    status.setAttribute('role', 'status');
    status.style.cssText = 'font-family:ui-monospace,monospace;font-size:12px;color:#9198a1;';

    var btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = btnLabel;
    btn.style.cssText = 'min-height:40px;padding:8px 16px;background:#e6edf3;color:#0b0d10;border:0;font-weight:700;cursor:pointer;';
    btn.addEventListener('click', async function () {
      btn.disabled = true;
      status.textContent = 'Returning cart...';
      try {
        await transferCart({ token: token, returnEndpoint: returnEndpoint });
      } catch (err) {
        status.textContent = String(err && err.message ? err.message : err);
        btn.disabled = false;
      }
    });

    bar.appendChild(msg);
    bar.appendChild(status);
    bar.appendChild(btn);
    document.body.appendChild(bar);
  }

  if (typeof window !== 'undefined') {
    window.CXMLHookShopifyBridge = {
      captureTokenFromLocation: captureTokenFromLocation,
      normalizeShopifyCartPayload: normalizeShopifyCartPayload,
      transferCart: transferCart,
      clearToken: clearToken
    };
    if (typeof document !== 'undefined') {
      if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', mountBanner);
      } else {
        mountBanner();
      }
    }
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      captureTokenFromLocation: captureTokenFromLocation,
      normalizeShopifyCartPayload: normalizeShopifyCartPayload
    };
  }
})();
