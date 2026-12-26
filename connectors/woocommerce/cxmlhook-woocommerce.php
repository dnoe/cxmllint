<?php
/**
 * Plugin Name: cxmlhook PunchOut & cXML Connector
 * Description: Connects WooCommerce storefronts to SAP Ariba, Coupa, Jaggaer, Oracle, and SAP OCI 5.0 via cxmlhook.dev (stateless PunchOut cart return + HMAC-verified cXML OrderRequest webhooks).
 * Version: 1.0.0
 * License: MIT
 * Author: isomerica labs (cxmlhook.dev)
 */

if (!defined('ABSPATH')) {
    exit;
}

class CXMLHook_WooCommerce_Connector {
    const OPT_API_KEY       = 'cxmlhook_api_key';
    const OPT_WEBHOOK_SEC   = 'cxmlhook_webhook_secret';
    const OPT_API_BASE      = 'cxmlhook_api_base';
    const SESSION_TOKEN_KEY = 'cxmlhook_punchout_token';

    public function __construct() {
        add_action('init', array($this, 'capture_punchout_token'));
        add_action('wp_footer', array($this, 'render_punchout_bar'));
        add_action('admin_post_cxmlhook_return_cart', array($this, 'handle_cart_return'));
        add_action('admin_post_nopriv_cxmlhook_return_cart', array($this, 'handle_cart_return'));
        add_action('rest_api_init', array($this, 'register_rest_routes'));
        add_action('admin_menu', array($this, 'register_settings_page'));
        add_action('admin_init', array($this, 'register_settings'));
    }

    public function capture_punchout_token() {
        if (!isset($_GET['punchout_token']) || !function_exists('WC') || !WC()->session) {
            return;
        }
        $tok = sanitize_text_field(wp_unslash($_GET['punchout_token']));
        if (preg_match('/^ptok_v1_[A-Za-z0-9_-]{16,4096}$/', $tok)) {
            WC()->session->set(self::SESSION_TOKEN_KEY, $tok);
        }
    }

    public function render_punchout_bar() {
        if (!function_exists('WC') || !WC()->session) {
            return;
        }
        $tok = WC()->session->get(self::SESSION_TOKEN_KEY);
        if (!$tok) {
            return;
        }
        $action = esc_url(admin_url('admin-post.php'));
        $nonce  = wp_create_nonce('cxmlhook_return_cart');
        echo '<div style="position:fixed;bottom:0;left:0;right:0;z-index:99999;background:#0b0d10;color:#e6edf3;border-top:2px solid #58a6ff;padding:12px 18px;display:flex;align-items:center;justify-content:space-between;gap:12px;font-family:sans-serif;font-size:14px;">';
        echo '<span>PunchOut session active &mdash; add items to your cart, then transfer back to procurement.</span>';
        echo '<form method="post" action="' . $action . '" style="margin:0;">';
        echo '<input type="hidden" name="action" value="cxmlhook_return_cart">';
        echo '<input type="hidden" name="_wpnonce" value="' . esc_attr($nonce) . '">';
        echo '<button type="submit" style="min-height:40px;padding:8px 16px;background:#e6edf3;color:#0b0d10;border:0;font-weight:700;cursor:pointer;">Transfer Cart to Procurement</button>';
        echo '</form></div>';
    }

    public function handle_cart_return() {
        check_admin_referer('cxmlhook_return_cart');
        if (!function_exists('WC') || !WC()->session || !WC()->cart) {
            wp_die('WooCommerce session unavailable.', 500);
        }
        $tok = WC()->session->get(self::SESSION_TOKEN_KEY);
        if (!$tok) {
            wp_die('No active PunchOut session.', 400);
        }
        $api_base = rtrim(get_option(self::OPT_API_BASE, 'https://api.cxmlhook.dev'), '/');
        $api_key  = trim((string) get_option(self::OPT_API_KEY, ''));
        $cur      = get_woocommerce_currency();
        $minor    = wc_get_price_decimals();

        $items = array();
        foreach (WC()->cart->get_cart() as $cart_item) {
            $product = $cart_item['data'];
            $unit_minor = (int) round((float) $product->get_price() * pow(10, $minor));
            $items[] = array(
                'id'       => $product->get_id(),
                'sku'      => $product->get_sku(),
                'name'     => $product->get_name(),
                'quantity' => (string) $cart_item['quantity'],
                'prices'   => array(
                    'price'               => (string) $unit_minor,
                    'currency_code'       => $cur,
                    'currency_minor_unit' => $minor,
                ),
            );
        }

        $resp = wp_remote_post($api_base . '/v1/connectors/woocommerce/cart-return', array(
            'timeout' => 20,
            'headers' => array(
                'Authorization' => 'Bearer ' . $api_key,
                'Content-Type'  => 'application/json',
            ),
            'body' => wp_json_encode(array(
                'punchout_token' => $tok,
                'cart'           => array(
                    'totals' => array(
                        'currency_code'       => $cur,
                        'currency_minor_unit' => $minor,
                    ),
                    'items' => $items,
                ),
            )),
        ));
        if (is_wp_error($resp) || wp_remote_retrieve_response_code($resp) !== 200) {
            wp_die('PunchOut cart return failed.', 502);
        }
        $body = json_decode(wp_remote_retrieve_body($resp), true);
        if (empty($body['return_url']) || empty($body['form_fields'])) {
            wp_die('Invalid PunchOut return payload.', 502);
        }
        WC()->session->__unset(self::SESSION_TOKEN_KEY);
        WC()->cart->empty_cart();

        nocache_headers();
        echo '<!DOCTYPE html><html><body onload="document.forms[0].submit();">';
        echo '<form method="post" action="' . esc_url($body['return_url']) . '">';
        foreach ($body['form_fields'] as $k => $v) {
            echo '<input type="hidden" name="' . esc_attr($k) . '" value="' . esc_attr($v) . '">';
        }
        echo '<noscript><button type="submit">Continue to Procurement Portal</button></noscript>';
        echo '</form></body></html>';
        exit;
    }

    public function register_rest_routes() {
        register_rest_route('cxmlhook/v1', '/order-webhook', array(
            'methods'             => 'POST',
            'callback'            => array($this, 'handle_order_webhook'),
            'permission_callback' => '__return_true',
        ));
    }

    public function handle_order_webhook(WP_REST_Request $req) {
        $secret = trim((string) get_option(self::OPT_WEBHOOK_SEC, ''));
        $raw    = $req->get_body();
        $sigHdr = (string) $req->get_header('x-hook-signature');
        $tsHdr  = (string) $req->get_header('x-hook-timestamp');
        if ($secret === '' || $sigHdr === '' || $tsHdr === '') {
            return new WP_REST_Response(array('error' => 'missing signature'), 401);
        }
        if (abs(time() - (int) $tsHdr) > 300) {
            return new WP_REST_Response(array('error' => 'stale timestamp'), 401);
        }
        $expected = hash_hmac('sha256', $tsHdr . '.' . $raw, $secret);
        $actual   = preg_replace('/^sha256=/', '', $sigHdr);
        if (!hash_equals($expected, $actual)) {
            return new WP_REST_Response(array('error' => 'invalid signature'), 401);
        }
        $event = json_decode($raw, true);
        if (!is_array($event)) {
            return new WP_REST_Response(array('ok' => true, 'ignored' => true), 200);
        }
        $po = $event['order'] ?? ($event['payload']['order'] ?? null);
        if (!is_array($po)) {
            return new WP_REST_Response(array('ok' => true, 'ignored' => true), 200);
        }
        $payload_id = sanitize_text_field($event['payload_id'] ?? ($event['payload']['payload_id'] ?? ''));
        if ($payload_id !== '' && function_exists('wc_get_orders')) {
            $existing = wc_get_orders(array(
                'limit'      => 1,
                'meta_key'   => '_cxml_payload_id',
                'meta_value' => $payload_id,
                'return'     => 'ids',
            ));
            if (!empty($existing)) {
                return new WP_REST_Response(array(
                    'ok'          => true,
                    'duplicate'   => true,
                    'wc_order_id' => $existing[0],
                ), 200);
            }
        }

        // Validate every line SKU, quantity, and negotiated UnitPrice before creating an order.
        $minor = function_exists('wc_get_price_decimals') ? wc_get_price_decimals() : 2;
        $resolved_lines = array();
        foreach (($po['items'] ?? array()) as $line) {
            $sku = sanitize_text_field($line['supplier_part_id'] ?? '');
            $pid = $sku !== '' ? wc_get_product_id_by_sku($sku) : 0;
            $product = $pid ? wc_get_product($pid) : null;
            if (!$product) {
                return new WP_REST_Response(array(
                    'error' => 'unknown sku',
                    'sku'   => $sku,
                ), 422);
            }
            $qty_raw = trim((string) ($line['quantity'] ?? '1'));
            if (!preg_match('/^\d+(\.\d+)?$/', $qty_raw)) {
                return new WP_REST_Response(array(
                    'error'    => 'invalid quantity',
                    'sku'      => $sku,
                    'quantity' => $qty_raw,
                ), 422);
            }
            $qty = (float) $qty_raw;
            if ($qty <= 0) {
                return new WP_REST_Response(array(
                    'error'    => 'non-positive quantity',
                    'sku'      => $sku,
                    'quantity' => $qty_raw,
                ), 422);
            }
            $is_fractional = (floor($qty) != $qty);
            if ($is_fractional && !apply_filters('cxmlhook_allow_decimal_quantity', false, $product, $line)) {
                return new WP_REST_Response(array(
                    'error'    => 'fractional quantity not supported for item',
                    'sku'      => $sku,
                    'quantity' => $qty_raw,
                ), 422);
            }
            $qty_arg = $is_fractional ? $qty : (int) $qty;
            $args = array();
            if (isset($line['computed_line']) && is_numeric($line['computed_line'])) {
                $line_total = round((float) $line['computed_line'], $minor);
                $args['subtotal'] = $line_total;
                $args['total']    = $line_total;
            } elseif (isset($line['unit_price']) && is_numeric($line['unit_price'])) {
                $line_total = round((float) $line['unit_price'] * $qty, $minor);
                $args['subtotal'] = $line_total;
                $args['total']    = $line_total;
            }
            $resolved_lines[] = array(
                'product' => $product,
                'qty'     => $qty_arg,
                'args'    => $args,
            );
        }

        $order = wc_create_order(array('status' => 'processing'));
        $order->set_currency(sanitize_text_field($po['currency'] ?? get_woocommerce_currency()));
        $order->set_payment_method('cxml_po');
        $order->set_payment_method_title('Purchase Order (cXML)');
        $order->update_meta_data('_cxml_po_number', sanitize_text_field($po['order_id'] ?? ''));
        if ($payload_id !== '') {
            $order->update_meta_data('_cxml_payload_id', $payload_id);
        }
        foreach ($resolved_lines as $item) {
            $order->add_product($item['product'], $item['qty'], $item['args']);
        }
        $order->calculate_totals();
        $order->save();
        return new WP_REST_Response(array('ok' => true, 'wc_order_id' => $order->get_id()), 201);
    }

    public function register_settings_page() {
        add_options_page('cxmlhook PunchOut', 'cxmlhook PunchOut', 'manage_options', 'cxmlhook-punchout', array($this, 'render_settings_page'));
    }

    public function register_settings() {
        register_setting('cxmlhook_opts', self::OPT_API_BASE);
        register_setting('cxmlhook_opts', self::OPT_API_KEY);
        register_setting('cxmlhook_opts', self::OPT_WEBHOOK_SEC);
    }

    public function render_settings_page() {
        echo '<div class="wrap"><h1>cxmlhook PunchOut Settings</h1><form method="post" action="options.php">';
        settings_fields('cxmlhook_opts');
        echo '<table class="form-table">';
        echo '<tr><th>API Base URL</th><td><input type="url" name="' . self::OPT_API_BASE . '" value="' . esc_attr(get_option(self::OPT_API_BASE, 'https://api.cxmlhook.dev')) . '" class="regular-text"></td></tr>';
        echo '<tr><th>cxmlhook API Key</th><td><input type="password" name="' . self::OPT_API_KEY . '" value="' . esc_attr(get_option(self::OPT_API_KEY, '')) . '" class="regular-text"></td></tr>';
        echo '<tr><th>Webhook Signing Secret</th><td><input type="password" name="' . self::OPT_WEBHOOK_SEC . '" value="' . esc_attr(get_option(self::OPT_WEBHOOK_SEC, '')) . '" class="regular-text"></td></tr>';
        echo '</table>';
        submit_button();
        echo '</form></div>';
    }
}

new CXMLHook_WooCommerce_Connector();
