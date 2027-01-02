<?php
/**
 * Plugin Name: cxmlhook PunchOut & cXML Connector
 * Plugin URI: https://cxmlhook.dev
 * Description: Connects WooCommerce storefronts to SAP Ariba, Coupa, Jaggaer, Oracle, and SAP OCI 5.0 via cxmlhook.dev (HPOS-compatible stateless PunchOut cart return, HMAC-verified cXML OrderRequest webhooks, and outbound ASN/Invoice fulfillment).
 * Version: 1.1.0
 * Requires at least: 6.2
 * Tested up to: 6.8
 * Requires PHP: 7.4
 * WC requires at least: 8.0
 * WC tested up to: 9.8
 * License: MIT
 * License URI: https://opensource.org/licenses/MIT
 * Text Domain: cxmlhook-punchout
 * Author: isomerica labs (cxmlhook.dev)
 * Author URI: https://isomerica.net
 */

if (!defined('ABSPATH')) {
    exit;
}

add_action('before_woocommerce_init', function () {
    if (class_exists(\Automattic\WooCommerce\Utilities\FeaturesUtil::class)) {
        \Automattic\WooCommerce\Utilities\FeaturesUtil::declare_compatibility('custom_order_tables', __FILE__, true);
    }
});

class CXMLHook_WooCommerce_Connector {
    const OPT_API_KEY          = 'cxmlhook_api_key';
    const OPT_WEBHOOK_SEC      = 'cxmlhook_webhook_secret';
    const OPT_API_BASE         = 'cxmlhook_api_base';
    const OPT_ENABLE_OUTBOUND  = 'cxmlhook_enable_outbound_fulfillment';
    const OPT_BUYER_URL        = 'cxmlhook_buyer_cxml_url';
    const OPT_BUYER_DOMAIN     = 'cxmlhook_buyer_domain';
    const OPT_BUYER_IDENTITY   = 'cxmlhook_buyer_identity';
    const OPT_SUPPLIER_DOMAIN  = 'cxmlhook_supplier_domain';
    const OPT_SUPPLIER_ID      = 'cxmlhook_supplier_identity';
    const OPT_BUYER_SECRET     = 'cxmlhook_buyer_shared_secret';
    const SESSION_TOKEN_KEY    = 'cxmlhook_punchout_token';

    public function __construct() {
        add_action('init', array($this, 'capture_punchout_token'));
        add_action('wp_footer', array($this, 'render_punchout_bar'));
        add_action('admin_post_cxmlhook_return_cart', array($this, 'handle_cart_return'));
        add_action('admin_post_nopriv_cxmlhook_return_cart', array($this, 'handle_cart_return'));
        add_action('rest_api_init', array($this, 'register_rest_routes'));
        add_action('admin_menu', array($this, 'register_settings_page'));
        add_action('admin_init', array($this, 'register_settings'));
        add_action('woocommerce_order_status_processing', array($this, 'handle_order_processing'), 20, 1);
        add_action('woocommerce_order_status_completed', array($this, 'handle_order_completed'), 20, 1);
    }

    public function capture_punchout_token() {
        if (!isset($_GET['punchout_token']) || !function_exists('WC') || !WC()->session) {
            return;
        }
        $tok = sanitize_text_field(wp_unslash($_GET['punchout_token']));
        if (preg_match('/^ptok_v1_[A-Za-z0-9_-]{16,4096}$/', $tok)) {
            WC()->session->set(self::SESSION_TOKEN_KEY, $tok);
            if (!headers_sent() && function_exists('wp_safe_redirect') && function_exists('remove_query_arg')) {
                wp_safe_redirect(remove_query_arg('punchout_token'));
                exit;
            }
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
        $scheme = strtolower((string) wp_parse_url($body['return_url'], PHP_URL_SCHEME));
        if ($scheme !== 'https' && $scheme !== 'http') {
            wp_die('Invalid PunchOut return URL scheme.', 502);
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

    public static function verify_webhook_signature($raw, $sigHdr, $secret, $now = null) {
        if ($secret === '' || $sigHdr === '') {
            return array(false, 'missing signature');
        }
        $ts = '';
        $v1 = '';
        foreach (explode(',', $sigHdr) as $part) {
            $kv = explode('=', trim($part), 2);
            if (count($kv) !== 2) {
                continue;
            }
            $k = strtolower(trim($kv[0]));
            $v = trim($kv[1]);
            if ($k === 't') {
                $ts = $v;
            } elseif ($k === 'v1') {
                $v1 = strtolower($v);
            }
        }
        if ($ts === '' || !ctype_digit($ts) || $v1 === '') {
            return array(false, 'malformed signature header');
        }
        $refNow = ($now === null) ? time() : (int) $now;
        if (abs($refNow - (int) $ts) > 300) {
            return array(false, 'stale timestamp');
        }
        $expected = strtolower(hash_hmac('sha256', $ts . '.' . $raw, $secret));
        if (!hash_equals($expected, $v1)) {
            return array(false, 'invalid signature');
        }
        return array(true, '');
    }

    private function find_existing_order_by_meta($meta_key, $meta_value) {
        if ($meta_value === '' || !function_exists('wc_get_orders')) {
            return 0;
        }
        $existing = wc_get_orders(array(
            'limit'      => 1,
            'return'     => 'ids',
            'meta_query' => array(
                array(
                    'key'     => $meta_key,
                    'value'   => $meta_value,
                    'compare' => '=',
                ),
            ),
        ));
        return !empty($existing) ? (int) $existing[0] : 0;
    }

    public function handle_order_webhook(WP_REST_Request $req) {
        $secret = trim((string) get_option(self::OPT_WEBHOOK_SEC, ''));
        $raw    = $req->get_body();
        $sigHdr = (string) $req->get_header('x-cxmlhook-signature');
        if ($sigHdr === '') {
            $sigHdr = (string) $req->get_header('X-CxmlHook-Signature');
        }
        list($sigOK, $sigErr) = self::verify_webhook_signature($raw, $sigHdr, $secret);
        if (!$sigOK) {
            return new WP_REST_Response(array('error' => $sigErr), 401);
        }
        $event = json_decode($raw, true);
        $po = null;
        if (is_array($event)) {
            if (!empty($event['payload']['order']) && is_array($event['payload']['order'])) {
                $po = $event['payload']['order'];
            } elseif (!empty($event['order']) && is_array($event['order'])) {
                $po = $event['order'];
            }
        }
        if ($po === null) {
            return new WP_REST_Response(array('ok' => true, 'ignored' => true), 200);
        }
        $delivery_id = sanitize_text_field($event['delivery_id'] ?? $req->get_header('x-cxmlhook-delivery') ?? '');
        $payload_id  = sanitize_text_field($event['payload']['payload_id'] ?? $event['payload_id'] ?? '');
        if ($dup_id = $this->find_existing_order_by_meta('_cxml_delivery_id', $delivery_id)) {
            return new WP_REST_Response(array('ok' => true, 'duplicate' => true, 'wc_order_id' => $dup_id), 200);
        }
        if ($dup_id = $this->find_existing_order_by_meta('_cxml_payload_id', $payload_id)) {
            return new WP_REST_Response(array('ok' => true, 'duplicate' => true, 'wc_order_id' => $dup_id), 200);
        }
        $order = wc_create_order(array('status' => 'processing'));
        $order->set_currency(sanitize_text_field($po['currency'] ?? get_woocommerce_currency()));
        $order->set_payment_method('cxml_po');
        $order->set_payment_method_title('Purchase Order (cXML)');
        $order->update_meta_data('_cxml_po_number', sanitize_text_field($po['order_id'] ?? ''));
        $order->update_meta_data('_cxml_payload_id', $payload_id);
        if ($delivery_id !== '') {
            $order->update_meta_data('_cxml_delivery_id', $delivery_id);
        }
        $unmatched_skus = array();
        foreach (($po['items'] ?? array()) as $line) {
            $sku = sanitize_text_field($line['supplier_part_id'] ?? '');
            $pid = $sku ? wc_get_product_id_by_sku($sku) : 0;
            $product = $pid ? wc_get_product($pid) : false;
            $qty = max(1, (int) round((float) ($line['quantity'] ?? 1)));
            if ($product && is_object($product)) {
                $order->add_product($product, $qty);
            } elseif ($sku !== '') {
                $unmatched_skus[] = $sku;
            }
        }
        if (!empty($unmatched_skus)) {
            $order->update_meta_data('_cxml_unmatched_skus', implode(',', $unmatched_skus));
            if (method_exists($order, 'add_order_note')) {
                $order->add_order_note('cxmlhook: unmatched SKUs skipped: ' . implode(', ', $unmatched_skus));
            }
        }
        $order->calculate_totals();
        $order->save();
        return new WP_REST_Response(array('ok' => true, 'wc_order_id' => $order->get_id(), 'unmatched_skus' => $unmatched_skus), 201);
    }

    private function build_order_items_payload($order) {
        $items = array();
        $line_no = 1;
        foreach ($order->get_items() as $item) {
            $product = $item->get_product();
            $sku = ($product && method_exists($product, 'get_sku')) ? (string) $product->get_sku() : '';
            $qty = max(1, (int) $item->get_quantity());
            $line_total = (float) $item->get_total();
            $unit_price = $qty > 0 ? number_format($line_total / $qty, 2, '.', '') : '0.00';
            $items[] = array(
                'line_number'      => $line_no,
                'supplier_part_id' => $sku !== '' ? $sku : ('WC-' . $item->get_product_id()),
                'description'      => (string) $item->get_name(),
                'quantity'         => (string) $qty,
                'unit_of_measure'  => 'EA',
                'unit_price'       => $unit_price,
                'subtotal'         => number_format($line_total, 2, '.', ''),
            );
            $line_no++;
        }
        return $items;
    }

    private function send_outbound_cxml_doc($order, $doc_type, $meta_sent_key, $meta_payload_id_key) {
        if (get_option(self::OPT_ENABLE_OUTBOUND, '0') !== '1') {
            return;
        }
        $po_number = trim((string) $order->get_meta('_cxml_po_number', true));
        if ($po_number === '') {
            return;
        }
        if ((string) $order->get_meta($meta_sent_key, true) === '1') {
            return;
        }
        $api_base = rtrim((string) get_option(self::OPT_API_BASE, 'https://api.cxmlhook.dev'), '/');
        $api_key  = trim((string) get_option(self::OPT_API_KEY, ''));
        if ($api_key === '') {
            return;
        }
        $payload = array(
            'document_type'     => $doc_type,
            'order_id'          => $po_number,
            'currency'          => (string) $order->get_currency(),
            'subtotal'          => number_format((float) $order->get_subtotal(), 2, '.', ''),
            'tax_total'         => number_format((float) $order->get_total_tax(), 2, '.', ''),
            'total'             => number_format((float) $order->get_total(), 2, '.', ''),
            'buyer_domain'      => trim((string) get_option(self::OPT_BUYER_DOMAIN, 'NetworkId')),
            'buyer_identity'    => trim((string) get_option(self::OPT_BUYER_IDENTITY, '')),
            'supplier_domain'   => trim((string) get_option(self::OPT_SUPPLIER_DOMAIN, 'NetworkId')),
            'supplier_identity' => trim((string) get_option(self::OPT_SUPPLIER_ID, '')),
            'items'             => $this->build_order_items_payload($order),
        );
        $gen_resp = wp_remote_post($api_base . '/v1/generate', array(
            'timeout' => 20,
            'headers' => array(
                'Authorization' => 'Bearer ' . $api_key,
                'Content-Type'  => 'application/json',
            ),
            'body' => wp_json_encode($payload),
        ));
        if (is_wp_error($gen_resp) || wp_remote_retrieve_response_code($gen_resp) >= 400) {
            if (method_exists($order, 'add_order_note')) {
                $order->add_order_note('cxmlhook: failed generating outbound ' . $doc_type . '.');
            }
            return;
        }
        $gen_body = json_decode(wp_remote_retrieve_body($gen_resp), true);
        $payload_id = sanitize_text_field($gen_body['payload_id'] ?? '');
        $xml = isset($gen_body['xml']) ? (string) $gen_body['xml'] : '';

        $buyer_url = trim((string) get_option(self::OPT_BUYER_URL, ''));
        $buyer_secret = trim((string) get_option(self::OPT_BUYER_SECRET, ''));
        if ($buyer_url !== '' && $xml !== '') {
            $send_resp = wp_remote_post($api_base . '/v1/send', array(
                'timeout' => 25,
                'headers' => array(
                    'Authorization' => 'Bearer ' . $api_key,
                    'Content-Type'  => 'application/json',
                ),
                'body' => wp_json_encode(array(
                    'target_url'    => $buyer_url,
                    'shared_secret' => $buyer_secret,
                    'xml'           => $xml,
                )),
            ));
            if (is_wp_error($send_resp) || wp_remote_retrieve_response_code($send_resp) >= 400) {
                if (method_exists($order, 'add_order_note')) {
                    $order->add_order_note('cxmlhook: generated ' . $doc_type . ' but failed sending to buyer endpoint.');
                }
                return;
            }
        }
        $order->update_meta_data($meta_sent_key, '1');
        if ($payload_id !== '') {
            $order->update_meta_data($meta_payload_id_key, $payload_id);
        }
        $order->save();
        if (method_exists($order, 'add_order_note')) {
            $order->add_order_note('cxmlhook: outbound ' . $doc_type . ' processed' . ($payload_id !== '' ? ' (' . $payload_id . ')' : '') . '.');
        }
    }

    public function handle_order_processing($order_id) {
        if (!function_exists('wc_get_order')) {
            return;
        }
        $order = wc_get_order($order_id);
        if (!$order) {
            return;
        }
        $this->send_outbound_cxml_doc($order, 'ConfirmationRequest', '_cxml_confirmation_sent', '_cxml_confirmation_payload_id');
    }

    public function handle_order_completed($order_id) {
        if (!function_exists('wc_get_order')) {
            return;
        }
        $order = wc_get_order($order_id);
        if (!$order) {
            return;
        }
        $this->send_outbound_cxml_doc($order, 'ShipNoticeRequest', '_cxml_asn_sent', '_cxml_asn_payload_id');
        $this->send_outbound_cxml_doc($order, 'InvoiceDetailRequest', '_cxml_invoice_sent', '_cxml_invoice_payload_id');
    }

    public function register_settings_page() {
        add_options_page('cxmlhook PunchOut', 'cxmlhook PunchOut', 'manage_options', 'cxmlhook-punchout', array($this, 'render_settings_page'));
    }

    public function sanitize_preserve_secret($value, $option_name) {
        $trimmed = trim((string) $value);
        if ($trimmed === '') {
            return (string) get_option($option_name, '');
        }
        return $trimmed;
    }

    public function register_settings() {
        register_setting('cxmlhook_opts', self::OPT_API_BASE, array('sanitize_callback' => 'esc_url_raw'));
        register_setting('cxmlhook_opts', self::OPT_API_KEY, array(
            'sanitize_callback' => function ($v) { return $this->sanitize_preserve_secret($v, self::OPT_API_KEY); },
        ));
        register_setting('cxmlhook_opts', self::OPT_WEBHOOK_SEC, array(
            'sanitize_callback' => function ($v) { return $this->sanitize_preserve_secret($v, self::OPT_WEBHOOK_SEC); },
        ));
        register_setting('cxmlhook_opts', self::OPT_ENABLE_OUTBOUND, array(
            'sanitize_callback' => function ($v) { return $v === '1' ? '1' : '0'; },
        ));
        register_setting('cxmlhook_opts', self::OPT_BUYER_URL, array('sanitize_callback' => 'esc_url_raw'));
        register_setting('cxmlhook_opts', self::OPT_BUYER_DOMAIN, array('sanitize_callback' => 'sanitize_text_field'));
        register_setting('cxmlhook_opts', self::OPT_BUYER_IDENTITY, array('sanitize_callback' => 'sanitize_text_field'));
        register_setting('cxmlhook_opts', self::OPT_SUPPLIER_DOMAIN, array('sanitize_callback' => 'sanitize_text_field'));
        register_setting('cxmlhook_opts', self::OPT_SUPPLIER_ID, array('sanitize_callback' => 'sanitize_text_field'));
        register_setting('cxmlhook_opts', self::OPT_BUYER_SECRET, array(
            'sanitize_callback' => function ($v) { return $this->sanitize_preserve_secret($v, self::OPT_BUYER_SECRET); },
        ));
    }

    public function render_settings_page() {
        $hasKey = trim((string) get_option(self::OPT_API_KEY, '')) !== '';
        $hasSec = trim((string) get_option(self::OPT_WEBHOOK_SEC, '')) !== '';
        $hasBuyerSec = trim((string) get_option(self::OPT_BUYER_SECRET, '')) !== '';
        $outboundOn = get_option(self::OPT_ENABLE_OUTBOUND, '0') === '1';
        echo '<div class="wrap"><h1>cxmlhook PunchOut &amp; cXML Settings</h1><form method="post" action="options.php">';
        settings_fields('cxmlhook_opts');
        echo '<table class="form-table">';
        echo '<tr><th>API Base URL</th><td><input type="url" name="' . self::OPT_API_BASE . '" value="' . esc_attr(get_option(self::OPT_API_BASE, 'https://api.cxmlhook.dev')) . '" class="regular-text"></td></tr>';
        echo '<tr><th>cxmlhook API Key</th><td><input type="password" name="' . self::OPT_API_KEY . '" value="" placeholder="' . ($hasKey ? 'Configured (leave blank to keep)' : 'cxml_live_...') . '" autocomplete="new-password" class="regular-text"></td></tr>';
        echo '<tr><th>Webhook Signing Secret</th><td><input type="password" name="' . self::OPT_WEBHOOK_SEC . '" value="" placeholder="' . ($hasSec ? 'Configured (leave blank to keep)' : 'whsec_...') . '" autocomplete="new-password" class="regular-text"></td></tr>';
        echo '<tr><th>Outbound Fulfillment</th><td><label><input type="checkbox" name="' . self::OPT_ENABLE_OUTBOUND . '" value="1" ' . checked($outboundOn, true, false) . '> Send cXML ConfirmationRequest on processing and ShipNoticeRequest (ASN) + InvoiceDetailRequest on completion</label></td></tr>';
        echo '<tr><th>Buyer cXML Endpoint URL</th><td><input type="url" name="' . self::OPT_BUYER_URL . '" value="' . esc_attr(get_option(self::OPT_BUYER_URL, '')) . '" class="regular-text"></td></tr>';
        echo '<tr><th>Buyer Domain / Identity</th><td><input type="text" name="' . self::OPT_BUYER_DOMAIN . '" value="' . esc_attr(get_option(self::OPT_BUYER_DOMAIN, 'NetworkId')) . '" class="small-text"> <input type="text" name="' . self::OPT_BUYER_IDENTITY . '" value="' . esc_attr(get_option(self::OPT_BUYER_IDENTITY, '')) . '" class="regular-text"></td></tr>';
        echo '<tr><th>Supplier Domain / Identity</th><td><input type="text" name="' . self::OPT_SUPPLIER_DOMAIN . '" value="' . esc_attr(get_option(self::OPT_SUPPLIER_DOMAIN, 'NetworkId')) . '" class="small-text"> <input type="text" name="' . self::OPT_SUPPLIER_ID . '" value="' . esc_attr(get_option(self::OPT_SUPPLIER_ID, '')) . '" class="regular-text"></td></tr>';
        echo '<tr><th>Buyer cXML Shared Secret</th><td><input type="password" name="' . self::OPT_BUYER_SECRET . '" value="" placeholder="' . ($hasBuyerSec ? 'Configured (leave blank to keep)' : 'Optional shared secret') . '" autocomplete="new-password" class="regular-text"></td></tr>';
        echo '</table>';
        submit_button();
        echo '</form></div>';
    }
}

new CXMLHook_WooCommerce_Connector();
