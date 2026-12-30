<?php
/**
 * Settings.
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Settings {

    const OPTION_KEY = 'lm308_settings';

    /**
     * In-process cache. Populated by all() on first call, cleared by update().
     * Cuts ~10-20 get_option/wp_parse_args calls per request to one.
     *
     * @var array|null
     */
    private static $cache = null;

    public static function defaults() {
        return array(
            // Login protection.
            'login_max_attempts'    => 5,
            'login_lockout_minutes' => 30,
            'login_window_minutes'  => 15,

            // Firewall.
            'firewall_enabled'      => 1,
            'block_xmlrpc'          => 1,
            'block_user_enum'       => 1,
            'block_suspicious_ua'   => 1,
            'block_sql_patterns'    => 1,
            'block_sql_advanced'    => 0,
            'block_malware_scan'    => 1,
            'spam_guard_enabled'    => 1,

            // Bot defense — all 3 layers
            'bot_defense_enabled'   => 1,  // Master switch
            'bot_block_always'      => 1,  // Headless browsers, curl, wget
            'bot_block_ai_scrapers' => 1,  // GPTBot, ClaudeBot, etc (per user choice)
            'bot_block_seo_scrapers'=> 0,  // AhrefsBot, SemrushBot (opt-in)
            'bot_behavioral_enabled'=> 1,  // Score-based behavioral analysis
            'bot_verify_search_bots'=> 1,  // rDNS verification

            // File monitor.
            'file_monitor_enabled'  => 1,
            'file_scan_paths'       => array( 'wp-admin', 'wp-includes' ),

            // Alerts.
            'alert_email'           => '',
            'alert_on_lockout'      => 1,
            'alert_on_file_change'  => 1,
            'alert_on_admin_login'  => 1,

            // Logs.
            'log_retention_days'    => 30,

            // Reverse-proxy header to trust for the client IP. Empty =
            // use REMOTE_ADDR (spoof-proof default). Valid values:
            //   HTTP_CF_CONNECTING_IP, HTTP_X_FORWARDED_FOR, HTTP_X_REAL_IP
            // Opt in only when the site genuinely sits behind a proxy
            // (Cloudflare, nginx, a load balancer). Setting this on a
            // non-proxied site lets every client forge their own IP and
            // defeats every per-IP control in the plugin.
            'trust_proxy_header'    => '',

            // Hide WP login URL — OFF by default for safety.
            'hide_login_enabled'    => 0,
            'hide_login_slug'       => '',

            // Commerce protections (platform-agnostic; applied to every active adapter).
            'commerce_protect_checkout_rate_limit' => 1,
            'commerce_protect_payment_failures'    => 1,
            'commerce_protect_coupon_brute_force'  => 1,
            'commerce_protect_signup_throttle'     => 1,
            'commerce_protect_price_tampering'     => 1,
            'commerce_protect_ip_velocity'         => 1,
            'commerce_protect_refund_abuse'        => 1,
            'commerce_protect_coupon_stacking'     => 1,
            'commerce_protect_api_rate_limit'      => 1,

            // "Secure Store" badge — only renders on Woo for now, but the
            // setting lives at the commerce level for future platforms.
            'woo_badge_enabled'     => 1,
            'woo_badge_footer'      => 0,

            // Connect to LM 308 Security Cloud — OFF BY DEFAULT.
            // sb_url is fixed to the official service URL; users only provide an API key.
            // To self-host, define LM308_SERVICE_URL in wp-config.php.
            'sb_enabled'            => 0,
            'sb_url'                => defined( 'LM308_SERVICE_URL' ) ? LM308_SERVICE_URL : '',
            'sb_api_key'            => '',
            'sb_send_events'        => 1,
            'sb_accept_commands'    => 1,
            'sb_event_queue'        => array(),
            'sb_last_heartbeat'     => '',
            'sb_last_poll'          => '',
            'sb_connected_at'       => '',
        );
    }

    public static function seed_defaults() {
        $existing = get_option( self::OPTION_KEY, array() );
        if ( empty( $existing ) ) {
            $defaults = self::defaults();
            if ( empty( $defaults['alert_email'] ) ) {
                $defaults['alert_email'] = get_option( 'admin_email' );
            }
            update_option( self::OPTION_KEY, $defaults );
        } else {
            // One-time migration from v1.9.x woo_protect_* keys to v1.10
            // commerce_protect_* keys. Runs once per install. Idempotent —
            // safe to re-run because we only copy when target is unset.
            $migration_map = array(
                'woo_protect_checkout' => 'commerce_protect_checkout_rate_limit',
                'woo_protect_payments' => 'commerce_protect_payment_failures',
                'woo_protect_coupons'  => 'commerce_protect_coupon_brute_force',
                'woo_protect_signups'  => 'commerce_protect_signup_throttle',
                'woo_protect_api'      => 'commerce_protect_api_rate_limit',
            );
            $changed = false;
            foreach ( $migration_map as $old => $new ) {
                if ( isset( $existing[ $old ] ) && ! isset( $existing[ $new ] ) ) {
                    $existing[ $new ] = $existing[ $old ];
                    unset( $existing[ $old ] );
                    $changed = true;
                }
            }
            if ( $changed ) {
                update_option( self::OPTION_KEY, $existing );
            }
        }
    }

    public static function all() {
        if ( self::$cache !== null ) {
            return self::$cache;
        }
        $stored = get_option( self::OPTION_KEY, array() );
        self::$cache = wp_parse_args( $stored, self::defaults() );
        return self::$cache;
    }

    public static function get( $key, $fallback = null ) {
        $all = self::all();
        return isset( $all[ $key ] ) ? $all[ $key ] : $fallback;
    }

    public static function update( array $values ) {
        $current = self::all();
        $merged  = array_merge( $current, $values );
        update_option( self::OPTION_KEY, $merged );
        self::$cache = $merged; // refresh cache in-place
        return $merged;
    }

    /**
     * Invalidate the in-process cache. Tests + edge cases.
     */
    public static function flush_cache() {
        self::$cache = null;
    }

    /**
     * Is the plugin connected to a LM 308 Security proxy site?
     */
    public static function connect_configured() {
        $s = self::all();
        return ! empty( $s['sb_enabled'] )
            && ! empty( $s['sb_url'] )
            && ! empty( $s['sb_api_key'] );
    }

    /** Back-compat alias. */
    public static function supabase_configured() {
        return self::connect_configured();
    }
}
