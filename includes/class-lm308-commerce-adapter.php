<?php
/**
 * Abstract base for commerce platform adapters.
 *
 * Each supported e-commerce / payment plugin gets a subclass that binds
 * its own hooks and translates platform-specific events into a uniform
 * set of `commerce_*` events.
 *
 * Subclass contract:
 *   - is_active()              static — returns true if the platform's plugin is active
 *   - platform_id()            short slug: 'woo', 'edd', 'memberpress', 'simplepay'
 *   - platform_label()         user-facing name
 *   - register_hooks()         called once on instantiation
 *   - supported_protections()  array of protection IDs this adapter implements
 *   - stats_24h()              uniform stats shape
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

abstract class LM308_Commerce_Adapter {

    /** @var LM308_Logger */
    protected $logger;
    /** @var LM308_Alerts */
    protected $alerts;
    /** @var LM308_Firewall */
    protected $firewall;

    /**
     * The full list of protections any adapter might support.
     * Each adapter declares which ones it implements via supported_protections().
     *
     *   checkout_rate_limit  — block IPs with too many checkout attempts (card-testing)
     *   payment_failures     — alert on payment failure spikes
     *   coupon_brute_force   — block IPs hammering invalid coupons
     *   signup_throttle      — limit new customer accounts per IP per hour
     *   price_tampering      — reject orders where totals don't add up
     *   ip_velocity          — alert when one IP places too many orders
     *   refund_abuse         — alert on repeat refunds from same email
     *   coupon_stacking      — info log when multiple coupons applied
     *   api_rate_limit       — throttle unauthenticated REST API calls
     */
    const PROTECTIONS = array(
        'checkout_rate_limit',
        'payment_failures',
        'coupon_brute_force',
        'signup_throttle',
        'price_tampering',
        'ip_velocity',
        'refund_abuse',
        'coupon_stacking',
        'api_rate_limit',
    );

    public function __construct( LM308_Logger $logger, LM308_Alerts $alerts, LM308_Firewall $firewall ) {
        $this->logger   = $logger;
        $this->alerts   = $alerts;
        $this->firewall = $firewall;

        $this->register_hooks();
    }

    /**
     * Check whether the host plugin is active. Override per adapter.
     * Called BEFORE instantiation so we don't load adapters we don't need.
     *
     * @return bool
     */
    public static function is_active() {
        return false;
    }

    /**
     * Short identifier for stats keying and event context.
     */
    abstract public function platform_id();

    /**
     * Human-readable name for the Commerce settings page.
     */
    abstract public function platform_label();

    /**
     * Register WordPress hooks specific to this platform.
     */
    abstract protected function register_hooks();

    /**
     * Which protections from PROTECTIONS does this adapter implement?
     */
    abstract public function supported_protections();

    /**
     * Stats for the last 24h, scoped to this platform.
     * Default implementation aggregates from the logs table.
     *
     * Subclasses can override with platform-specific counts (e.g. counting
     * orders directly from the platform's own tables).
     */
    public function stats_24h() {
        global $wpdb;
        // Whitelisted table name — see LM308_DB::table().
        $table  = LM308_DB::table( 'logs' );
        $cutoff = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
        $platform = $this->platform_id();
        $like = '%"' . $wpdb->esc_like( $platform ) . '"%';

        // We tag every commerce event's context with the platform id, so we
        // can filter the stats by it. Note: this is a substring match on
        // the JSON-encoded context column.
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $out = array(
            'checkout_blocked' => (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT COUNT(*) FROM $table WHERE event_type='commerce_checkout_blocked' AND event_time >= %s AND context LIKE %s",
                $cutoff, $like
            ) ),
            'payment_failed'   => (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT COUNT(*) FROM $table WHERE event_type='commerce_payment_failed' AND event_time >= %s AND context LIKE %s",
                $cutoff, $like
            ) ),
            'coupon_blocked'   => (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT COUNT(*) FROM $table WHERE event_type='commerce_coupon_blocked' AND event_time >= %s AND context LIKE %s",
                $cutoff, $like
            ) ),
            'signup_blocked'   => (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT COUNT(*) FROM $table WHERE event_type='commerce_signup_blocked' AND event_time >= %s AND context LIKE %s",
                $cutoff, $like
            ) ),
            'fraud_blocked'    => (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT COUNT(*) FROM $table WHERE event_type='commerce_fraud_blocked' AND event_time >= %s AND context LIKE %s",
                $cutoff, $like
            ) ),
            'ip_velocity'      => (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT COUNT(*) FROM $table WHERE event_type='commerce_ip_velocity' AND event_time >= %s AND context LIKE %s",
                $cutoff, $like
            ) ),
            'refund_abuse'     => (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT COUNT(*) FROM $table WHERE event_type='commerce_refund_abuse' AND event_time >= %s AND context LIKE %s",
                $cutoff, $like
            ) ),
        );
        // phpcs:enable
        return $out;
    }

    // ============================================================
    // Shared protection helpers — adapters call these from their hooks.
    // ============================================================

    /**
     * Returns true if a given protection is enabled in settings.
     */
    protected function is_enabled( $protection ) {
        return (bool) LM308_Settings::get( 'commerce_protect_' . $protection );
    }

    /**
     * Rate limit checkouts from a single IP. Returns true if the request
     * should be blocked. Used by all checkout-based adapters.
     *
     * @param int $max_per_min default 5
     * @param int $block_minutes default 60
     */
    protected function rate_limit_checkout( $max_per_min = 5, $block_minutes = 60 ) {
        $ip  = LM308_Logger::client_ip();
        if ( $ip === '0.0.0.0' ) return false;

        $key = 'lm308_co_' . md5( $ip );
        $count = (int) get_transient( $key );
        $count++;
        set_transient( $key, $count, MINUTE_IN_SECONDS );

        if ( $count > $max_per_min ) {
            $this->log_block(
                'commerce_checkout_blocked',
                sprintf( 'Checkout rate limit: %d attempts in 60s from %s', $count, $ip ),
                array( 'count' => $count, 'platform' => $this->platform_id() )
            );
            $this->firewall->block_ip( $ip, $block_minutes, 'Checkout rate limit ('. $this->platform_id() . ')' );
            return true;
        }
        return false;
    }

    /**
     * Track payment failure and alert if too many fire in a short window.
     */
    protected function record_payment_failure( $context = array() ) {
        $key  = 'lm308_pf_' . gmdate( 'YmdHi' ); // bucket by minute (UTC, timezone-stable)
        $count = (int) get_transient( $key );
        $count++;
        set_transient( $key, $count, 10 * MINUTE_IN_SECONDS );

        // 5+ failures in any 10-minute rolling sum is an alert trigger.
        $window_total = 0;
        for ( $i = 0; $i < 10; $i++ ) {
            $bucket_key = 'lm308_pf_' . gmdate( 'YmdHi', time() - ( $i * MINUTE_IN_SECONDS ) );
            $window_total += (int) get_transient( $bucket_key );
        }

        $this->logger->log(
            'commerce_payment_failed',
            'Payment failed',
            LM308_Logger::SEVERITY_INFO,
            array(
                'ip'      => LM308_Logger::client_ip(),
                'context' => array_merge( $context, array( 'platform' => $this->platform_id() ) ),
            )
        );

        if ( $window_total >= 5 ) {
            $alert_key = 'lm308_pf_alert_' . gmdate( 'YmdH' );
            if ( ! get_transient( $alert_key ) ) {
                set_transient( $alert_key, 1, HOUR_IN_SECONDS );
                $this->alerts->send(
                    __( 'Payment failure spike detected', 'lm-308-security' ),
                    sprintf(
                        /* translators: 1: count, 2: platform */
                        __( '%1$d payment failures in the last 10 minutes on %2$s. This often signals card-testing activity.', 'lm-308-security' ),
                        $window_total,
                        $this->platform_label()
                    ),
                    'commerce_payment_spike'
                );
            }
        }
    }

    /**
     * Throttle new customer signups: max 3 per IP per hour.
     */
    protected function throttle_signup( $max_per_hour = 3, $block_minutes = 60 ) {
        $ip  = LM308_Logger::client_ip();
        if ( $ip === '0.0.0.0' ) return false;

        $key   = 'lm308_su_' . md5( $ip );
        $count = (int) get_transient( $key );
        $count++;
        set_transient( $key, $count, HOUR_IN_SECONDS );

        if ( $count > $max_per_hour ) {
            $this->log_block(
                'commerce_signup_blocked',
                sprintf( 'Signup throttle: %d attempts in 1h from %s', $count, $ip ),
                array( 'count' => $count, 'platform' => $this->platform_id() )
            );
            $this->firewall->block_ip( $ip, $block_minutes, 'Signup throttle (' . $this->platform_id() . ')' );
            return true;
        }
        return false;
    }

    /**
     * Block IPs running too many invalid coupon attempts.
     */
    protected function track_coupon_failure( $max_per_window = 5, $block_minutes = 30 ) {
        $ip = LM308_Logger::client_ip();
        if ( $ip === '0.0.0.0' ) return false;

        $key   = 'lm308_cp_' . md5( $ip );
        $count = (int) get_transient( $key );
        $count++;
        set_transient( $key, $count, 5 * MINUTE_IN_SECONDS );

        if ( $count > $max_per_window ) {
            $this->log_block(
                'commerce_coupon_blocked',
                sprintf( 'Coupon brute-force: %d invalid attempts in 5min from %s', $count, $ip ),
                array( 'count' => $count, 'platform' => $this->platform_id() )
            );
            $this->firewall->block_ip( $ip, $block_minutes, 'Coupon brute-force (' . $this->platform_id() . ')' );
            return true;
        }
        return false;
    }

    /**
     * Helper: log + tag with platform context.
     */
    protected function log_block( $event_type, $message, $context = array() ) {
        $this->logger->log(
            $event_type,
            $message,
            LM308_Logger::SEVERITY_WARNING,
            array(
                'ip'      => LM308_Logger::client_ip(),
                'context' => array_merge( $context, array( 'platform' => $this->platform_id() ) ),
            )
        );
    }

    /**
     * Helper: log fraud block (critical).
     */
    protected function log_fraud_block( $message, $context = array() ) {
        $this->logger->log(
            'commerce_fraud_blocked',
            $message,
            LM308_Logger::SEVERITY_CRITICAL,
            array(
                'ip'      => LM308_Logger::client_ip(),
                'context' => array_merge( $context, array( 'platform' => $this->platform_id() ) ),
            )
        );
        $this->alerts->send(
            __( 'Order fraud blocked', 'lm-308-security' ),
            sprintf(
                /* translators: 1: detail, 2: platform */
                __( "An order was blocked on %2\$s for suspected fraud:\n\n%1\$s\n\nThe order was rejected before it was created.", 'lm-308-security' ),
                $message,
                $this->platform_label()
            ),
            'commerce_fraud_blocked'
        );
    }
}
