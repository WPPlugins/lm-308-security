<?php
/**
 * WP Simple Pay adapter.
 *
 * Simple Pay creates standalone Stripe checkout forms. There's no cart,
 * no coupon system in the free version, and Stripe handles all pricing
 * server-side via the Payment Intent API — so price tampering protection
 * is moot (Stripe rejects mismatched amounts on its end).
 *
 * What we CAN protect:
 *   - Form submission rate limits (card-testing across one form)
 *   - Payment failure spikes
 *   - IP velocity (one IP firing many successful payments)
 *
 * Hooks reference: https://docs.wpsimplepay.com/articles/developer-hooks-actions-and-filters/
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Adapter_SimplePay extends LM308_Commerce_Adapter {

    public static function is_active() {
        return class_exists( 'SimplePay\\Core\\Plugin' )
            || function_exists( 'simpay_get_plugin' )
            || defined( 'SIMPLE_PAY_VERSION' );
    }

    public function platform_id() { return 'simplepay'; }
    public function platform_label() { return 'WP Simple Pay'; }

    public function supported_protections() {
        return array(
            'checkout_rate_limit',
            'payment_failures',
            'ip_velocity',
            // No price_tampering — Stripe enforces server-side
            // No signup_throttle — Simple Pay doesn't create accounts
            // No coupon_brute_force — no coupon system in core
            // No refund_abuse — refunds happen in Stripe dashboard, no hook
            // No api_rate_limit — Simple Pay AJAX endpoints aren't predictable
        );
    }

    protected function register_hooks() {
        // Simple Pay fires this AJAX action before creating the Payment Intent.
        // We can intervene to rate-limit submissions per IP.
        add_action( 'wp_ajax_nopriv_simpay_create_payment_intent', array( $this, 'on_payment_intent' ), 1 );
        add_action( 'wp_ajax_simpay_create_payment_intent',        array( $this, 'on_payment_intent' ), 1 );

        // Subscriptions in Simple Pay Pro use a different AJAX action.
        add_action( 'wp_ajax_nopriv_simpay_create_subscription', array( $this, 'on_payment_intent' ), 1 );
        add_action( 'wp_ajax_simpay_create_subscription',        array( $this, 'on_payment_intent' ), 1 );

        // Payment succeeded — for IP velocity tracking.
        add_action( 'simpay_charge_created',          array( $this, 'on_payment_success' ), 10, 2 );
        add_action( 'simpay_after_payment_succeeded', array( $this, 'on_payment_success' ), 10, 2 );

        // Payment failed.
        add_action( 'simpay_after_payment_failed',   array( $this, 'on_payment_failed' ), 10, 1 );
        add_action( 'simpay_payment_failed',         array( $this, 'on_payment_failed' ), 10, 1 );
    }

    public function on_payment_intent() {
        if ( ! $this->is_enabled( 'checkout_rate_limit' ) ) return;
        if ( $this->rate_limit_checkout() ) {
            // Halt the AJAX request before it ever hits Stripe.
            wp_send_json_error( array(
                'message' => __( 'Too many submission attempts. Please wait a few minutes and try again.', 'lm-308-security' ),
            ), 429 );
        }
    }

    public function on_payment_success( $intent = null, $form = null ) {
        if ( ! $this->is_enabled( 'ip_velocity' ) ) return;

        $ip = LM308_Logger::client_ip();
        if ( ! $ip || $ip === '0.0.0.0' ) return;

        // Track successful payments per IP in a 1-hour window.
        // Unlike Woo / EDD, Simple Pay doesn't store IPs in its own tables
        // (Stripe Radar handles that). So we use our own counter.
        $key   = 'lm308_simpay_ip_' . md5( $ip );
        $count = (int) get_transient( $key );
        $count++;
        set_transient( $key, $count, HOUR_IN_SECONDS );

        if ( $count >= 5 ) {
            $this->logger->log(
                'commerce_ip_velocity',
                sprintf( 'Simple Pay: %d successful payments from IP %s in last hour', $count, $ip ),
                LM308_Logger::SEVERITY_WARNING,
                array(
                    'ip'      => $ip,
                    'context' => array(
                        'count'    => $count,
                        'platform' => 'simplepay',
                    ),
                )
            );
            $this->alerts->send(
                __( 'Payment velocity from single IP', 'lm-308-security' ),
                sprintf(
                    /* translators: 1: count, 2: IP */
                    __( '%1$d successful Stripe payments from %2$s in the last hour. Review in your Stripe dashboard.', 'lm-308-security' ),
                    $count, $ip
                ),
                'commerce_ip_simpay_' . $ip
            );
        }
    }

    public function on_payment_failed( $payment = null ) {
        if ( ! $this->is_enabled( 'payment_failures' ) ) return;
        $this->record_payment_failure( array( 'platform' => 'simplepay' ) );
    }
}
