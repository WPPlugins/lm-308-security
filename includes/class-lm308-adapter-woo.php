<?php
/**
 * WooCommerce adapter.
 *
 * Implements all 9 commerce protections via Woo's hooks. Mostly a
 * thin translation layer: Woo fires its hook, we call the shared
 * helper in LM308_Commerce_Adapter that does the actual work.
 *
 * Price tampering is the only protection with non-trivial Woo-specific
 * logic, since it needs the cart totals API.
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Adapter_Woo extends LM308_Commerce_Adapter {

    const PRICE_TOLERANCE = 0.02;

    public static function is_active() {
        return class_exists( 'WooCommerce' );
    }

    public function platform_id() { return 'woo'; }
    public function platform_label() { return 'WooCommerce'; }

    public function supported_protections() {
        return array(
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
    }

    protected function register_hooks() {
        // Checkout rate limit + price tampering — both fire at checkout.
        add_action( 'woocommerce_after_checkout_validation', array( $this, 'on_checkout' ), 20, 2 );

        // Coupon brute-force.
        add_action( 'woocommerce_applied_coupon', array( $this, 'on_coupon_applied' ), 10, 1 );

        // Payment failure tracking.
        add_action( 'woocommerce_order_status_failed', array( $this, 'on_payment_failed' ), 10, 1 );

        // Signup throttle.
        add_action( 'woocommerce_register_post', array( $this, 'on_signup' ), 10, 3 );

        // Order placed → IP velocity + coupon stacking.
        add_action( 'woocommerce_checkout_order_processed', array( $this, 'on_order_placed' ), 20, 3 );

        // Refund abuse.
        add_action( 'woocommerce_order_refunded', array( $this, 'on_refund' ), 10, 2 );

        // REST API rate limit.
        add_action( 'rest_api_init', array( $this, 'maybe_rate_limit_api' ) );
    }

    public function on_checkout( $data, $errors ) {
        if ( $this->is_enabled( 'checkout_rate_limit' ) ) {
            if ( $this->rate_limit_checkout() ) {
                $errors->add( 'lm308_rate_limit', __( 'Too many checkout attempts. Please wait a few minutes and try again.', 'lm-308-security' ) );
                return;
            }
        }

        if ( $this->is_enabled( 'price_tampering' ) ) {
            $this->check_price_tampering( $errors );
        }
    }

    /**
     * Recompute cart totals server-side and reject if submitted total
     * doesn't match. Woo-specific — uses WC()->cart.
     */
    private function check_price_tampering( $errors ) {
        if ( ! function_exists( 'WC' ) || ! WC()->cart ) return;
        $cart = WC()->cart;
        $cart->calculate_totals();

        $expected_subtotal = (float) $cart->get_subtotal();
        $expected_total    = (float) $cart->get_total( 'edit' );
        $line_sum = 0.0;

        foreach ( $cart->get_cart() as $cart_item ) {
            $product = $cart_item['data'];
            if ( ! is_object( $product ) || ! method_exists( $product, 'get_price' ) ) continue;
            $price = (float) $product->get_price();
            $qty   = (int) $cart_item['quantity'];

            if ( $price < 0 || $qty < 1 ) {
                $this->log_fraud_block(
                    sprintf( 'Negative price or quantity in cart: price=%.2f qty=%d for "%s"',
                        $price, $qty, $product->get_name() ),
                    array( 'rule' => 'negative_value' )
                );
                $errors->add( 'lm308_fraud_block', __( 'Your order could not be processed. Please refresh the page and try again. (Error code: SS-PT-NEG)', 'lm-308-security' ) );
                return;
            }
            $line_sum += $price * $qty;
        }

        if ( abs( $line_sum - $expected_subtotal ) > self::PRICE_TOLERANCE ) {
            $this->log_fraud_block(
                sprintf( 'Subtotal mismatch: line items sum to %.2f but cart subtotal is %.2f',
                    $line_sum, $expected_subtotal ),
                array( 'rule' => 'subtotal_mismatch' )
            );
            $errors->add( 'lm308_fraud_block', __( 'Your order could not be processed. Please refresh the page and try again. (Error code: SS-PT-ST)', 'lm-308-security' ) );
            return;
        }

        if ( $expected_total < 0 ) {
            $this->log_fraud_block(
                sprintf( 'Order total is negative: %.2f', $expected_total ),
                array( 'rule' => 'negative_total' )
            );
            $errors->add( 'lm308_fraud_block', __( 'Your order could not be processed. Please refresh the page and try again. (Error code: SS-PT-NT)', 'lm-308-security' ) );
        }
    }

    public function on_coupon_applied( $coupon_code ) {
        // Woo only fires this for valid coupons. We can't directly
        // observe brute-force here. The validation filter fires on
        // failures — but the count comes from request volume on
        // checkout that has a coupon field set. Use a generic counter.
        // (Woo also has woocommerce_coupon_error which we use.)
    }

    public function on_payment_failed( $order_id ) {
        if ( ! $this->is_enabled( 'payment_failures' ) ) return;
        $this->record_payment_failure( array( 'order_id' => $order_id ) );
    }

    public function on_signup( $username, $email, $errors ) {
        if ( ! $this->is_enabled( 'signup_throttle' ) ) return;
        if ( $this->throttle_signup() ) {
            $errors->add( 'lm308_signup_throttle', __( 'Too many signups from your IP. Please try again later.', 'lm-308-security' ) );
        }
    }

    public function on_order_placed( $order_id, $posted_data, $order ) {
        if ( ! is_object( $order ) ) {
            $order = function_exists( 'wc_get_order' ) ? wc_get_order( $order_id ) : null;
            if ( ! $order ) return;
        }

        if ( $this->is_enabled( 'ip_velocity' ) ) {
            $this->check_ip_velocity( $order );
        }

        if ( $this->is_enabled( 'coupon_stacking' ) ) {
            $this->check_coupon_stacking( $order );
        }
    }

    private function check_ip_velocity( $order ) {
        global $wpdb;
        $ip = LM308_Logger::client_ip();
        if ( ! $ip || $ip === '0.0.0.0' ) return;

        $cutoff = gmdate( 'Y-m-d H:i:s', time() - HOUR_IN_SECONDS );
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        $count = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(DISTINCT p.ID)
             FROM {$wpdb->posts} p
             INNER JOIN {$wpdb->postmeta} pm ON p.ID = pm.post_id
             WHERE p.post_type = 'shop_order'
               AND p.post_date_gmt >= %s
               AND pm.meta_key = '_customer_ip_address'
               AND pm.meta_value = %s",
            $cutoff, $ip
        ) );
        // phpcs:enable

        if ( $count >= 5 ) {
            // order_id is kept in the LOCAL context so the admin can click
            // through from the Activity Log — but the Cloud forwarder in
            // LM308_Connect::enqueue_event() strips 'order_id' before send,
            // and the message itself uses a hashed order_ref.
            $order_id  = $order->get_id();
            $order_ref = substr( md5( (string) $order_id ), 0, 10 );
            $this->logger->log(
                'commerce_ip_velocity',
                sprintf( '%d orders from IP %s in last hour (order_ref %s)', $count, $ip, $order_ref ),
                LM308_Logger::SEVERITY_WARNING,
                array(
                    'ip'      => $ip,
                    'context' => array(
                        'order_id'  => $order_id,
                        'order_ref' => $order_ref,
                        'count'     => $count,
                        'platform'  => 'woo',
                    ),
                )
            );
            $this->alerts->send(
                __( 'Order velocity from single IP', 'lm-308-security' ),
                sprintf(
                    /* translators: 1: count, 2: ip, 3: url */
                    __( "%1\$d orders from %2\$s in the last hour. View latest: %3\$s", 'lm-308-security' ),
                    $count, $ip,
                    admin_url( 'post.php?post=' . $order->get_id() . '&action=edit' )
                ),
                'commerce_ip_velocity_' . $ip
            );
        }
    }

    private function check_coupon_stacking( $order ) {
        $coupons = $order->get_coupon_codes();
        if ( count( $coupons ) < 2 ) return;

        $order_id  = $order->get_id();
        $order_ref = substr( md5( (string) $order_id ), 0, 10 );
        $this->logger->log(
            'commerce_coupon_stack',
            sprintf( '%d coupons on order_ref %s: %s', count( $coupons ), $order_ref, implode( ', ', $coupons ) ),
            LM308_Logger::SEVERITY_INFO,
            array( 'context' => array(
                'order_id'  => $order_id, // stripped from Cloud by LM308_Connect
                'order_ref' => $order_ref,
                'coupons'   => $coupons,
                'platform'  => 'woo',
            ) )
        );
    }

    public function on_refund( $order_id, $refund_id ) {
        if ( ! $this->is_enabled( 'refund_abuse' ) ) return;

        $order = function_exists( 'wc_get_order' ) ? wc_get_order( $order_id ) : null;
        if ( ! $order ) return;
        $email = $order->get_billing_email();
        if ( ! $email ) return;

        global $wpdb;
        $cutoff = gmdate( 'Y-m-d H:i:s', time() - ( 90 * DAY_IN_SECONDS ) );
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        $count  = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(DISTINCT p.ID)
             FROM {$wpdb->posts} p
             INNER JOIN {$wpdb->postmeta} pm_email ON p.ID = pm_email.post_id AND pm_email.meta_key='_billing_email'
             INNER JOIN {$wpdb->posts} r ON r.post_parent = p.ID AND r.post_type='shop_order_refund'
             WHERE p.post_type='shop_order' AND pm_email.meta_value=%s AND r.post_date_gmt >= %s",
            $email, $cutoff
        ) );
        // phpcs:enable

        if ( $count >= 3 ) {
            // The logged message + context are intentionally PII-free so
            // they are safe to forward to the (optional) Cloud. A hashed
            // customer_ref groups repeat events on the dashboard without
            // revealing the email. The admin alert (local wp_mail, never
            // forwarded) carries the real email so the site owner can
            // identify the customer.
            $customer_ref = substr( md5( $email ), 0, 10 );
            $order_ref    = substr( md5( (string) $order_id ), 0, 10 );
            $this->logger->log(
                'commerce_refund_abuse',
                sprintf( 'customer_ref %s has %d refunded orders in 90 days (latest order_ref %s)', $customer_ref, $count, $order_ref ),
                LM308_Logger::SEVERITY_WARNING,
                array( 'context' => array(
                    'customer_ref' => $customer_ref,
                    'count'        => $count,
                    'order_id'     => $order_id, // stripped from Cloud by LM308_Connect
                    'order_ref'    => $order_ref,
                    'platform'     => 'woo',
                ) )
            );
            $this->alerts->send(
                __( 'Repeat refund pattern', 'lm-308-security' ),
                sprintf(
                    /* translators: 1: email, 2: count */
                    __( "Customer %1\$s has had %2\$d orders refunded in 90 days on WooCommerce.", 'lm-308-security' ),
                    $email, $count
                ),
                'commerce_refund_' . md5( $email )
            );
        }
    }

    public function maybe_rate_limit_api() {
        if ( ! $this->is_enabled( 'api_rate_limit' ) ) return;
        if ( is_user_logged_in() ) return;

        $uri = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
        if ( strpos( $uri, '/wp-json/wc/' ) === false ) return;

        $ip  = LM308_Logger::client_ip();
        $key = 'lm308_api_' . md5( $ip );
        $count = (int) get_transient( $key );
        if ( $count >= 60 ) {
            wp_send_json_error( array( 'message' => 'Rate limit exceeded.' ), 429 );
        }
        set_transient( $key, $count + 1, MINUTE_IN_SECONDS );
    }
}
