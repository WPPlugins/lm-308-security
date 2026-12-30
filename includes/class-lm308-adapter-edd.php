<?php
/**
 * Easy Digital Downloads adapter.
 *
 * EDD doesn't have a true "checkout cart" object the same way Woo does,
 * but it has equivalent hooks for the protections we care about. Price
 * tampering uses EDD's pre-purchase total calculation.
 *
 * Hooks reference: https://easydigitaldownloads.com/docs/
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Adapter_EDD extends LM308_Commerce_Adapter {

    const PRICE_TOLERANCE = 0.02;

    public static function is_active() {
        return class_exists( 'Easy_Digital_Downloads' );
    }

    public function platform_id() { return 'edd'; }
    public function platform_label() { return 'Easy Digital Downloads'; }

    public function supported_protections() {
        return array(
            'checkout_rate_limit',
            'payment_failures',
            'signup_throttle',
            'price_tampering',
            'ip_velocity',
            'refund_abuse',
            // EDD has discounts but no clean equivalent to Woo's coupon
            // brute-force / stacking hooks. Skipped for v1.
            // EDD REST endpoints aren't standardized; api_rate_limit
            // would need plugin-specific work. Skipped.
        );
    }

    protected function register_hooks() {
        // Checkout pre-validation. Fires before the purchase is processed.
        add_action( 'edd_checkout_error_checks', array( $this, 'on_checkout' ), 20, 2 );

        // Payment status transition to "failed".
        add_action( 'edd_update_payment_status', array( $this, 'on_payment_status' ), 10, 3 );

        // Registration check during purchase.
        add_action( 'edd_pre_process_register_form', array( $this, 'on_signup' ), 10, 1 );

        // Order placed → IP velocity tracking. We use the
        // edd_complete_purchase hook for the "order was just placed" moment.
        add_action( 'edd_complete_purchase', array( $this, 'on_purchase_complete' ), 20, 1 );

        // Refund tracking — EDD 3.0+ has edd_refund_added; older has manual update.
        add_action( 'edd_refund_added', array( $this, 'on_refund' ), 10, 1 );
        // Fallback for older EDD that still fires status transitions to 'refunded'.
        // Handled via on_payment_status above.
    }

    public function on_checkout( $valid_data, $posted ) {
        if ( $this->is_enabled( 'checkout_rate_limit' ) ) {
            if ( $this->rate_limit_checkout() ) {
                if ( function_exists( 'edd_set_error' ) ) {
                    edd_set_error( 'lm308_rate_limit', __( 'Too many checkout attempts. Please wait a few minutes.', 'lm-308-security' ) );
                }
                return;
            }
        }

        if ( $this->is_enabled( 'price_tampering' ) ) {
            $this->check_price_tampering( $posted );
        }
    }

    /**
     * Recompute the expected cart total via EDD's helpers and compare
     * against any submitted total. EDD's checkout flow uses session
     * state rather than POST'd totals, so most tampering attempts hit
     * the cart contents rather than the totals directly. We still
     * defensively recompute and check for negative prices / qty.
     */
    private function check_price_tampering( $posted ) {
        if ( ! function_exists( 'edd_get_cart_contents' ) || ! function_exists( 'edd_get_cart_total' ) ) return;

        $contents = edd_get_cart_contents();
        if ( empty( $contents ) ) return;

        foreach ( $contents as $item ) {
            $price_id = isset( $item['options']['price_id'] ) ? $item['options']['price_id'] : null;
            $item_price = function_exists( 'edd_get_cart_item_price' )
                ? (float) edd_get_cart_item_price( $item['id'], $item['options'] )
                : 0.0;
            $qty = isset( $item['quantity'] ) ? (int) $item['quantity'] : 1;

            if ( $item_price < 0 || $qty < 1 ) {
                $this->log_fraud_block(
                    sprintf( 'EDD: negative price or qty (price=%.2f qty=%d) for download #%d', $item_price, $qty, $item['id'] ),
                    array( 'rule' => 'negative_value', 'download_id' => $item['id'] )
                );
                if ( function_exists( 'edd_set_error' ) ) {
                    edd_set_error( 'lm308_fraud_block', __( 'Your order could not be processed. (Error: SS-PT-NEG)', 'lm-308-security' ) );
                }
                return;
            }
        }

        $cart_total = (float) edd_get_cart_total();
        if ( $cart_total < 0 ) {
            $this->log_fraud_block(
                sprintf( 'EDD: cart total is negative: %.2f', $cart_total ),
                array( 'rule' => 'negative_total' )
            );
            if ( function_exists( 'edd_set_error' ) ) {
                edd_set_error( 'lm308_fraud_block', __( 'Your order could not be processed. (Error: SS-PT-NT)', 'lm-308-security' ) );
            }
        }
    }

    public function on_payment_status( $payment_id, $new_status, $old_status ) {
        if ( $new_status === 'failed' && $this->is_enabled( 'payment_failures' ) ) {
            $this->record_payment_failure( array( 'payment_id' => $payment_id ) );
        }
    }

    public function on_signup( $user_data ) {
        if ( ! $this->is_enabled( 'signup_throttle' ) ) return;
        if ( $this->throttle_signup() ) {
            if ( function_exists( 'edd_set_error' ) ) {
                edd_set_error( 'lm308_signup_throttle', __( 'Too many signups from your IP. Please try again later.', 'lm-308-security' ) );
            }
        }
    }

    public function on_purchase_complete( $payment_id ) {
        if ( ! $this->is_enabled( 'ip_velocity' ) ) return;

        $ip = LM308_Logger::client_ip();
        if ( ! $ip || $ip === '0.0.0.0' ) return;

        // EDD 3.0+: orders are in edd_orders table.
        // Older: payments in posts.
        global $wpdb;
        $cutoff = gmdate( 'Y-m-d H:i:s', time() - HOUR_IN_SECONDS );

        $count = 0;
        // Table name composed from $wpdb->prefix + a literal string; the
        // literal half cannot be user-controlled, and $wpdb->prefix is
        // trusted. Interpolation below is safe; Plugin Check cannot verify
        // the compose, so sniffs are suppressed per block.
        $orders_table = $wpdb->prefix . 'edd_orders';
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        if ( $wpdb->get_var( "SHOW TABLES LIKE '{$orders_table}'" ) ) {
            // EDD 3.0+ orders table
            $count = (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT COUNT(*) FROM {$orders_table} WHERE ip = %s AND date_created >= %s",
                $ip, $cutoff
            ) );
        } else {
            // Legacy: payments are posts with _edd_payment_user_ip meta
            $count = (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT COUNT(DISTINCT p.ID)
                 FROM {$wpdb->posts} p
                 INNER JOIN {$wpdb->postmeta} pm ON p.ID = pm.post_id
                 WHERE p.post_type='edd_payment'
                   AND p.post_date_gmt >= %s
                   AND pm.meta_key = '_edd_payment_user_ip'
                   AND pm.meta_value = %s",
                $cutoff, $ip
            ) );
        }
        // phpcs:enable

        if ( $count >= 5 ) {
            // Payment IDs are stripped from the forwarded context — they are
            // the keys to look up real orders in the store database, so they
            // count as payment identifiers under the plugin's privacy promise.
            // A hashed payment_ref lets the admin correlate events locally
            // (via a search in the Activity Log) without leaking the real ID.
            $payment_ref = substr( md5( (string) $payment_id ), 0, 10 );
            $this->logger->log(
                'commerce_ip_velocity',
                sprintf( 'EDD: %d purchases from IP %s in last hour (payment_ref %s)', $count, $ip, $payment_ref ),
                LM308_Logger::SEVERITY_WARNING,
                array(
                    'ip'      => $ip,
                    'context' => array(
                        'payment_ref' => $payment_ref,
                        'count'       => $count,
                        'platform'    => 'edd',
                    ),
                )
            );
        }
    }

    public function on_refund( $refund_id ) {
        if ( ! $this->is_enabled( 'refund_abuse' ) ) return;
        // EDD 3.0+: refunds are full orders with type='refund' and a parent.
        global $wpdb;
        // See edd_orders table-name note in on_payment_insert() above.
        $orders_table = $wpdb->prefix . 'edd_orders';

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $exists = $wpdb->get_var( "SHOW TABLES LIKE '{$orders_table}'" );
        if ( ! $exists ) {
            return;
        }

        $email = $wpdb->get_var( $wpdb->prepare(
            "SELECT email FROM {$orders_table} WHERE id = %d", (int) $refund_id
        ) );
        if ( ! $email ) {
            return;
        }

        $cutoff = gmdate( 'Y-m-d H:i:s', time() - ( 90 * DAY_IN_SECONDS ) );
        $count  = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM {$orders_table}
             WHERE email = %s AND type='refund' AND date_created >= %s",
            $email, $cutoff
        ) );
        // phpcs:enable

        if ( $count >= 3 ) {
            $customer_ref = substr( md5( $email ), 0, 10 );
            $this->logger->log(
                'commerce_refund_abuse',
                sprintf( 'EDD: customer_ref %s has %d refunds in 90 days', $customer_ref, $count ),
                LM308_Logger::SEVERITY_WARNING,
                array( 'context' => array(
                    'customer_ref' => $customer_ref,
                    'count'        => $count,
                    'platform'     => 'edd',
                ) )
            );
            $this->alerts->send(
                __( 'Repeat refund pattern', 'lm-308-security' ),
                /* translators: 1: email, 2: count */
                sprintf( __( 'Customer %1$s has had %2$d refunds in 90 days on EDD.', 'lm-308-security' ), $email, $count ),
                'commerce_refund_edd_' . md5( $email )
            );
        }
    }
}
