<?php
/**
 * MemberPress adapter.
 *
 * MemberPress is subscription-based — no traditional "cart" to tamper
 * with. Most price manipulation isn't possible because subscription
 * prices are set server-side per membership. We focus on:
 *   - Signup throttle (account creation)
 *   - Payment failure spikes (failed renewals signal card-testing)
 *   - Refund abuse (chargebacks / disputes)
 *
 * Hooks reference: https://docs.memberpress.com/article/295-hooks-and-filters
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Adapter_MemberPress extends LM308_Commerce_Adapter {

    public static function is_active() {
        return defined( 'MEPR_VERSION' );
    }

    public function platform_id() { return 'memberpress'; }
    public function platform_label() { return 'MemberPress'; }

    public function supported_protections() {
        return array(
            'checkout_rate_limit',
            'payment_failures',
            'signup_throttle',
            'refund_abuse',
            // No price_tampering — subscription prices are server-set
            // No coupon_brute_force — MP coupons are less attack-prone
            // No ip_velocity — subscriptions don't have a per-IP signal that's useful
            // No api_rate_limit — MP doesn't expose unauthenticated commerce REST
        );
    }

    protected function register_hooks() {
        // Checkout rate limiting fires when MP processes a new transaction.
        add_action( 'mepr-pre-checkout', array( $this, 'on_checkout' ), 10, 0 );

        // Payment failed (subscription renewal or initial charge).
        add_action( 'mepr-transaction-status-failed',  array( $this, 'on_payment_failed' ), 10, 1 );
        add_action( 'mepr-subscription-transition-status', array( $this, 'on_subscription_status' ), 10, 3 );

        // New user signup during MP registration.
        add_action( 'mepr-process-signup', array( $this, 'on_signup' ), 10, 4 );

        // Refund.
        add_action( 'mepr-transaction-refunded', array( $this, 'on_refund' ), 10, 1 );
    }

    public function on_checkout() {
        if ( ! $this->is_enabled( 'checkout_rate_limit' ) ) return;
        if ( $this->rate_limit_checkout() ) {
            // MemberPress has no clean error-return for pre-checkout. We
            // use the firewall block to halt the request via 403.
            // The IP is now blocked; subsequent requests will be denied
            // by the firewall on the next page load.
            wp_die(
                esc_html__( 'Too many checkout attempts. Please wait a few minutes and try again.', 'lm-308-security' ),
                esc_html__( 'Rate limit', 'lm-308-security' ),
                array( 'response' => 429 )
            );
        }
    }

    public function on_payment_failed( $transaction ) {
        if ( ! $this->is_enabled( 'payment_failures' ) ) return;
        $this->record_payment_failure( array( 'transaction_id' => is_object( $transaction ) ? $transaction->id : null ) );
    }

    public function on_subscription_status( $old_status, $new_status, $subscription ) {
        if ( $new_status === 'failed' || $new_status === 'pending' ) {
            if ( $this->is_enabled( 'payment_failures' ) ) {
                $this->record_payment_failure( array(
                    'subscription_id' => is_object( $subscription ) ? $subscription->id : null,
                    'status'          => $new_status,
                ) );
            }
        }
    }

    public function on_signup( $txn, $errors, $user, $product ) {
        if ( ! $this->is_enabled( 'signup_throttle' ) ) return;
        if ( $this->throttle_signup() ) {
            // wp_die is the cleanest way; MP doesn't have a unified error path.
            wp_die(
                esc_html__( 'Too many signups from your IP. Please try again later.', 'lm-308-security' ),
                esc_html__( 'Signup throttled', 'lm-308-security' ),
                array( 'response' => 429 )
            );
        }
    }

    public function on_refund( $transaction ) {
        if ( ! $this->is_enabled( 'refund_abuse' ) ) return;
        if ( ! is_object( $transaction ) ) return;

        // Get the user's email from the transaction.
        $email = '';
        if ( ! empty( $transaction->user_id ) ) {
            $user = get_userdata( $transaction->user_id );
            if ( $user ) $email = $user->user_email;
        }
        if ( ! $email ) return;

        // Count refund transactions for this user in the last 90 days.
        global $wpdb;
        // Table name composed from $wpdb->prefix + literal — safe.
        $mepr_txn_table = $wpdb->prefix . 'mepr_transactions';
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        if ( ! $wpdb->get_var( "SHOW TABLES LIKE '{$mepr_txn_table}'" ) ) {
            // phpcs:enable
            return;
        }

        $cutoff = gmdate( 'Y-m-d H:i:s', time() - ( 90 * DAY_IN_SECONDS ) );
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $count  = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM {$mepr_txn_table}
             WHERE user_id = %d AND status = 'refunded' AND created_at >= %s",
            (int) $transaction->user_id, $cutoff
        ) );
        // phpcs:enable

        if ( $count >= 3 ) {
            $customer_ref = substr( md5( $email ), 0, 10 );
            $this->logger->log(
                'commerce_refund_abuse',
                sprintf( 'MemberPress: customer_ref %s has %d refunded transactions in 90 days', $customer_ref, $count ),
                LM308_Logger::SEVERITY_WARNING,
                array( 'context' => array(
                    'customer_ref' => $customer_ref,
                    'count'        => $count,
                    'platform'     => 'memberpress',
                ) )
            );
            $this->alerts->send(
                __( 'Repeat refund pattern', 'lm-308-security' ),
                /* translators: 1: email, 2: count */
                sprintf( __( 'Member %1$s has had %2$d refunds in 90 days on MemberPress.', 'lm-308-security' ), $email, $count ),
                'commerce_refund_mp_' . md5( $email )
            );
        }
    }
}
