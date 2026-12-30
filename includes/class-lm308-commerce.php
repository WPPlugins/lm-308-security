<?php
/**
 * Commerce coordinator.
 *
 * Detects which e-commerce / payment plugins are active on this site
 * and instantiates the matching adapter classes. Each adapter is a
 * subclass of LM308_Commerce_Adapter and binds its own platform hooks.
 *
 * The coordinator itself owns no protection logic — it only routes and
 * aggregates.
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Commerce {

    /** @var LM308_Commerce_Adapter[] indexed by platform_id */
    private $adapters = array();

    /** @var LM308_Logger */
    private $logger;
    /** @var LM308_Alerts */
    private $alerts;
    /** @var LM308_Firewall */
    private $firewall;

    /**
     * Adapter classes to consider. Each must implement is_active().
     * Order matters only for UI presentation — all active adapters run.
     */
    private $known_adapters = array(
        'LM308_Adapter_Woo',
        'LM308_Adapter_EDD',
        'LM308_Adapter_MemberPress',
        'LM308_Adapter_SimplePay',
    );

    public function __construct( LM308_Logger $logger, LM308_Alerts $alerts, LM308_Firewall $firewall ) {
        $this->logger   = $logger;
        $this->alerts   = $alerts;
        $this->firewall = $firewall;

        foreach ( $this->known_adapters as $class ) {
            if ( $class::is_active() ) {
                $adapter = new $class( $logger, $alerts, $firewall );
                $this->adapters[ $adapter->platform_id() ] = $adapter;
            }
        }
    }

    /**
     * Any e-commerce platform active?
     */
    public function has_any() {
        return ! empty( $this->adapters );
    }

    /**
     * Map of platform_id → adapter.
     */
    public function adapters() {
        return $this->adapters;
    }

    /**
     * Aggregated stats across all platforms.
     */
    public function aggregate_stats_24h() {
        $totals = array(
            'checkout_blocked' => 0,
            'payment_failed'   => 0,
            'coupon_blocked'   => 0,
            'signup_blocked'   => 0,
            'fraud_blocked'    => 0,
            'ip_velocity'      => 0,
            'refund_abuse'     => 0,
        );
        foreach ( $this->adapters as $adapter ) {
            foreach ( $adapter->stats_24h() as $k => $v ) {
                if ( isset( $totals[ $k ] ) ) $totals[ $k ] += (int) $v;
            }
        }
        return $totals;
    }

    /**
     * Get a single adapter by platform_id, or null.
     */
    public function get( $platform_id ) {
        return $this->adapters[ $platform_id ] ?? null;
    }

    /**
     * Static catalog of known platforms (for the "Available platforms" UI).
     * Returns array of [platform_id, label, active]
     */
    public static function platforms_catalog() {
        return array(
            array( 'id' => 'woo',         'label' => 'WooCommerce',   'active' => class_exists( 'WooCommerce' ),                   'install' => 'https://wordpress.org/plugins/woocommerce/' ),
            array( 'id' => 'edd',         'label' => 'Easy Digital Downloads', 'active' => class_exists( 'Easy_Digital_Downloads' ), 'install' => 'https://wordpress.org/plugins/easy-digital-downloads/' ),
            array( 'id' => 'memberpress', 'label' => 'MemberPress',   'active' => defined( 'MEPR_VERSION' ),                       'install' => 'https://memberpress.com/' ),
            array( 'id' => 'simplepay',   'label' => 'WP Simple Pay', 'active' => class_exists( 'SimplePay\\Core\\Plugin' ) || function_exists( 'simpay_get_plugin' ), 'install' => 'https://wordpress.org/plugins/stripe/' ),
        );
    }
}
