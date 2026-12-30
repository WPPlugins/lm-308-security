<?php
/**
 * LM 308 Security — Connect module.
 *
 * Talks to the LM 308 Security proxy site (e.g. https://gridsecure.example.com).
 * The plugin holds only an opaque API key — no Supabase credentials.
 *
 * Endpoints called:
 *   POST /api/heartbeat       — hourly profile + stats push
 *   POST /api/events          — every 5 min, batched event ship
 *   GET  /api/commands        — every 5 min, pull queued commands
 *   POST /api/commands/ack    — report command outcome
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Connect {

    const QUEUE_MAX = 500;
    const BATCH_MAX = 50;

    /** @var LM308_Logger */
    private $logger;
    /** @var LM308_Core */
    private $core;

    /** Forwardable event types — info-level noise excluded. */
    private $forward_types = array(
        'login_failed', 'login_lockout', 'login_success', 'admin_login',
        'auto_block', 'manual_block', 'manual_unblock',
        'firewall_xmlrpc', 'firewall_user_enum', 'firewall_bad_ua', 'firewall_pattern',
        'file_changes', 'file_baseline',
        'woo_checkout_blocked', 'woo_payment_failed', 'woo_payment_spike',
        'woo_coupon_blocked', 'woo_signup_blocked', 'woo_api_throttled',
        'login_hide_enabled', 'login_hide_probe',
        'health_scan',
        'fraud_price_tamper', 'fraud_velocity_ip', 'fraud_refund_abuse', 'fraud_coupon_stack',
        'commerce_checkout_blocked', 'commerce_payment_failed', 'commerce_coupon_blocked',
        'commerce_signup_blocked', 'commerce_fraud_blocked', 'commerce_ip_velocity',
        'commerce_refund_abuse', 'commerce_coupon_stack',
        'firewall_advanced',
        'malware_found', 'malware_deleted', 'malware_dismissed',
        'spam_blocked',
        'bot_blocked', 'bot_ai_scraper', 'bot_seo_scraper', 'bot_spoofed',
        'bot_behavioral', 'bot_sensitive_probe', 'bot_suspicious',
    );

    public function __construct( LM308_Logger $logger, $core ) {
        $this->logger = $logger;
        $this->core   = $core;

        add_action( 'lm308_supabase_heartbeat', array( $this, 'heartbeat' ) );
        add_action( 'lm308_supabase_poll',      array( $this, 'poll' ) );

        // Self-schedule the proxy crons only when the user has actually connected.
        // Otherwise, two cron jobs would fire forever with no work to do.
        if ( LM308_Settings::connect_configured() ) {
            if ( ! wp_next_scheduled( 'lm308_supabase_heartbeat' ) ) {
                wp_schedule_event( time() + 120, 'hourly', 'lm308_supabase_heartbeat' );
            }
            if ( ! wp_next_scheduled( 'lm308_supabase_poll' ) ) {
                wp_schedule_event( time() + 180, 'lm308_5min', 'lm308_supabase_poll' );
            }
        }
    }

    /**
     * Unschedule the connect crons. Called when the user disconnects.
     */
    public static function unschedule_crons() {
        wp_clear_scheduled_hook( 'lm308_supabase_heartbeat' );
        wp_clear_scheduled_hook( 'lm308_supabase_poll' );
    }

    /**
     * Fields that must never leave the site via the Cloud forwarder.
     *
     * The readme's External Services section promises not to send comment
     * content, comment author emails, post content, uploaded file contents,
     * payment information, or any customer PII. Any log event context key
     * named below is stripped from the forwarded copy, regardless of what
     * the originating module put there. The local event still records the
     * full context (visible on the Activity Log), only the forwarded copy
     * is sanitized.
     *
     * Fields covered:
     *   - author_email, excerpt, content, comment_* — comment PII
     *   - email, customer_email, billing_email — customer identifiers
     *   - payment_id, order_id, transaction_id, refund_id, subscription_id,
     *     invoice_id, charge_id, card_last4, card_brand — payment identifiers
     *   - user_email, user_id (when it points at a store customer rather
     *     than a WP admin)
     */
    private static $forbidden_context_keys = array(
        'author_email', 'excerpt', 'content', 'comment', 'comment_content',
        'email', 'customer_email', 'billing_email', 'user_email',
        'payment_id', 'order_id', 'transaction_id', 'refund_id',
        'subscription_id', 'invoice_id', 'charge_id',
        'card_last4', 'card_brand',
    );

    /**
     * Strip PII keys from an event context array before forwarding.
     *
     * @param mixed $context Associative array or null.
     * @return mixed Same shape, with blocked keys removed.
     */
    private function sanitize_forwarded_context( $context ) {
        if ( ! is_array( $context ) ) return $context;
        foreach ( self::$forbidden_context_keys as $k ) {
            unset( $context[ $k ] );
        }
        return $context;
    }

    /**
     * Observer hook from LM308_Logger.
     */
    public function enqueue_event( $row ) {
        if ( ! LM308_Settings::connect_configured() || ! LM308_Settings::get( 'sb_send_events' ) ) {
            return;
        }
        if ( empty( $row['event_type'] ) || ! in_array( $row['event_type'], $this->forward_types, true ) ) {
            return;
        }
        $queue = (array) LM308_Settings::get( 'sb_event_queue', array() );
        if ( count( $queue ) >= self::QUEUE_MAX ) return;

        // Decode context from JSON if it came back from the DB that way, then
        // strip every forbidden PII key so the forwarded payload carries
        // only non-PII fields. The local row in wp_logs keeps the full
        // context so the Activity Log UI can still show it to the admin.
        $context = isset( $row['context'] ) ? ( is_string( $row['context'] ) ? json_decode( $row['context'], true ) : $row['context'] ) : null;
        $context = $this->sanitize_forwarded_context( $context );

        $queue[] = array(
            'event_time' => isset( $row['event_time'] ) ? $row['event_time'] : current_time( 'mysql' ),
            'event_type' => $row['event_type'],
            'severity'   => (int) ( $row['severity'] ?? 1 ),
            'ip_address' => $row['ip_address'] ?? null,
            'username'   => $row['username'] ?? null,
            'message'    => substr( (string) ( $row['message'] ?? '' ), 0, 1000 ),
            'context'    => $context,
        );
        LM308_Settings::update( array( 'sb_event_queue' => $queue ) );
    }

    public function heartbeat() {
        if ( ! LM308_Settings::connect_configured() ) return;

        $stats = $this->core->logger->stats_24h();
        $payload = array(
            'profile' => array(
                'plugin_version' => LM308_VERSION,
                'wp_version'     => get_bloginfo( 'version' ),
                'php_version'    => phpversion(),
                'site_name'      => get_bloginfo( 'name' ),
            ),
            'stats' => array(
                'events_24h'        => (int) $stats['total'],
                'warnings_24h'      => (int) $stats['warning'],
                'critical_24h'      => (int) $stats['critical'],
                'failed_logins_24h' => (int) $stats['failed_logins'],
                'blocked_ips'       => count( $this->core->firewall->list_blocked( 1000 ) ),
                'files_watched'     => $this->core->file_monitor->file_count(),
                'security_score'    => $this->security_score(),
                'security_grade'    => $this->security_grade(),
            ),
        );

        $resp = $this->post( '/api/heartbeat', $payload );
        if ( ! is_wp_error( $resp ) ) {
            LM308_Settings::update( array( 'sb_last_heartbeat' => current_time( 'mysql' ) ) );
        }
    }

    public function poll() {
        if ( ! LM308_Settings::connect_configured() ) return;
        $this->flush_events();
        $this->pull_commands();
        LM308_Settings::update( array( 'sb_last_poll' => current_time( 'mysql' ) ) );
    }

    public function flush_events() {
        if ( ! LM308_Settings::get( 'sb_send_events' ) ) return;
        $queue = (array) LM308_Settings::get( 'sb_event_queue', array() );
        if ( empty( $queue ) ) return;

        $batches = array_chunk( $queue, self::BATCH_MAX );
        $remaining = array();
        $shipped = 0;
        for ( $i = 0; $i < count( $batches ); $i++ ) {
            if ( $shipped >= 4 ) {
                $remaining = array_merge( $remaining, array_merge( ...array_slice( $batches, $i ) ) );
                break;
            }
            $resp = $this->post( '/api/events', array( 'events' => $batches[ $i ] ) );
            if ( is_wp_error( $resp ) ) {
                $remaining = array_merge( $remaining, array_merge( ...array_slice( $batches, $i ) ) );
                break;
            }
            $shipped++;
        }
        LM308_Settings::update( array( 'sb_event_queue' => $remaining ) );
    }

    public function pull_commands() {
        if ( ! LM308_Settings::get( 'sb_accept_commands' ) ) return;
        $resp = $this->get( '/api/commands' );
        if ( is_wp_error( $resp ) || empty( $resp['commands'] ) ) return;
        foreach ( $resp['commands'] as $cmd ) {
            $this->dispatch_command( $cmd );
        }
    }

    /**
     * Verify the configured API key by calling heartbeat once.
     * Returns true on 200, WP_Error otherwise.
     */
    public function verify() {
        $resp = $this->post( '/api/heartbeat', array(
            'profile' => array( 'plugin_version' => LM308_VERSION ),
            'stats'   => array(),
        ) );
        return is_wp_error( $resp ) ? $resp : true;
    }

    // -----------------------------------------------------------------
    //  Command dispatch — same set as before.
    // -----------------------------------------------------------------

    private function dispatch_command( $cmd ) {
        $id      = isset( $cmd['id'] ) ? (int) $cmd['id'] : 0;
        $command = isset( $cmd['command'] ) ? (string) $cmd['command'] : '';
        $payload = isset( $cmd['payload'] ) && is_array( $cmd['payload'] ) ? $cmd['payload'] : array();
        if ( ! $id || ! $command ) return;

        $result = null; $error = null;
        try {
            switch ( $command ) {
                case 'rebuild_baseline':
                case 'file_scan':
                    $this->core->file_monitor->rebuild_baseline();
                    $result = array( 'files_watched' => $this->core->file_monitor->file_count() );
                    break;
                case 'block_ip':
                    $ip      = (string) ( $payload['ip'] ?? '' );
                    $minutes = (int) ( $payload['minutes'] ?? 0 );
                    $reason  = (string) ( $payload['reason'] ?? 'Admin block' );
                    if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) { $error = 'invalid_ip'; break; }
                    $this->core->firewall->block_ip( $ip, $minutes, $reason, empty( $minutes ) );
                    $this->core->logger->log( 'manual_block', "IP $ip blocked via admin: $reason", LM308_Logger::SEVERITY_INFO );
                    $result = array( 'ip' => $ip, 'permanent' => empty( $minutes ) );
                    break;
                case 'unblock_ip':
                    $ip = (string) ( $payload['ip'] ?? '' );
                    if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) { $error = 'invalid_ip'; break; }
                    $this->core->firewall->unblock_ip( $ip );
                    $this->core->logger->log( 'manual_unblock', "IP $ip unblocked via admin", LM308_Logger::SEVERITY_INFO );
                    $result = array( 'ip' => $ip );
                    break;
                case 'clear_logs':
                    global $wpdb;
                    $logs_table = LM308_DB::table( 'logs' );
                    // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
                    $wpdb->query( "TRUNCATE TABLE `{$logs_table}`" );
                    $result = array( 'cleared' => true );
                    break;
                case 'update_settings':
                    $allowed = array(
                        'login_max_attempts','login_lockout_minutes','login_window_minutes',
                        'firewall_enabled','block_xmlrpc','block_user_enum','block_suspicious_ua','block_sql_patterns',
                        'file_monitor_enabled','alert_on_lockout','alert_on_file_change','alert_on_admin_login',
                        'log_retention_days',
                    );
                    $update = array();
                    foreach ( $allowed as $k ) {
                        if ( array_key_exists( $k, $payload ) ) {
                            $update[ $k ] = is_bool( $payload[ $k ] ) ? (int) $payload[ $k ] : $payload[ $k ];
                        }
                    }
                    if ( empty( $update ) ) { $error = 'no_allowed_fields'; break; }
                    LM308_Settings::update( $update );
                    $result = array( 'updated' => array_keys( $update ) );
                    break;
                default:
                    $error = 'unknown_command';
            }
        } catch ( Exception $e ) {
            $error = $e->getMessage();
        }

        $this->post( '/api/commands/ack', array(
            'id'     => $id,
            'status' => $error ? 'failed' : 'done',
            'result' => $result,
            'error'  => $error,
        ) );
    }

    // -----------------------------------------------------------------
    //  HTTP plumbing.
    // -----------------------------------------------------------------

    private function post( $path, $body ) {
        return $this->request( 'POST', $path, $body );
    }
    private function get( $path ) {
        return $this->request( 'GET', $path, null );
    }

    private function request( $method, $path, $body ) {
        $base = rtrim( (string) LM308_Settings::get( 'sb_url' ), '/' );
        $key  = (string) LM308_Settings::get( 'sb_api_key' );
        if ( ! $base || ! $key ) return new WP_Error( 'not_configured', 'LM 308 Security not connected.' );

        $args = array(
            'method'  => $method,
            'timeout' => 8,
            'headers' => array(
                'Authorization' => 'Bearer ' . $key,
                'Accept'        => 'application/json',
                'User-Agent'    => 'LM308/' . LM308_VERSION . ' WP/' . get_bloginfo( 'version' ),
            ),
        );
        if ( $body !== null ) {
            $args['headers']['Content-Type'] = 'application/json';
            $args['body']                    = wp_json_encode( $body );
        }

        $response = wp_remote_request( $base . $path, $args );
        if ( is_wp_error( $response ) ) return $response;
        $code = wp_remote_retrieve_response_code( $response );
        $raw  = wp_remote_retrieve_body( $response );
        $data = json_decode( $raw, true );

        if ( $code < 200 || $code >= 300 ) {
            $msg = is_array( $data ) && isset( $data['error'] ) ? $data['error'] : ( 'http_' . $code );
            return new WP_Error( 'http_' . $code, $msg );
        }
        return is_array( $data ) ? $data : array( 'raw' => $raw );
    }

    private function security_score() {
        $score = 100;
        $s     = LM308_Settings::all();
        if ( ! $s['firewall_enabled'] )     $score -= 25;
        if ( ! $s['block_xmlrpc'] )         $score -= 5;
        if ( ! $s['block_sql_patterns'] )   $score -= 10;
        if ( ! $s['file_monitor_enabled'] ) $score -= 15;
        if ( ! is_email( $s['alert_email'] ) ) $score -= 10;
        if ( $this->core->file_monitor->file_count() === 0 ) $score -= 10;
        $stats = $this->core->logger->stats_24h();
        if ( $stats['critical'] > 0 ) $score -= min( 20, $stats['critical'] * 2 );
        return max( 0, min( 100, $score ) );
    }
    private function security_grade() {
        $s = $this->security_score();
        if ( $s >= 90 ) return 'A';
        if ( $s >= 75 ) return 'B';
        if ( $s >= 60 ) return 'C';
        if ( $s >= 40 ) return 'D';
        return 'F';
    }

    public function queue_size() {
        return count( (array) LM308_Settings::get( 'sb_event_queue', array() ) );
    }
}
