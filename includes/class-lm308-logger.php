<?php
/**
 * Activity logger.
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Logger {

    const SEVERITY_INFO     = 1;
    const SEVERITY_NOTICE   = 2;
    const SEVERITY_WARNING  = 3;
    const SEVERITY_CRITICAL = 4;

    /** @var callable[] */
    private $observers = array();

    /**
     * Register a callback to receive every logged event.
     * Used by LM308_Connect to forward events upstream.
     */
    public function on_log( $callback ) {
        if ( is_callable( $callback ) ) {
            $this->observers[] = $callback;
        }
    }

    /** @var string|null Cached client IP for this request. */
    private static $client_ip_cache = null;

    /**
     * Resolve the client's IP address.
     *
     * Security note: X-Forwarded-For / X-Real-IP / CF-Connecting-IP are
     * client-controllable on a bare WordPress install that is NOT behind a
     * reverse proxy — an attacker can set any value they like and the
     * plugin would keyed its rate limits, lockouts and behavioral state
     * off that spoofed IP, evading every per-IP control and letting them
     * cause lockouts and alerts against any innocent address they pick.
     *
     * The default is therefore REMOTE_ADDR, which is set by the web
     * server from the actual TCP connection and cannot be forged by the
     * client. Admins whose site genuinely sits behind a reverse proxy
     * (Cloudflare, nginx, a load balancer) can opt in to reading a
     * specific trusted header by setting the `trust_proxy_header` option:
     *
     *   update_option( 'lm308_settings', array_merge(
     *       get_option( 'lm308_settings' ),
     *       array( 'trust_proxy_header' => 'HTTP_CF_CONNECTING_IP' )
     *   ) );
     *
     * Values that may be opted in to:
     *   - HTTP_CF_CONNECTING_IP   (Cloudflare)
     *   - HTTP_X_FORWARDED_FOR    (nginx, HAProxy, AWS ELB — first IP in the chain)
     *   - HTTP_X_REAL_IP          (nginx realip module)
     *
     * Any other value is ignored and the resolver falls back to REMOTE_ADDR.
     */
    public static function client_ip() {
        if ( self::$client_ip_cache !== null ) {
            return self::$client_ip_cache;
        }

        $allowed_proxy_headers = array(
            'HTTP_CF_CONNECTING_IP',
            'HTTP_X_FORWARDED_FOR',
            'HTTP_X_REAL_IP',
        );
        $trusted_header = '';
        if ( class_exists( 'LM308_Settings' ) ) {
            $candidate = (string) LM308_Settings::get( 'trust_proxy_header', '' );
            if ( in_array( $candidate, $allowed_proxy_headers, true ) ) {
                $trusted_header = $candidate;
            }
        }

        if ( $trusted_header !== '' && ! empty( $_SERVER[ $trusted_header ] ) ) {
            $raw = sanitize_text_field( wp_unslash( $_SERVER[ $trusted_header ] ) );
            // X-Forwarded-For can be "client, proxy1, proxy2" — the first
            // hop is the originating client.
            $ip  = trim( explode( ',', $raw )[0] );
            if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) {
                self::$client_ip_cache = $ip;
                return $ip;
            }
        }

        // Fallback (and default on unconfigured sites): REMOTE_ADDR — set
        // by the web server from the TCP connection, not spoofable by the
        // client.
        if ( ! empty( $_SERVER['REMOTE_ADDR'] ) ) {
            $raw = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
            if ( filter_var( $raw, FILTER_VALIDATE_IP ) ) {
                self::$client_ip_cache = $raw;
                return $raw;
            }
        }

        self::$client_ip_cache = '0.0.0.0';
        return self::$client_ip_cache;
    }

    public static function user_agent() {
        if ( empty( $_SERVER['HTTP_USER_AGENT'] ) ) return '';
        return substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 500 );
    }

    public static function request_uri() {
        if ( empty( $_SERVER['REQUEST_URI'] ) ) return '';
        return substr( esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ), 0, 500 );
    }

    public function log( $event_type, $message, $severity = self::SEVERITY_INFO, array $args = array() ) {
        global $wpdb;
        $table = LM308_DB::table( 'logs' );

        $user_id  = isset( $args['user_id'] ) ? (int) $args['user_id'] : get_current_user_id();
        $username = isset( $args['username'] ) ? (string) $args['username'] : '';
        if ( ! $username && $user_id ) {
            $user     = get_userdata( $user_id );
            $username = $user ? $user->user_login : '';
        }

        $row = array(
            'event_time'  => current_time( 'mysql' ),
            'event_type'  => substr( (string) $event_type, 0, 50 ),
            'severity'    => max( 1, min( 4, (int) $severity ) ),
            'ip_address'  => isset( $args['ip'] ) ? (string) $args['ip'] : self::client_ip(),
            'user_id'     => $user_id,
            'username'    => substr( $username, 0, 100 ),
            'request_uri' => self::request_uri(),
            'user_agent'  => self::user_agent(),
            'message'     => (string) $message,
            'context'     => isset( $args['context'] ) ? wp_json_encode( $args['context'] ) : null,
        );

        /**
         * Filter: allow third-party code to modify or suppress a log event
         * before it's written.
         *
         * Return false (or any non-array) to skip the write entirely.
         *
         * @since 1.0.0
         *
         * @param array $row The event row about to be inserted.
         */
        $row = apply_filters( 'lm308_pre_log_event', $row );
        if ( ! is_array( $row ) || empty( $row ) ) {
            return;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->insert( $table, $row );

        /**
         * Action: fired immediately after a log event is written.
         *
         * Useful for third-party dashboards, SIEM integrations, Slack
         * notifiers, etc. Do NOT throw — exceptions here will NOT break
         * logging but will clutter error logs.
         *
         * @since 1.0.0
         *
         * @param array $row    The row that was inserted.
         * @param int   $insert_id The database id (wpdb->insert_id).
         */
        do_action( 'lm308_event_logged', $row, (int) $wpdb->insert_id );

        // Fire observers (Supabase event forwarder, etc.). Failures here
        // never block logging — observers must swallow their own errors.
        if ( ! empty( $this->observers ) ) {
            foreach ( $this->observers as $cb ) {
                try { call_user_func( $cb, $row ); } catch ( Exception $e ) { /* swallow */ }
            }
        }
    }

    public function recent( $limit = 100, $where = array() ) {
        global $wpdb;
        $table   = LM308_DB::table( 'logs' );
        $limit   = max( 1, min( 1000, (int) $limit ) );
        $clauses = array( '1=1' );
        $params  = array();

        if ( ! empty( $where['severity'] ) ) {
            $clauses[] = 'severity >= %d';
            $params[]  = (int) $where['severity'];
        }
        if ( ! empty( $where['event_type'] ) ) {
            $clauses[] = 'event_type = %s';
            $params[]  = (string) $where['event_type'];
        }
        if ( ! empty( $where['event_type_like'] ) ) {
            $clauses[] = 'event_type LIKE %s';
            $params[]  = (string) $where['event_type_like'] . '%';
        }
        if ( ! empty( $where['ip'] ) ) {
            $clauses[] = 'ip_address = %s';
            $params[]  = (string) $where['ip'];
        }

        // Interpolation audit:
        //   {$table}   — LM308_DB::table() whitelist result.
        //   {$clauses} — array of literal "col OP %T" placeholder strings.
        //   {$limit}   — clamped int (max() + min()), never user-controlled.
        // All three are safe, but Plugin Check cannot track the whitelist or
        // the integer clamp across function boundaries; it sees the raw
        // interpolation and flags it. Annotation documents the audit.
        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $sql = "SELECT * FROM {$table} WHERE " . implode( ' AND ', $clauses ) . " ORDER BY id DESC LIMIT {$limit}";
        if ( $params ) {
            $sql = $wpdb->prepare( $sql, $params );
        }
        $out = $wpdb->get_results( $sql );
        // phpcs:enable
        return $out;
    }

    public function stats_24h() {
        global $wpdb;
        // Whitelisted table name from LM308_DB::table() — one of
        // 'logs', 'blocklist', or 'file_hashes'. Safe to interpolate; Plugin
        // Check cannot track the whitelist across function boundaries, so
        // the DirectDB sniff fires. Annotated at each call below.
        $table = LM308_DB::table( 'logs' );
        $since = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $stats = array(
            'total'         => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE event_time >= %s", $since ) ),
            'critical'      => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE event_time >= %s AND severity = 4", $since ) ),
            'warning'       => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE event_time >= %s AND severity = 3", $since ) ),
            'failed_logins' => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE event_time >= %s AND event_type = 'login_failed'", $since ) ),
        );
        // phpcs:enable
        return $stats;
    }

    /**
     * Hourly breakdown for the last 24 hours — used by the dashboard chart.
     * Returns array of [hour_label, count] in chronological order.
     */
    public function hourly_24h() {
        global $wpdb;
        // Whitelisted table name — see note on stats_24h().
        $table = LM308_DB::table( 'logs' );
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $rows = $wpdb->get_results(
            "SELECT DATE_FORMAT(event_time, '%Y-%m-%d %H:00') AS hour, COUNT(*) AS c
             FROM {$table}
             WHERE event_time >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
             GROUP BY hour ORDER BY hour ASC"
        );
        // phpcs:enable
        $by_hour = array();
        foreach ( $rows as $r ) {
            $by_hour[ $r->hour ] = (int) $r->c;
        }
        // Fill missing hours with zero.
        $out = array();
        for ( $i = 23; $i >= 0; $i-- ) {
            $h = gmdate( 'Y-m-d H:00', time() - $i * 3600 );
            $out[] = array(
                'label' => gmdate( 'H:00', time() - $i * 3600 ),
                'count' => isset( $by_hour[ $h ] ) ? $by_hour[ $h ] : 0,
            );
        }
        return $out;
    }

    public function top_offenders( $limit = 5 ) {
        global $wpdb;
        // Whitelisted table name + clamped integer $limit — both safe.
        $table = LM308_DB::table( 'logs' );
        $limit = max( 1, min( 50, (int) $limit ) );
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $out = $wpdb->get_results(
            "SELECT ip_address, COUNT(*) AS hits, MAX(event_time) AS last_seen
             FROM {$table}
             WHERE event_time >= DATE_SUB(NOW(), INTERVAL 7 DAY)
               AND ip_address != '0.0.0.0' AND ip_address != ''
               AND severity >= 2
             GROUP BY ip_address
             ORDER BY hits DESC LIMIT {$limit}"
        );
        // phpcs:enable
        return $out;
    }

    public function prune( $retention_days ) {
        global $wpdb;
        // Whitelisted table name — see note on stats_24h().
        $table  = LM308_DB::table( 'logs' );
        $cutoff = gmdate( 'Y-m-d H:i:s', time() - ( (int) $retention_days * DAY_IN_SECONDS ) );
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE event_time < %s", $cutoff ) );
        // phpcs:enable
    }
}
