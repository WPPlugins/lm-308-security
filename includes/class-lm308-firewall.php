<?php
/**
 * Basic firewall.
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Firewall {

    /** @var LM308_Logger */
    private $logger;
    /** @var LM308_Alerts */
    private $alerts;

    private $bad_user_agents = array(
        'sqlmap', 'nikto', 'fimap', 'havij', 'acunetix',
        'nessus', 'masscan', 'nmap scripting engine', 'zgrab', 'wpscan',
    );

    private $bad_patterns = array(
        '/\bunion\s+(all\s+)?select\b/i',
        // SELECT ... FROM is suspect only in combination with a SQL
        // hallmark that doesn't appear in normal prose (backticks,
        // information_schema, @@version, or an immediately-following
        // table-like token with quotes/underscores).
        '/\bselect\s+.{1,80}?\bfrom\b.{1,40}?(information_schema|mysql\.|@@|`|--|\/\*)/is',
        '/\binto\s+(out|dump)file\b/i',
        '/\bload_file\s*\(/i',
        // Classic auth-bypass: OR 1=1, OR '1'='1', OR "1"="1", OR 'a'='a', etc.
        // Quoted and unquoted both appear in real attacks.
        '/\bor\s+[\'"]?\w+[\'"]?\s*=\s*[\'"]?\w+[\'"]?/i',
        // Explicit tautology with SQL comment terminator
        '/[\'"]?\s*(or|and)\s+[\'"]?\d+[\'"]?\s*=\s*[\'"]?\d+[\'"]?\s*(--|#|;|\/\*)/i',
        '/\bbenchmark\s*\(/i',
        '/\bsleep\s*\(\s*\d+\s*\)/i',
        // Directory traversal — literal and URL-encoded variants
        '/\.\.\/\.\.\//',
        '/\.\.\\\\\.\.\\\\/',
        '/(%2e|%2E){2}(%2f|%2F|%5c|%5C)/i',
        '/(php|expect|data|file|zip|phar):\/\//i',
        '/\/etc\/(passwd|shadow|hosts|group)/i',
        '/\/proc\/self\/(environ|cmdline)/i',
        // XSS vectors
        '/<\s*script[^>]*>/i',
        '/<\s*iframe[^>]*>/i',
        '/<\s*svg[^>]*onload/i',
        '/javascript\s*:\s*[^"\']/i',
        '/on(error|load|click|mouseover|focus|blur)\s*=/i',
        // RCE markers
        '/base64_decode\s*\(/i',
        '/\beval\s*\(/i',
        '/\bsystem\s*\(/i',
        '/\bpassthru\s*\(/i',
        '/\bshell_exec\s*\(/i',
        '/\bproc_open\s*\(/i',
    );

    /**
     * Advanced SQLi / RCE patterns from real-world CVE bypasses.
     * Higher precision but slightly higher false-positive risk on
     * unusual but legitimate input (e.g. someone discussing SQL in a
     * comment). Gated behind the block_sql_advanced setting.
     */
    private $advanced_patterns = array(
        // Comment-based evasion (used to bypass naive WAFs)
        '/un(?:i|\/\*\!?\d*\*\/)+on\s*(?:\/\*[^*]*\*\/\s*)?select/i',
        '/\/\*\!?\d{5}\s*(union|select|insert|update|delete|drop)/i',
        // Hex/char encoding tricks
        '/\bchar\s*\(\s*0x[0-9a-f]+\s*\)/i',
        '/\b0x[0-9a-f]{8,}/i',
        '/\bconcat\s*\(\s*0x/i',
        // Stacked queries
        '/;\s*(drop|truncate|alter|update|delete)\s+(table|database|from)/i',
        // Boolean / time-based blind
        '/\band\s+(if|substr|substring|ascii|hex|length)\s*\(/i',
        '/\bwaitfor\s+delay\b/i',
        '/\bpg_sleep\s*\(/i',
        '/\bextractvalue\s*\(/i',
        '/\bupdatexml\s*\(/i',
        // MySQL info-schema probing
        '/\binformation_schema\s*\.\s*(tables|columns|schemata)/i',
        '/@@\s*(version|datadir|hostname|tmpdir)/i',
        // MSSQL specific
        '/\bxp_cmdshell\b/i',
        '/\bsp_password\b/i',
        '/\bopenrowset\s*\(/i',
        // Auth bypass classics
        '/[\'"]?\s*or\s+[\'"]?\w*[\'"]?\s*=\s*[\'"]?\w*[\'"]?\s*(--|#)/i',
        '/\'\s*or\s*\'\w+\'\s*=\s*\'\w+/i',
        '/admin\'\s*(--|#)/i',
        // NoSQL injection markers
        '/\$where\s*:/i',
        '/\$ne\s*:\s*null/i',
        '/\$regex\s*:\s*[\'"]/i',
        // PHP code execution variants
        '/preg_replace\s*\([^,]*[\'"]\/.*\/e[\'"]/i',
        '/assert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/i',
        '/(system|exec|shell_exec|passthru|proc_open)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/i',
        '/file_(get_contents|put_contents)\s*\(\s*[\'"](?:php|expect|data):\/\//i',
        // Common WAF bypass: MySQL versioned comment
        '/\/\*\!\d+\s*union/i',
    );

    public function __construct( LM308_Logger $logger, LM308_Alerts $alerts ) {
        $this->logger = $logger;
        $this->alerts = $alerts;
    }

    public function inspect_request() {
        if ( ! LM308_Settings::get( 'firewall_enabled' ) ) return;
        if ( $this->is_internal_request() ) return;
        if ( $this->is_logged_in_admin() ) return;

        $ip = LM308_Logger::client_ip();

        if ( $this->is_blocked( $ip ) ) {
            $this->increment_hit( $ip );
            $this->deny( 'ip_blocked' );
        }

        if ( LM308_Settings::get( 'block_xmlrpc' ) && false !== strpos( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ) ), 'xmlrpc.php' ) ) {
            $this->logger->log( 'firewall_xmlrpc', 'XML-RPC request blocked', LM308_Logger::SEVERITY_WARNING );
            $this->deny( 'xmlrpc_blocked' );
        }

        // Unauthenticated front-end requests cannot carry a nonce, so the
        // Nonce sniff is noise here — the firewall's whole job is to inspect
        // raw unauthenticated input. The ?author= value is cast to (int)
        // before use, which is equivalent to a hard sanitizer.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if ( LM308_Settings::get( 'block_user_enum' ) && isset( $_GET['author'] ) && is_numeric( $_GET['author'] ) && ! is_admin() ) {
            $this->logger->log(
                'firewall_user_enum',
                // phpcs:ignore WordPress.Security.NonceVerification.Recommended
                'Blocked user enumeration probe (?author=' . (int) $_GET['author'] . ')',
                LM308_Logger::SEVERITY_WARNING
            );
            $this->register_strike( $ip, 'user_enum' );
            $this->deny( 'user_enum_blocked' );
        }

        if ( LM308_Settings::get( 'block_suspicious_ua' ) ) {
            $ua = strtolower( LM308_Logger::user_agent() );
            foreach ( $this->bad_user_agents as $bad ) {
                if ( $ua && false !== strpos( $ua, $bad ) ) {
                    $this->logger->log(
                        'firewall_bad_ua',
                        'Blocked scanner user-agent: ' . $bad,
                        LM308_Logger::SEVERITY_WARNING,
                        array( 'context' => array( 'ua_match' => $bad ) )
                    );
                    $this->register_strike( $ip, 'scanner_ua', 3 );
                    $this->deny( 'bad_ua_blocked' );
                }
            }
        }

        if ( LM308_Settings::get( 'block_sql_patterns' ) ) {
            $haystack = $this->collect_request_strings();
            foreach ( $this->bad_patterns as $pattern ) {
                if ( preg_match( $pattern, $haystack ) ) {
                    $this->logger->log(
                        'firewall_pattern',
                        'Blocked suspicious request pattern',
                        LM308_Logger::SEVERITY_WARNING,
                        array( 'context' => array( 'pattern' => $pattern ) )
                    );
                    $this->register_strike( $ip, 'malicious_pattern', 2 );
                    $this->deny( 'pattern_blocked' );
                }
            }

            // Advanced patterns: catch CVE-style WAF bypasses. Opt-in
            // because the precision is high but not perfect on
            // unusual-but-legitimate input.
            if ( LM308_Settings::get( 'block_sql_advanced' ) ) {
                if ( ! isset( $haystack ) ) $haystack = $this->collect_request_strings();
                foreach ( $this->advanced_patterns as $pattern ) {
                    if ( preg_match( $pattern, $haystack ) ) {
                        $this->logger->log(
                            'firewall_advanced',
                            'Blocked advanced SQLi / RCE bypass pattern',
                            LM308_Logger::SEVERITY_CRITICAL,
                            array( 'context' => array( 'pattern' => $pattern ) )
                        );
                        // Advanced pattern hits are treated as severe — 3x weight.
                        $this->register_strike( $ip, 'advanced_pattern', 3 );
                        $this->deny( 'pattern_blocked' );
                    }
                }
            }
        }
    }

    private function collect_request_strings() {
        // Firewall inspects raw request data to detect attack payloads.
        // No nonce check applies: attackers do not submit valid nonces.
        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.NonceVerification.Recommended
        $parts = array();
        if ( ! empty( $_SERVER['REQUEST_URI'] ) ) {
            // Firewall needs the raw (unsanitized) URI to detect attack payloads
            // because sanitize_text_field() would strip the exact characters
            // we're inspecting. This is a documented exception.
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
            $uri_raw     = (string) wp_unslash( $_SERVER['REQUEST_URI'] );
            $parts[]     = $uri_raw;
            // Include the URL-decoded version so patterns catch %2E%2E%2F
            // and similar obfuscation. Double-decode handles %%32%45-style tricks.
            $parts[]     = rawurldecode( $uri_raw );
            $parts[]     = rawurldecode( rawurldecode( $uri_raw ) );
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        foreach ( $_GET as $v ) $parts[] = is_scalar( $v ) ? (string) wp_unslash( $v ) : wp_json_encode( $v );
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        foreach ( $_POST as $v ) $parts[] = is_scalar( $v ) ? (string) wp_unslash( $v ) : wp_json_encode( $v );
        return implode( ' ', $parts );
    }

    private function is_internal_request() {
        return ( defined( 'DOING_CRON' ) && DOING_CRON )
            || ( defined( 'WP_CLI' ) && WP_CLI )
            || ( defined( 'DOING_AJAX' ) && DOING_AJAX && is_user_logged_in() && current_user_can( 'manage_options' ) );
    }

    private function is_logged_in_admin() {
        if ( empty( $_COOKIE ) ) return false;
        foreach ( $_COOKIE as $name => $val ) {
            if ( 0 === strpos( $name, 'wordpress_logged_in_' ) ) return true;
        }
        return false;
    }

    private function deny( $code = 'forbidden' ) {
        if ( ! headers_sent() ) {
            status_header( 403 );
            nocache_headers();
            header( 'Content-Type: text/plain; charset=utf-8' );
        }
        echo 'Forbidden';
        exit;
    }

    public function is_blocked( $ip ) {
        /**
         * Filter: allow third-party code to force-block or exempt an IP
         * without touching the database (useful for cloud blocklists or
         * allowlists).
         *
         * Return true to force-block, false to force-allow, or null (default)
         * to let LM 308 Security's own blocklist decide.
         *
         * @since 1.0.0
         *
         * @param bool|null $decision
         * @param string    $ip
         */
        $decision = apply_filters( 'lm308_is_blocked', null, $ip );
        if ( is_bool( $decision ) ) {
            return $decision;
        }

        global $wpdb;
        // Whitelisted table name — see LM308_DB::table().
        $table = LM308_DB::table( 'blocklist' );
        $now   = current_time( 'mysql' );
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $row = $wpdb->get_row( $wpdb->prepare(
            "SELECT * FROM {$table} WHERE ip_address = %s AND ( permanent = 1 OR expires_at > %s ) LIMIT 1",
            $ip, $now
        ) );
        // phpcs:enable
        return (bool) $row;
    }

    public function block_ip( $ip, $minutes = 60, $reason = '', $permanent = false ) {
        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) return false;

        /**
         * Filter: allow third-party code to veto or modify a block before
         * it's committed. Return false to cancel the block, or an array
         * of [minutes, reason, permanent] to override the arguments.
         *
         * @since 1.0.0
         *
         * @param bool|array $decision true (default: proceed) | false (cancel) | array (override)
         * @param string     $ip
         * @param int        $minutes
         * @param string     $reason
         * @param bool       $permanent
         */
        $decision = apply_filters( 'lm308_pre_block_ip', true, $ip, $minutes, $reason, $permanent );
        if ( $decision === false ) {
            return false;
        }
        if ( is_array( $decision ) ) {
            $minutes   = isset( $decision[0] ) ? (int) $decision[0] : $minutes;
            $reason    = isset( $decision[1] ) ? (string) $decision[1] : $reason;
            $permanent = isset( $decision[2] ) ? (bool) $decision[2] : $permanent;
        }
        global $wpdb;
        $table   = LM308_DB::table( 'blocklist' );
        $now     = current_time( 'mysql' );
        $expires = $permanent ? null : gmdate( 'Y-m-d H:i:s', strtotime( $now . ' +' . (int) $minutes . ' minutes' ) );

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $existing = $wpdb->get_row( $wpdb->prepare( "SELECT id FROM {$table} WHERE ip_address = %s", $ip ) );
        if ( $existing ) {
            $wpdb->update( $table, array(
                'reason' => $reason, 'expires_at' => $expires, 'permanent' => $permanent ? 1 : 0,
            ), array( 'id' => $existing->id ) );
        } else {
            $wpdb->insert( $table, array(
                'ip_address' => $ip, 'reason' => $reason, 'blocked_at' => $now,
                'expires_at' => $expires, 'permanent' => $permanent ? 1 : 0,
            ) );
        }
        // phpcs:enable

        /**
         * Action: fired after an IP is blocked. Useful for cloud propagation
         * or external notifications.
         *
         * @since 1.0.0
         *
         * @param string $ip
         * @param int    $minutes
         * @param string $reason
         * @param bool   $permanent
         */
        do_action( 'lm308_ip_blocked', $ip, $minutes, $reason, $permanent );

        return true;
    }

    public function unblock_ip( $ip ) {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $result = (bool) $wpdb->delete( LM308_DB::table( 'blocklist' ), array( 'ip_address' => $ip ) );

        /**
         * Action: fired after an IP is unblocked.
         *
         * @since 1.0.0
         *
         * @param string $ip
         * @param bool   $result
         */
        do_action( 'lm308_ip_unblocked', $ip, $result );

        return $result;
    }

    public function list_blocked( $limit = 200 ) {
        global $wpdb;
        // Whitelisted table name + clamped integer limit.
        $table = LM308_DB::table( 'blocklist' );
        $limit = max( 1, min( 1000, (int) $limit ) );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        return $wpdb->get_results( "SELECT * FROM {$table} ORDER BY blocked_at DESC LIMIT {$limit}" );
    }

    public function prune_blocklist() {
        global $wpdb;
        $table = LM308_DB::table( 'blocklist' );
        $now   = current_time( 'mysql' );
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE permanent = 0 AND expires_at < %s", $now ) );
        // phpcs:enable
    }

    private function increment_hit( $ip ) {
        global $wpdb;
        $table = LM308_DB::table( 'blocklist' );
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET hit_count = hit_count + 1 WHERE ip_address = %s", $ip ) );
        // phpcs:enable
    }

    private function register_strike( $ip, $kind, $weight = 1 ) {
        $key     = 'lm308_strikes_' . md5( $ip );
        $strikes = (int) get_transient( $key );
        $strikes += $weight;
        set_transient( $key, $strikes, HOUR_IN_SECONDS );

        if ( $strikes >= 5 ) {
            $this->block_ip( $ip, 60, 'Auto-block: ' . $kind, false );
            $this->logger->log(
                'auto_block',
                sprintf( 'IP %s auto-blocked (%s strikes)', $ip, $strikes ),
                LM308_Logger::SEVERITY_WARNING,
                array( 'ip' => $ip )
            );
            delete_transient( $key );
        }
    }
}
