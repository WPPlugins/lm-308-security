<?php
/**
 * Site Health module.
 *
 * Runs 6 plugin-side health checks daily and caches results.
 *
 * Each check returns an array with:
 *   - id           string
 *   - title        string
 *   - status       'ok' | 'warn' | 'crit'
 *   - detail       short user-facing summary
 *   - items        array of granular findings (optional)
 *   - action_url   admin URL to fix (optional)
 *   - action_label button text (optional)
 *   - weight       points to subtract from risk score if not ok
 *   - last_run     timestamp
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Health {

    const OPT_CACHE   = 'lm308_health_cache';
    const CRON_HOOK   = 'lm308_health_scan';
    const CACHE_MAX   = DAY_IN_SECONDS;

    /** @var LM308_Logger */
    private $logger;
    /** @var LM308_Alerts */
    private $alerts;

    public function __construct( LM308_Logger $logger, LM308_Alerts $alerts ) {
        $this->logger = $logger;
        $this->alerts = $alerts;

        add_action( self::CRON_HOOK, array( $this, 'run_all_and_cache' ) );

        if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
            wp_schedule_event( time() + 600, 'daily', self::CRON_HOOK );
        }
    }

    /**
     * Run all checks. Heavy — use cron or explicit "Run now" button.
     */
    public function run_all() {
        $checks = array(
            $this->check_weak_plugins(),
            $this->check_outdated_admins(),
            $this->check_login_spike(),
            $this->check_response_anomalies(),
            $this->check_ssl(),
            $this->check_seo_spam(),
        );
        return array(
            'checks'   => $checks,
            'last_run' => time(),
        );
    }

    /**
     * Run all checks and persist to options. Wires into the daily cron.
     */
    public function run_all_and_cache() {
        $result = $this->run_all();
        update_option( self::OPT_CACHE, $result, false );

        // Log a summary event.
        $bad = 0; $crit = 0;
        foreach ( $result['checks'] as $c ) {
            if ( $c['status'] === 'warn' ) $bad++;
            if ( $c['status'] === 'crit' ) { $bad++; $crit++; }
        }
        $this->logger->log(
            'health_scan',
            sprintf( 'Daily site health scan complete: %d issues found (%d critical)', $bad, $crit ),
            $crit > 0 ? LM308_Logger::SEVERITY_WARNING : LM308_Logger::SEVERITY_INFO
        );

        // Alert if any critical findings.
        if ( $crit > 0 ) {
            $lines = array();
            foreach ( $result['checks'] as $c ) {
                if ( $c['status'] === 'crit' ) {
                    $lines[] = '• ' . $c['title'] . ': ' . $c['detail'];
                }
            }
            $this->alerts->send(
                __( 'Site Health: critical issues found', 'lm-308-security' ),
                sprintf(
                    /* translators: %1$d crit count, %2$s issue list */
                    __( "Your daily site health scan found %1\$d critical issue(s):\n\n%2\$s\n\nReview them at: %3\$s", 'lm-308-security' ),
                    $crit,
                    implode( "\n", $lines ),
                    admin_url( 'admin.php?page=lm-308-security-health' )
                ),
                'health_scan_crit'
            );
        }

        return $result;
    }

    /**
     * Read cached results. Returns empty result if no scan has run yet
     * — does NOT trigger a synchronous scan, which would block the
     * dashboard render for 10-15 seconds. Scans happen via the daily
     * cron or the "Run scan now" button.
     */
    public function get_cached() {
        $cache = get_option( self::OPT_CACHE, null );
        if ( is_array( $cache ) && ! empty( $cache['checks'] ) ) {
            return $cache;
        }
        return array(
            'checks'   => array(),
            'last_run' => 0,
        );
    }

    /**
     * Compute total weight of unhealthy checks (used by risk score).
     */
    public function total_penalty() {
        $cache = $this->get_cached();
        $total = 0;
        foreach ( $cache['checks'] as $c ) {
            if ( $c['status'] === 'warn' ) $total += (int) $c['weight'] * 0.5;
            if ( $c['status'] === 'crit' ) $total += (int) $c['weight'];
        }
        return (int) $total;
    }

    // ============================================================
    // CHECK 1: Weak plugins (vulnerable, abandoned, outdated)
    // ============================================================
    public function check_weak_plugins() {
        if ( ! function_exists( 'get_plugins' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $plugins   = get_plugins();
        $updates   = get_site_transient( 'update_plugins' );
        $available = ( $updates && isset( $updates->response ) ) ? $updates->response : array();

        $issues  = array();
        $now_ts  = time();

        foreach ( $plugins as $slug => $plugin ) {
            // Pending security/feature updates. Read from the same transient
            // WordPress' own "Updates" screen uses — no outbound HTTP from
            // this plugin.
            if ( isset( $available[ $slug ] ) ) {
                $update    = $available[ $slug ];
                $issues[]  = array(
                    'plugin'   => $plugin['Name'],
                    'severity' => 'warn',
                    'reason'   => sprintf(
                        /* translators: 1: installed version, 2: available version */
                        __( 'Update available (%1$s → %2$s)', 'lm-308-security' ),
                        $plugin['Version'],
                        $update->new_version
                    ),
                );
            }
        }
        //
        // v1.12.13: the previous "abandoned plugin" detector called
        // api.wordpress.org from inside the daily health scan, which leaks the
        // site's installed plugin folder names to a third-party service
        // without explicit consent. Removed. The site's own Updates screen is
        // the authoritative source for "needs update" state and it does not
        // require this plugin to make any outbound call.

        $crit_count = 0;
        $warn_count = 0;
        foreach ( $issues as $i ) {
            if ( $i['severity'] === 'crit' ) $crit_count++;
            else $warn_count++;
        }

        if ( $crit_count > 0 ) {
            $status = 'crit';
            $detail = sprintf(
                /* translators: 1: crit count, 2: warn count */
                _n( '%1$d plugin needs urgent attention (%2$d more outdated)', '%1$d plugins need urgent attention (%2$d more outdated)', $crit_count, 'lm-308-security' ),
                $crit_count, $warn_count
            );
        } elseif ( $warn_count > 0 ) {
            $status = 'warn';
            $detail = sprintf(
                /* translators: %d warn count */
                _n( '%d plugin has updates available or appears outdated', '%d plugins have updates available or appear outdated', $warn_count, 'lm-308-security' ),
                $warn_count
            );
        } else {
            $status = 'ok';
            $detail = sprintf(
                /* translators: %d total plugin count */
                __( 'All %d installed plugins look healthy', 'lm-308-security' ),
                count( $plugins )
            );
        }

        return array(
            'id'           => 'weak_plugins',
            'title'        => __( 'Plugin health', 'lm-308-security' ),
            'status'       => $status,
            'detail'       => $detail,
            'items'        => $issues,
            'action_url'   => $issues ? admin_url( 'plugins.php' ) : '',
            'action_label' => $issues ? __( 'Review plugins', 'lm-308-security' ) : '',
            'weight'       => 15,
            'last_run'     => $now_ts,
        );
    }

    // ============================================================
    // CHECK 2: Outdated admin accounts
    // ============================================================
    public function check_outdated_admins() {
        $admins = get_users( array( 'role' => 'administrator' ) );
        $issues = array();

        foreach ( $admins as $user ) {
            // Last login tracked by us (or fallback to user_registered).
            $last_login = (int) get_user_meta( $user->ID, 'lm308_last_login_ts', true );
            $reasons    = array();

            if ( $last_login ) {
                $days_since = ( time() - $last_login ) / DAY_IN_SECONDS;
                if ( $days_since > 180 ) {
                    /* translators: %d: number of days */
                    $reasons[] = sprintf( __( 'No login in %d days', 'lm-308-security' ), (int) $days_since );
                }
            } else {
                // No tracked login. If user_registered is old, suspicious; if new, fine.
                $registered = strtotime( $user->user_registered );
                if ( $registered && ( time() - $registered ) > ( 90 * DAY_IN_SECONDS ) ) {
                    $reasons[] = __( 'Never tracked logging in', 'lm-308-security' );
                }
            }

            // Username "admin" is the worst.
            if ( strtolower( $user->user_login ) === 'admin' ) {
                $reasons[] = __( 'Username is "admin"', 'lm-308-security' );
            }

            // Display name = username = info leak.
            if ( strtolower( $user->display_name ) === strtolower( $user->user_login ) ) {
                $reasons[] = __( 'Display name matches username', 'lm-308-security' );
            }

            // Password age (WP doesn't store this natively; rough check via user_registered if never reset).
            $pwd_reset = (int) get_user_meta( $user->ID, 'lm308_password_reset_ts', true );
            $pwd_age   = $pwd_reset ?: strtotime( $user->user_registered );
            if ( $pwd_age && ( time() - $pwd_age ) > ( 365 * DAY_IN_SECONDS ) ) {
                $reasons[] = __( 'Password is over 1 year old', 'lm-308-security' );
            }

            if ( $reasons ) {
                $severity = ( in_array( __( 'Username is "admin"', 'lm-308-security' ), $reasons, true ) ) ? 'crit' : 'warn';
                $issues[] = array(
                    'user'     => $user->user_login,
                    'email'    => $user->user_email,
                    'severity' => $severity,
                    'reason'   => implode( ', ', $reasons ),
                );
            }
        }

        $crit_count = count( array_filter( $issues, function ( $i ) { return $i['severity'] === 'crit'; } ) );

        if ( $crit_count > 0 ) {
            $status = 'crit';
            $detail = sprintf(
                /* translators: %d crit count */
                _n( '%d admin account is high risk', '%d admin accounts are high risk', $crit_count, 'lm-308-security' ),
                $crit_count
            );
        } elseif ( $issues ) {
            $status = 'warn';
            $detail = sprintf(
                /* translators: %d issue count */
                _n( '%d admin account could be cleaner', '%d admin accounts could be cleaner', count( $issues ), 'lm-308-security' ),
                count( $issues )
            );
        } else {
            $status = 'ok';
            $detail = sprintf(
                /* translators: %d total admin count */
                __( 'All %d admin accounts look healthy', 'lm-308-security' ),
                count( $admins )
            );
        }

        return array(
            'id'           => 'outdated_admins',
            'title'        => __( 'Admin account hygiene', 'lm-308-security' ),
            'status'       => $status,
            'detail'       => $detail,
            'items'        => $issues,
            'action_url'   => $issues ? admin_url( 'users.php?role=administrator' ) : '',
            'action_label' => $issues ? __( 'Review users', 'lm-308-security' ) : '',
            'weight'       => 12,
            'last_run'     => time(),
        );
    }

    // ============================================================
    // CHECK 3: Suspicious login spike (pattern anomaly)
    // ============================================================
    public function check_login_spike() {
        // Look at the last 24 hours: are failed logins anomalously high?
        // Pattern: many failed attempts targeting many usernames from many IPs.
        global $wpdb;
        // Whitelisted table name from LM308_DB::table() — see that
        // class for the fixed list. Interpolated below; Plugin Check cannot
        // follow the whitelist across function boundaries.
        $table  = LM308_DB::table( 'logs' );
        $cutoff = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $row = $wpdb->get_row( $wpdb->prepare(
            "SELECT
                COUNT(*) AS total_fails,
                COUNT(DISTINCT ip_address) AS unique_ips,
                COUNT(DISTINCT username) AS unique_users
             FROM $table
             WHERE event_type = 'login_failed' AND event_time >= %s",
            $cutoff
        ) );

        $total = $row ? (int) $row->total_fails : 0;
        $ips   = $row ? (int) $row->unique_ips : 0;
        $users = $row ? (int) $row->unique_users : 0;

        // Compare against the 7-day baseline (excluding the last 24h).
        $baseline = $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) / 6
             FROM $table
             WHERE event_type = 'login_failed'
               AND event_time < %s
               AND event_time >= %s",
            $cutoff,
            gmdate( 'Y-m-d H:i:s', time() - ( 7 * DAY_IN_SECONDS ) )
        ) );
        // phpcs:enable
        $baseline = max( 5, (float) $baseline ); // floor: never trust a baseline under 5

        // Thresholds for "spike":
        //   - more than 3x baseline AND total > 20
        //   - OR more than 5 unique IPs targeting more than 3 usernames
        $is_volume_spike = ( $total >= ( $baseline * 3 ) && $total > 20 );
        $is_pattern_spike = ( $ips >= 5 && $users >= 3 && $total >= 15 );

        $issues = array();
        if ( $is_volume_spike || $is_pattern_spike ) {
            $issues[] = array(
                'severity' => $is_pattern_spike ? 'crit' : 'warn',
                'reason'   => sprintf(
                    /* translators: 1: total fails, 2: unique IPs, 3: unique usernames, 4: baseline */
                    __( 'Last 24h: %1$d failed logins from %2$d IPs targeting %3$d usernames (baseline: %4$d/day)', 'lm-308-security' ),
                    $total, $ips, $users, (int) $baseline
                ),
            );
        }

        if ( $is_pattern_spike ) {
            $status = 'crit';
            $detail = __( 'Coordinated brute-force pattern detected', 'lm-308-security' );
        } elseif ( $is_volume_spike ) {
            $status = 'warn';
            $detail = __( 'Failed login volume above normal', 'lm-308-security' );
        } else {
            $status = 'ok';
            $detail = sprintf(
                /* translators: 1: 24h count, 2: avg per day */
                __( 'Login activity normal (%1$d failed attempts in 24h, %2$d/day average)', 'lm-308-security' ),
                $total, (int) $baseline
            );
        }

        return array(
            'id'           => 'login_spike',
            'title'        => __( 'Login attack patterns', 'lm-308-security' ),
            'status'       => $status,
            'detail'       => $detail,
            'items'        => $issues,
            'action_url'   => $issues ? admin_url( 'admin.php?page=lm-308-security-logs&filter=login_failed' ) : '',
            'action_label' => $issues ? __( 'View activity log', 'lm-308-security' ) : '',
            'weight'       => 10,
            'last_run'     => time(),
        );
    }

    // ============================================================
    // CHECK 4: Server response anomalies
    // ============================================================
    public function check_response_anomalies() {
        // Self-test: ping the homepage and a key admin URL, measure
        // response time and status. Compare against a baseline we keep.
        $issues = array();

        $home_url  = home_url( '/' );
        $login_url = wp_login_url();

        $home  = $this->probe_url( $home_url );
        $login = $this->probe_url( $login_url );

        // Status codes
        if ( $home['code'] >= 500 ) {
            $issues[] = array(
                'severity' => 'crit',
                /* translators: %s: user count or name */
                'reason'   => sprintf( __( 'Homepage returns HTTP %d', 'lm-308-security' ), $home['code'] ),
            );
        } elseif ( $home['code'] >= 400 && $home['code'] !== 401 && $home['code'] !== 403 ) {
            $issues[] = array(
                'severity' => 'warn',
                /* translators: %s: user count or name */
                'reason'   => sprintf( __( 'Homepage returns HTTP %d', 'lm-308-security' ), $home['code'] ),
            );
        }

        if ( $login['code'] >= 500 ) {
            $issues[] = array(
                'severity' => 'crit',
                /* translators: %s: user count or name */
                'reason'   => sprintf( __( 'Login page returns HTTP %d', 'lm-308-security' ), $login['code'] ),
            );
        }

        // Response time
        $baseline_home = (float) get_option( 'lm308_health_baseline_home_ms', 0 );
        if ( $baseline_home > 0 && $home['ms'] > 0 ) {
            $ratio = $home['ms'] / $baseline_home;
            if ( $ratio >= 3 && $home['ms'] > 2000 ) {
                $issues[] = array(
                    'severity' => 'warn',
                    'reason'   => sprintf(
                        /* translators: 1: current ms, 2: baseline ms */
                        __( 'Homepage is slow: %1$dms (typical: %2$dms)', 'lm-308-security' ),
                        (int) $home['ms'], (int) $baseline_home
                    ),
                );
            }
        } elseif ( $home['ms'] > 0 ) {
            // Seed baseline.
            update_option( 'lm308_health_baseline_home_ms', $home['ms'], false );
        }

        // 5xx error rate from logs — whitelisted table name.
        global $wpdb;
        $table  = LM308_DB::table( 'logs' );
        $cutoff = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $errors_24h = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM $table WHERE event_type = 'php_error' AND event_time >= %s",
            $cutoff
        ) );
        // phpcs:enable
        if ( $errors_24h > 50 ) {
            $issues[] = array(
                'severity' => 'warn',
                /* translators: %d: number of days */
                'reason'   => sprintf( __( '%d PHP errors logged in last 24h', 'lm-308-security' ), $errors_24h ),
            );
        }

        $crit_count = count( array_filter( $issues, function ( $i ) { return $i['severity'] === 'crit'; } ) );
        if ( $crit_count > 0 ) {
            $status = 'crit';
            $detail = __( 'Site is returning server errors', 'lm-308-security' );
        } elseif ( $issues ) {
            $status = 'warn';
            $detail = __( 'Some response anomalies detected', 'lm-308-security' );
        } else {
            $status = 'ok';
            $detail = sprintf(
                /* translators: %dms response time */
                __( 'Homepage responding normally (%dms)', 'lm-308-security' ),
                (int) $home['ms']
            );
        }

        return array(
            'id'           => 'response_anomalies',
            'title'        => __( 'Server response health', 'lm-308-security' ),
            'status'       => $status,
            'detail'       => $detail,
            'items'        => $issues,
            'weight'       => 8,
            'last_run'     => time(),
        );
    }

    private function probe_url( $url ) {
        $start = microtime( true );
        $response = wp_remote_get( $url, array(
            'timeout'  => 5,
            'redirection' => 0,
            'sslverify' => true,
            'headers'  => array( 'User-Agent' => 'LM 308 Security Health Check' ),
        ) );
        $ms = ( microtime( true ) - $start ) * 1000;
        if ( is_wp_error( $response ) ) {
            return array( 'code' => 0, 'ms' => $ms, 'error' => $response->get_error_message() );
        }
        return array(
            'code' => (int) wp_remote_retrieve_response_code( $response ),
            'ms'   => $ms,
        );
    }

    // ============================================================
    // CHECK 5: SSL / TLS certificate
    // ============================================================
    public function check_ssl() {
        $issues = array();
        $host   = wp_parse_url( home_url(), PHP_URL_HOST );
        $scheme = wp_parse_url( home_url(), PHP_URL_SCHEME );

        if ( $scheme !== 'https' ) {
            $issues[] = array(
                'severity' => 'crit',
                'reason'   => __( 'Site is not on HTTPS', 'lm-308-security' ),
            );
            return array(
                'id'           => 'ssl',
                'title'        => __( 'SSL certificate', 'lm-308-security' ),
                'status'       => 'crit',
                'detail'       => __( 'No HTTPS — install an SSL certificate', 'lm-308-security' ),
                'items'        => $issues,
                'weight'       => 20,
                'last_run'     => time(),
            );
        }

        // Fetch and parse cert with a stream context.
        $expiry_days = $this->ssl_days_until_expiry( $host );

        if ( $expiry_days === null ) {
            // Couldn't read cert — sandboxed PHP often blocks stream_socket_client.
            return array(
                'id'           => 'ssl',
                'title'        => __( 'SSL certificate', 'lm-308-security' ),
                'status'       => 'ok',
                'detail'       => __( 'HTTPS enabled (certificate not directly inspectable from PHP)', 'lm-308-security' ),
                'items'        => array(),
                'weight'       => 15,
                'last_run'     => time(),
            );
        }

        if ( $expiry_days < 0 ) {
            $issues[] = array(
                'severity' => 'crit',
                /* translators: %s: domain or item */
                'reason'   => sprintf( __( 'Certificate expired %d days ago', 'lm-308-security' ), abs( (int) $expiry_days ) ),
            );
            $status = 'crit';
            $detail = __( 'SSL certificate has expired', 'lm-308-security' );
        } elseif ( $expiry_days < 14 ) {
            $issues[] = array(
                'severity' => 'crit',
                /* translators: %s: domain or item */
                'reason'   => sprintf( __( 'Certificate expires in %d days', 'lm-308-security' ), (int) $expiry_days ),
            );
            $status = 'crit';
            $detail = __( 'SSL certificate expires very soon — renew immediately', 'lm-308-security' );
        } elseif ( $expiry_days < 30 ) {
            $issues[] = array(
                'severity' => 'warn',
                /* translators: %s: domain or item */
                'reason'   => sprintf( __( 'Certificate expires in %d days', 'lm-308-security' ), (int) $expiry_days ),
            );
            $status = 'warn';
            $detail = __( 'SSL certificate expires soon', 'lm-308-security' );
        } else {
            $status = 'ok';
            /* translators: %s: domain or item */
            $detail = sprintf( __( 'SSL certificate valid for %d more days', 'lm-308-security' ), (int) $expiry_days );
        }

        return array(
            'id'           => 'ssl',
            'title'        => __( 'SSL certificate', 'lm-308-security' ),
            'status'       => $status,
            'detail'       => $detail,
            'items'        => $issues,
            'weight'       => 15,
            'last_run'     => time(),
        );
    }

    private function ssl_days_until_expiry( $host ) {
        $context = stream_context_create( array(
            'ssl' => array(
                'capture_peer_cert' => true,
                'verify_peer'       => true,
                'verify_peer_name'  => true,
            ),
        ) );

        $errno = 0; $errstr = '';
        $client = @stream_socket_client( 'ssl://' . $host . ':443', $errno, $errstr, 6, STREAM_CLIENT_CONNECT, $context );
        if ( ! $client ) return null;

        $params = stream_context_get_params( $client );
        // Network socket close; WP_Filesystem doesn't handle stream sockets.
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        @fclose( $client );

        if ( empty( $params['options']['ssl']['peer_certificate'] ) ) return null;
        $info = openssl_x509_parse( $params['options']['ssl']['peer_certificate'] );
        if ( ! $info || empty( $info['validTo_time_t'] ) ) return null;
        return ( $info['validTo_time_t'] - time() ) / DAY_IN_SECONDS;
    }

    // ============================================================
    // CHECK 6: SEO spam injection
    // ============================================================
    public function check_seo_spam() {
        global $wpdb;
        $issues = array();

        // SEO spam DETECTION STRATEGY
        // ----------------------------------------------------------
        // Legitimate news/content sites may MENTION pharma names,
        // casinos, loans, etc. in editorial context — that's not spam
        // injection. Real spam has three telltales:
        //   1. Spam keywords appearing IN THE POST TITLE/SLUG
        //      (injection prefers titles for SEO weight)
        //   2. Multiple spam markers in the same post
        //      (real injection stuffs dozens of keywords)
        //   3. Hidden CSS around the spam content
        //      (invisible to visitors, indexed by Google)
        //
        // Mere substring match in post_content is NOT spam — that
        // caused massive false positives on legitimate news content
        // in v1.12.4 and earlier.
        //
        // The classic tell is "pharma name + prescription/buy/online"
        // adjacent in title, or "casino/slots" adjacent to "online/
        // jackpot/no deposit" in title.

        $title_patterns = array(
            'pharma'   => '/\b(viagra|cialis|levitra|tadalafil|sildenafil|xanax|phentermine)\s+(online|buy|cheap|prescription|overnight|rx|pills|generic)/i',
            'casino'   => '/\b(casino|slots|roulette|blackjack)\s+(online|jackpot|no\s+deposit|bonus|free\s+spins|signup)/i',
            'loans'    => '/\b(payday|quick|instant|guaranteed)\s+(loan|cash\s+advance|lender)/i',
            'replicas' => '/\breplica\s+(rolex|watches|handbags|louis\s+vuitton|gucci)/i',
        );

        // Hidden-content patterns (strongest indicator of injection).
        $hidden_patterns = array(
            'display:none',
            'visibility:hidden',
            'position:absolute;left:-9999',
            'text-indent:-9999',
            'font-size:0',
        );

        // $wpdb->posts is a WordPress core table property — trusted by
        // definition. Copied to a local to keep the SQL below readable.
        $posts_table = $wpdb->posts;
        $found_post_ids = array();

        // 1. Titles are the strongest injection target. Fetch all post
        //    titles once, then regex over them locally — much cheaper
        //    than one LIKE query per term.
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $post_rows = $wpdb->get_results(
            "SELECT ID, post_title FROM {$posts_table}
             WHERE post_status IN ('publish','draft','private','pending')
               AND post_type IN ('post','page','product')
               AND post_title != ''"
        );
        // phpcs:enable
        foreach ( $post_rows as $row ) {
            foreach ( $title_patterns as $type => $regex ) {
                if ( preg_match( $regex, $row->post_title ) ) {
                    if ( in_array( (int) $row->ID, $found_post_ids, true ) ) continue;
                    $found_post_ids[] = (int) $row->ID;
                    $issues[] = array(
                        'severity' => 'crit',
                        'reason'   => sprintf(
                            /* translators: 1: spam category, 2: post title, 3: post id */
                            __( '%1$s injection suspected in title "%2$s" (ID %3$d)', 'lm-308-security' ),
                            ucfirst( $type ),
                            $row->post_title,
                            $row->ID
                        ),
                    );
                    break;
                }
            }
        }

        // 2. Post content: flag only when a post contains BOTH spam
        //    keywords AND hidden CSS (the injection combo). Mentioning
        //    "casino" in editorial copy is fine; "casino online bonus"
        //    inside a display:none div is not.
        foreach ( $hidden_patterns as $hidden ) {
            $like_hidden = '%' . $wpdb->esc_like( $hidden ) . '%';
            // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
            $hits = $wpdb->get_results( $wpdb->prepare(
                "SELECT ID, post_title, post_content FROM {$posts_table}
                 WHERE post_status IN ('publish')
                   AND post_type IN ('post','page')
                   AND post_content LIKE %s
                 LIMIT 20",
                $like_hidden
            ) );
            // phpcs:enable
            foreach ( $hits as $h ) {
                if ( in_array( (int) $h->ID, $found_post_ids, true ) ) continue;
                // Confirm actual spam content inside the hidden container.
                $has_spam = false;
                foreach ( $title_patterns as $regex ) {
                    if ( preg_match( $regex, $h->post_content ) ) {
                        $has_spam = true;
                        break;
                    }
                }
                if ( ! $has_spam ) continue; // hidden CSS alone isn't spam
                $found_post_ids[] = (int) $h->ID;
                $issues[] = array(
                    'severity' => 'crit',
                    'reason'   => sprintf(
                        /* translators: 1: post title, 2: post id */
                        __( 'Hidden spam block in "%1$s" (ID %2$d) — likely compromised', 'lm-308-security' ),
                        $h->post_title ?: '(no title)',
                        $h->ID
                    ),
                );
            }
        }

        // (Hidden-CSS-only check removed — merged into the stricter
        // "hidden CSS AND spam term" combo above. Hidden CSS alone
        // false-positives on legitimate accessibility/screen-reader
        // techniques and modern UI frameworks.)

        // 3. Comment spam (very large counts)
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $spam_comments = (int) $wpdb->get_var(
            "SELECT COUNT(*) FROM {$wpdb->comments} WHERE comment_approved IN ('spam', '0')"
        );
        if ( $spam_comments > 500 ) {
            $issues[] = array(
                'severity' => 'warn',
                'reason'   => sprintf(
                    /* translators: %d spam comment count */
                    __( '%d unmoderated/spam comments waiting — review or clear them', 'lm-308-security' ),
                    $spam_comments
                ),
            );
        }

        $crit_count = count( array_filter( $issues, function ( $i ) { return $i['severity'] === 'crit'; } ) );

        if ( $crit_count > 0 ) {
            $status = 'crit';
            $detail = sprintf(
                /* translators: %d crit count */
                _n( '%d post contains spam content — possible compromise', '%d posts contain spam content — possible compromise', $crit_count, 'lm-308-security' ),
                $crit_count
            );
        } elseif ( $issues ) {
            $status = 'warn';
            $detail = sprintf(
                /* translators: %d warning count */
                _n( '%d minor content concern', '%d minor content concerns', count( $issues ), 'lm-308-security' ),
                count( $issues )
            );
        } else {
            $status = 'ok';
            $detail = __( 'No spam patterns found in your content', 'lm-308-security' );
        }

        return array(
            'id'           => 'seo_spam',
            'title'        => __( 'SEO spam detection', 'lm-308-security' ),
            'status'       => $status,
            'detail'       => $detail,
            'items'        => $issues,
            'action_url'   => $crit_count > 0 ? admin_url( 'edit.php' ) : '',
            'action_label' => $crit_count > 0 ? __( 'Review posts', 'lm-308-security' ) : '',
            'weight'       => 20,
            'last_run'     => time(),
        );
    }
}
