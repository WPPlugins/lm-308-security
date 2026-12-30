<?php
/**
 * LM 308 Security admin pages.
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Admin {

    /** @var LM308_Core */
    private $core;

    public function __construct( LM308_Core $core ) {
        $this->core = $core;
        add_action( 'admin_menu', array( $this, 'register_menu' ) );
        add_action( 'admin_init', array( $this, 'handle_actions' ) );
        add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
    }

    public function register_menu() {
        add_menu_page(
            __( 'LM 308 Security', 'lm-308-security' ),
            __( 'LM 308 Security', 'lm-308-security' ),
            'manage_options',
            'lm-308-security',
            array( $this, 'render_dashboard' ),
            'dashicons-shield',
            76
        );
        add_submenu_page( 'lm-308-security', __( 'Dashboard', 'lm-308-security' ),    __( 'Dashboard', 'lm-308-security' ),    'manage_options', 'lm-308-security',           array( $this, 'render_dashboard' ) );
        add_submenu_page( 'lm-308-security', __( 'Site Health', 'lm-308-security' ),  __( 'Site Health', 'lm-308-security' ),  'manage_options', 'lm-308-security-health',    array( $this, 'render_health' ) );
        add_submenu_page( 'lm-308-security', __( 'Activity Log', 'lm-308-security' ), __( 'Activity Log', 'lm-308-security' ), 'manage_options', 'lm-308-security-logs',      array( $this, 'render_logs' ) );
        add_submenu_page( 'lm-308-security', __( 'Blocklist', 'lm-308-security' ),    __( 'Blocklist', 'lm-308-security' ),    'manage_options', 'lm-308-security-blocklist', array( $this, 'render_blocklist' ) );
        add_submenu_page( 'lm-308-security', __( 'Bot Defense', 'lm-308-security' ),  __( 'Bot Defense', 'lm-308-security' ),  'manage_options', 'lm-308-security-bots',      array( $this, 'render_bots' ) );
        add_submenu_page( 'lm-308-security', __( 'Login Security', 'lm-308-security' ),__( 'Login Security', 'lm-308-security' ),'manage_options', 'lm-308-security-login',    array( $this, 'render_login_security' ) );
        add_submenu_page( 'lm-308-security', __( 'Commerce', 'lm-308-security' ),     __( 'Commerce', 'lm-308-security' ),     'manage_options', 'lm-308-security-commerce',  array( $this, 'render_commerce' ) );
        add_submenu_page( 'lm-308-security', __( 'Fraud Activity', 'lm-308-security' ),__( 'Fraud Activity', 'lm-308-security' ),'manage_options', 'lm-308-security-fraud',    array( $this, 'render_fraud' ) );
        add_submenu_page( 'lm-308-security', __( 'Settings', 'lm-308-security' ),     __( 'Settings', 'lm-308-security' ),     'manage_options', 'lm-308-security-settings',  array( $this, 'render_settings' ) );
        add_submenu_page( 'lm-308-security', __( 'Diagnostics', 'lm-308-security' ),  __( 'Diagnostics', 'lm-308-security' ),  'manage_options', 'lm-308-security-diag',      array( $this, 'render_diagnostics' ) );
        add_submenu_page( 'lm-308-security', __( 'Connect', 'lm-308-security' ),      __( 'Connect', 'lm-308-security' ),      'manage_options', 'lm-308-security-connect',   array( $this, 'render_connect' ) );
    }

    /**
     * Diagnostics — answers "why isn't the firewall blocking my test request?"
     * Runs each pattern against the current request's own query string so you
     * can see live what matches and what doesn't.
     *
     * @since 1.0.0
     */
    public function render_diagnostics() {
        $firewall_on = (bool) LM308_Settings::get( 'firewall_enabled' );
        $sql_on      = (bool) LM308_Settings::get( 'block_sql_patterns' );
        $adv_on      = (bool) LM308_Settings::get( 'block_sql_advanced' );
        $xmlrpc_on   = (bool) LM308_Settings::get( 'block_xmlrpc' );
        $ua_on       = (bool) LM308_Settings::get( 'block_suspicious_ua' );

        // Diagnostics page accepts a test payload in the query string to
        // run against the firewall patterns. Read-only, scoped to the
        // page, gated by manage_options (checked by the parent page_capability).
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash
        $test_payload = isset( $_GET['test'] ) ? sanitize_text_field( wp_unslash( $_GET['test'] ) ) : '';

        // Invoke the firewall's own pattern list by reflection — avoids
        // duplicating patterns here.
        $patterns_basic = $patterns_advanced = array();
        try {
            $r  = new ReflectionClass( 'LM308_Firewall' );
            $pb = $r->getProperty( 'bad_patterns' );
            $pb->setAccessible( true );
            $pa = $r->getProperty( 'advanced_patterns' );
            $pa->setAccessible( true );
            $instance = $r->newInstanceWithoutConstructor();
            $patterns_basic    = $pb->getValue( $instance );
            $patterns_advanced = $pa->getValue( $instance );
        } catch ( Exception $e ) { /* ignore */ }

        $hooks_registered = has_action( 'init', array( $this->core->firewall, 'inspect_request' ) );
        ?>
        <div class="wrap lm308-wrap">
            <div class="lm308-header">
                <div class="lm308-header-icon"><span class="dashicons dashicons-sos"></span></div>
                <div class="lm308-header-title">
                    <h1><?php esc_html_e( 'Diagnostics', 'lm-308-security' ); ?></h1>
                    <p class="lm308-tagline"><?php esc_html_e( 'Why is / isn\'t the firewall blocking a given request?', 'lm-308-security' ); ?></p>
                </div>
            </div>

            <div class="lm308-card">
                <h2><?php esc_html_e( 'Status', 'lm-308-security' ); ?></h2>
                <table class="widefat striped">
                    <tbody>
                        <tr><td><strong>Firewall enabled</strong></td><td><?php echo $firewall_on ? '✅ Yes' : '❌ NO — enable in Settings'; ?></td></tr>
                        <tr><td><strong>SQL/XSS pattern blocking</strong></td><td><?php echo $sql_on ? '✅ Yes' : '❌ NO — enable in Settings'; ?></td></tr>
                        <tr><td><strong>Advanced SQLi (opt-in)</strong></td><td><?php echo $adv_on ? '✅ Yes' : '⚪ Off (optional)'; ?></td></tr>
                        <tr><td><strong>Block XML-RPC</strong></td><td><?php echo $xmlrpc_on ? '✅ Yes' : '⚪ Off'; ?></td></tr>
                        <tr><td><strong>Block scanner UAs</strong></td><td><?php echo $ua_on ? '✅ Yes' : '⚪ Off'; ?></td></tr>
                        <tr><td><strong>init hook registered</strong></td><td><?php echo $hooks_registered !== false ? '✅ Yes (priority ' . esc_html( (string) $hooks_registered ) . ')' : '❌ NO — firewall never runs'; ?></td></tr>
                        <tr><td><strong>Basic patterns loaded</strong></td><td><?php echo count( $patterns_basic ); ?></td></tr>
                        <tr><td><strong>Advanced patterns loaded</strong></td><td><?php echo count( $patterns_advanced ); ?></td></tr>
                    </tbody>
                </table>
            </div>

            <div class="lm308-card">
                <h2><?php esc_html_e( 'Pattern tester', 'lm-308-security' ); ?></h2>
                <p class="description"><?php esc_html_e( 'Enter a payload below. The firewall\'s actual patterns are tested against it, right now.', 'lm-308-security' ); ?></p>
                <form method="get">
                    <input type="hidden" name="page" value="lm-308-security-diag" />
                    <input type="text" name="test" value="<?php echo esc_attr( $test_payload ); ?>" placeholder="e.g. 1' OR '1'='1'--" style="width: 100%; max-width: 600px;" />
                    <button class="button button-primary"><?php esc_html_e( 'Test', 'lm-308-security' ); ?></button>
                </form>

                <?php if ( $test_payload !== '' ) :
                    $matches_basic = array();
                    $matches_adv   = array();
                    foreach ( $patterns_basic as $p ) {
                        if ( @preg_match( $p, $test_payload ) ) $matches_basic[] = $p;
                    }
                    foreach ( $patterns_advanced as $p ) {
                        if ( @preg_match( $p, $test_payload ) ) $matches_adv[] = $p;
                    }
                ?>
                    <h3 style="margin-top: 18px;"><?php esc_html_e( 'Result', 'lm-308-security' ); ?></h3>
                    <?php if ( empty( $matches_basic ) && empty( $matches_adv ) ) : ?>
                        <p style="color: #b91c1c; font-weight: 600;">❌ <?php esc_html_e( 'NO pattern matched this payload. The firewall would NOT block it.', 'lm-308-security' ); ?></p>
                    <?php else : ?>
                        <p style="color: #065f46; font-weight: 600;">✅ <?php esc_html_e( 'At least one pattern matched. The firewall WOULD block this if a real request contained it.', 'lm-308-security' ); ?></p>
                        <?php if ( ! empty( $matches_basic ) ) : ?>
                            <strong><?php esc_html_e( 'Basic patterns matched:', 'lm-308-security' ); ?></strong>
                            <ul>
                                <?php foreach ( $matches_basic as $m ) : ?>
                                    <li><code><?php echo esc_html( $m ); ?></code></li>
                                <?php endforeach; ?>
                            </ul>
                        <?php endif; ?>
                        <?php if ( ! empty( $matches_adv ) ) : ?>
                            <strong><?php esc_html_e( 'Advanced patterns matched:', 'lm-308-security' ); ?></strong>
                            <ul>
                                <?php foreach ( $matches_adv as $m ) : ?>
                                    <li><code><?php echo esc_html( $m ); ?></code></li>
                                <?php endforeach; ?>
                            </ul>
                        <?php endif; ?>
                    <?php endif; ?>
                <?php endif; ?>
            </div>

            <div class="lm308-card">
                <h2><?php esc_html_e( 'Troubleshooting: real request not blocked?', 'lm-308-security' ); ?></h2>
                <p><?php esc_html_e( 'If the pattern tester above shows a match for your payload, but sending that payload in a real browser didn\'t fire a log entry, the request never reached WordPress. Most common causes:', 'lm-308-security' ); ?></p>
                <ol>
                    <li><strong><?php esc_html_e( 'Server-level caching', 'lm-308-security' ); ?></strong> — <?php esc_html_e( 'Hostinger, SiteGround, and Cloudflare often serve cached responses for GET requests before PHP runs. Test with a POST request or a cache-busting query string (?nocache=<timestamp>).', 'lm-308-security' ); ?></li>
                    <li><strong><?php esc_html_e( 'LiteSpeed Cache / WP Super Cache / etc.', 'lm-308-security' ); ?></strong> — <?php esc_html_e( 'Purge the cache, then disable caching during testing (plugin settings or via WP-CLI).', 'lm-308-security' ); ?></li>
                    <li><strong><?php esc_html_e( 'You\'re logged in as admin', 'lm-308-security' ); ?></strong> — <?php esc_html_e( 'The firewall skips admin requests by design. Test in an incognito window or a different browser.', 'lm-308-security' ); ?></li>
                    <li><strong><?php esc_html_e( 'A Cloudflare / server WAF blocked it first', 'lm-308-security' ); ?></strong> — <?php esc_html_e( 'If Cloudflare returns a 403 before WordPress sees the request, LM 308 Security won\'t log it — but you\'re still protected.', 'lm-308-security' ); ?></li>
                </ol>
            </div>
        </div>
        <?php
    }

    public function enqueue_assets( $hook ) {
        if ( false === strpos( (string) $hook, 'lm-308-security' ) ) return;
        wp_enqueue_style( 'lm-308-security-admin', LM308_URL . 'assets/css/admin.css', array(), LM308_VERSION );
    }

    public function handle_actions() {
        if ( ! current_user_can( 'manage_options' ) ) return;

        // Each dispatch below uses isset() only to see which named button
        // was submitted; the nonce is verified immediately via
        // check_admin_referer() inside the branch before any data is read
        // or any state is changed. Static analysis cannot see that the
        // dispatch-key isset() check cannot itself change state, so each
        // line below carries a phpcs:ignore annotation.

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if ( isset( $_POST['lm308_save_settings'] ) ) {
            check_admin_referer( 'lm308_settings' );
            $this->save_settings();
        }


        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if ( isset( $_POST['lm308_save_connect'] ) ) {
            check_admin_referer( 'lm308_connect_save' );
            $this->save_connect_settings();
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if ( isset( $_POST['lm308_connect_verify'] ) ) {
            check_admin_referer( 'lm308_connect_verify' );
            $this->handle_connect_verify();
        }



        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if ( isset( $_POST['lm308_save_hide_login'] ) ) {
            check_admin_referer( 'lm308_hide_login' );
            $this->save_hide_login();
        }

        // Dismiss the hide-login admin reminder.
        //
        // v1.12.13: nonce now required. Previously this fired on any GET with
        // ?dismiss_url_notice=1, which — although gated by `manage_options` —
        // could be triggered via a forged cross-site request. The dismiss
        // link in render_header() now carries wp_nonce_url(..., 'lm308_dismiss_url_notice').
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Nonce verified on the very next line before the state change.
        if ( isset( $_GET['dismiss_url_notice'] ) ) {
            if ( isset( $_GET['_wpnonce'] )
                && wp_verify_nonce( sanitize_key( wp_unslash( $_GET['_wpnonce'] ) ), 'lm308_dismiss_url_notice' ) ) {
                update_user_meta( get_current_user_id(), 'lm308_hide_login_seen_at', time() );
            }
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Nonce verified inside the action-dispatch branch below.
        if ( isset( $_GET['lm308_action'] ) ) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Dispatch key only; nonce is verified in the branch below before any state changes.
            $action = sanitize_key( wp_unslash( $_GET['lm308_action'] ) );
            // v1.12.13: quarantine actions dropped — scanner is log + manual
            // delete only. `malware_delete` and `malware_dismiss` replace the
            // old `quarantine_restore` / `quarantine_delete` actions.
            if ( in_array( $action, array( 'unblock', 'block', 'rebuild_baseline', 'clear_logs', 'connect_heartbeat', 'connect_poll', 'connect_flush', 'connect_disconnect', 'health_scan', 'malware_delete', 'malware_dismiss' ), true ) ) {
                check_admin_referer( 'lm308_' . $action );
            }
            switch ( $action ) {
                case 'unblock':
                    $ip = isset( $_GET['ip'] ) ? sanitize_text_field( wp_unslash( $_GET['ip'] ) ) : '';
                    if ( $ip ) {
                        $this->core->firewall->unblock_ip( $ip );
                        $this->core->logger->log( 'manual_unblock', 'IP ' . $ip . ' unblocked manually', LM308_Logger::SEVERITY_INFO );
                    }
                    wp_safe_redirect( admin_url( 'admin.php?page=lm-308-security-blocklist&unblocked=1' ) ); exit;
                case 'block':
                    $ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
                    if ( $ip && filter_var( $ip, FILTER_VALIDATE_IP ) ) {
                        $this->core->firewall->block_ip( $ip, 0, 'Manual block', true );
                        $this->core->logger->log( 'manual_block', 'IP ' . $ip . ' blocked manually', LM308_Logger::SEVERITY_INFO );
                    }
                    wp_safe_redirect( admin_url( 'admin.php?page=lm-308-security-blocklist&blocked=1' ) ); exit;
                case 'rebuild_baseline':
                    $this->core->file_monitor->rebuild_baseline();
                    wp_safe_redirect( admin_url( 'admin.php?page=lm-308-security&rebuilt=1' ) ); exit;
                case 'clear_logs':
                    global $wpdb;
                    $logs_table = LM308_DB::table( 'logs' );
                    // Table name from whitelist; cannot be parameterized.
                    // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
                    $wpdb->query( "TRUNCATE TABLE `{$logs_table}`" );
                    wp_safe_redirect( admin_url( 'admin.php?page=lm-308-security-logs&cleared=1' ) ); exit;
                case 'connect_heartbeat':
                    $this->core->connect->heartbeat();
                    wp_safe_redirect( admin_url( 'admin.php?page=lm-308-security-connect&heartbeat=1' ) ); exit;
                case 'connect_poll':
                    $this->core->connect->poll();
                    wp_safe_redirect( admin_url( 'admin.php?page=lm-308-security-connect&polled=1' ) ); exit;
                case 'connect_flush':
                    $this->core->connect->flush_events();
                    wp_safe_redirect( admin_url( 'admin.php?page=lm-308-security-connect&flushed=1' ) ); exit;
                case 'connect_disconnect':
                    LM308_Settings::update( array(
                        'sb_enabled' => 0, 'sb_api_key' => '',
                    ) );
                    LM308_Connect::unschedule_crons();
                    wp_safe_redirect( admin_url( 'admin.php?page=lm-308-security-connect&disconnected=1' ) ); exit;
                case 'health_scan':
                    $this->core->health->run_all_and_cache();
                    wp_safe_redirect( admin_url( 'admin.php?page=lm-308-security-health&scanned=1' ) ); exit;
                case 'malware_delete': {
                    $scanner = new LM308_Malware_Scanner( $this->core->logger, $this->core->alerts );
                    $path    = isset( $_GET['path'] ) ? sanitize_text_field( wp_unslash( $_GET['path'] ) ) : '';
                    $res = $scanner->delete( $path );
                    $flag = is_wp_error( $res ) ? 'qerror=' . rawurlencode( $res->get_error_message() ) : 'qdeleted=1';
                    wp_safe_redirect( admin_url( 'admin.php?page=lm-308-security-health&' . $flag ) ); exit;
                }
                case 'malware_dismiss': {
                    $scanner = new LM308_Malware_Scanner( $this->core->logger, $this->core->alerts );
                    $path    = isset( $_GET['path'] ) ? sanitize_text_field( wp_unslash( $_GET['path'] ) ) : '';
                    $scanner->mark_false_positive( $path );
                    wp_safe_redirect( admin_url( 'admin.php?page=lm-308-security-health&qdismissed=1' ) ); exit;
                }
            }
        }
    }


    private function admin_notice( $type, $msg ) {
        add_action( 'admin_notices', function () use ( $type, $msg ) {
            printf(
                '<div class="notice notice-%s is-dismissible"><p>%s</p></div>',
                esc_attr( $type ),
                esc_html( $msg )
            );
        } );
    }

    private function save_connect_settings() {
        if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ), 'lm308_connect_save' ) ) {
            return;
        }
        if ( ! current_user_can( 'manage_options' ) ) return;

        // sb_url is no longer user-editable; pin it to the constant in case
        // someone (legitimately or otherwise) modified the option directly.
        LM308_Settings::update( array(
            'sb_url'             => LM308_SERVICE_URL,
            'sb_send_events'     => isset( $_POST['sb_send_events'] ) ? 1 : 0,
            'sb_accept_commands' => isset( $_POST['sb_accept_commands'] ) ? 1 : 0,
        ) );
        $this->admin_notice( 'success', __( 'Connection settings saved.', 'lm-308-security' ) );
    }

    private function handle_connect_verify() {
        if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ), 'lm308_connect_verify' ) ) {
            return;
        }
        if ( ! current_user_can( 'manage_options' ) ) return;

        $key = sanitize_text_field( wp_unslash( $_POST['sb_api_key'] ?? '' ) );

        if ( ! $key ) {
            $this->admin_notice( 'error', __( 'API key is required.', 'lm-308-security' ) );
            return;
        }

        // Service URL is fixed to the official LM 308 Security endpoint
        // (overridable in wp-config.php for self-hosted users via
        // the LM308_SERVICE_URL constant).
        $url = LM308_SERVICE_URL;

        // Save first, then verify.
        LM308_Settings::update( array(
            'sb_enabled' => 1,
            'sb_url'     => $url,
            'sb_api_key' => $key,
        ) );

        $result = $this->core->connect->verify();
        if ( is_wp_error( $result ) ) {
            // Roll back the key on failure to avoid stale-credential state.
            LM308_Settings::update( array( 'sb_api_key' => '', 'sb_enabled' => 0 ) );
            $this->admin_notice( 'error', __( 'Verification failed:', 'lm-308-security' ) . ' ' . $result->get_error_message() );
        } else {
            LM308_Settings::update( array( 'sb_connected_at' => current_time( 'mysql' ) ) );
            // Now that we're verified, schedule the proxy crons immediately
            // (the Connect constructor only schedules if already-connected at load time).
            if ( ! wp_next_scheduled( 'lm308_supabase_heartbeat' ) ) {
                wp_schedule_event( time() + 60, 'hourly', 'lm308_supabase_heartbeat' );
            }
            if ( ! wp_next_scheduled( 'lm308_supabase_poll' ) ) {
                wp_schedule_event( time() + 120, 'lm308_5min', 'lm308_supabase_poll' );
            }
            $this->admin_notice( 'success', __( 'Connected. This site is now reporting to LM 308 Security.', 'lm-308-security' ) );
        }
    }

    public function render_connect() {
        $s            = LM308_Settings::all();
        $is_connected = LM308_Settings::connect_configured();
        $queue_size   = $this->core->connect->queue_size();
        $service_url  = LM308_SERVICE_URL;
        $service_host = wp_parse_url( $service_url, PHP_URL_HOST );
        $signup_url   = rtrim( $service_url, '/' ) . '/signup';
        $login_url    = rtrim( $service_url, '/' ) . '/login';
        $dashboard_url= rtrim( $service_url, '/' ) . '/admin';
        ?>
        <div class="wrap lm308-wrap">
            <div class="lm308-header">
                <div class="lm308-header-icon" style="background:linear-gradient(135deg,#2271b1 0%,#135e96 100%);box-shadow:0 2px 6px rgba(34,113,177,.3);"><span class="dashicons dashicons-cloud"></span></div>
                <div class="lm308-header-title">
                    <h1><?php esc_html_e( 'Connect to LM 308 Security Cloud', 'lm-308-security' ); ?></h1>
                    <p class="lm308-tagline"><?php esc_html_e( 'Optional. Monitor all your sites from one central dashboard.', 'lm-308-security' ); ?></p>
                </div>
            </div>

            <?php
            // Post-redirect success flags set by handle_actions() after a
            // nonced request succeeded. We only check isset(), never read
            // the value, and only render a translated static message.
            // phpcs:disable WordPress.Security.NonceVerification.Recommended
            foreach ( array(
                'heartbeat'    => __( 'Heartbeat sent.', 'lm-308-security' ),
                'polled'       => __( 'Polled for commands.', 'lm-308-security' ),
                'flushed'      => __( 'Event queue flushed.', 'lm-308-security' ),
                'disconnected' => __( 'Disconnected from LM 308 Security Cloud.', 'lm-308-security' ),
            ) as $k => $msg ) {
                if ( isset( $_GET[ $k ] ) ) {
                    echo '<div class="notice notice-success is-dismissible"><p>' . esc_html( $msg ) . '</p></div>';
                }
            }
            // phpcs:enable
            ?>

            <?php if ( ! $is_connected ) : ?>

                <!-- Sales / overview card -->
                <div class="lm308-connect-hero lm308-card">
                    <div class="lm308-connect-hero-body">
                        <h2 style="margin:0 0 8px;font-size:18px;"><?php esc_html_e( 'See every site from one place', 'lm-308-security' ); ?></h2>
                        <p style="margin:0 0 14px;color:var(--lm308-text-soft);line-height:1.55;">
                            <?php esc_html_e( "LM 308 Security Cloud is the central dashboard for everyone running this plugin. Connect your sites and see attacks, fraud events, and health checks across your whole portfolio in real time. Push remote unblocks. Get fleet-wide alerts.", 'lm-308-security' ); ?>
                        </p>
                        <ul class="lm308-connect-benefits">
                            <li><span class="dashicons dashicons-yes-alt"></span> <?php esc_html_e( 'Real-time view of every connected site', 'lm-308-security' ); ?></li>
                            <li><span class="dashicons dashicons-yes-alt"></span> <?php esc_html_e( 'Push IP unblocks and admin commands remotely', 'lm-308-security' ); ?></li>
                            <li><span class="dashicons dashicons-yes-alt"></span> <?php esc_html_e( 'Single inbox for all alerts (no email duplication)', 'lm-308-security' ); ?></li>
                            <li><span class="dashicons dashicons-yes-alt"></span> <?php esc_html_e( 'Free for personal use. Always optional.', 'lm-308-security' ); ?></li>
                        </ul>
                    </div>
                    <div class="lm308-connect-hero-cta">
                        <a href="<?php echo esc_url( $signup_url ); ?>" target="_blank" rel="noopener" class="button button-primary button-hero" style="display:flex;align-items:center;justify-content:center;gap:8px;">
                            <span class="dashicons dashicons-external" style="margin-top:3px;"></span>
                            <?php esc_html_e( 'Create free account', 'lm-308-security' ); ?>
                        </a>
                        <p style="font-size:12px;color:var(--lm308-text-mute);text-align:center;margin:10px 0 0;">
                            <?php
                            printf(
                                /* translators: %s: signup host */
                                esc_html__( 'You will be redirected to %s', 'lm-308-security' ),
                                '<strong>' . esc_html( $service_host ) . '</strong>'
                            );
                            ?>
                        </p>
                        <p style="font-size:12px;color:var(--lm308-text-mute);text-align:center;margin:14px 0 0;">
                            <?php esc_html_e( 'Already have an account?', 'lm-308-security' ); ?>
                            <a href="<?php echo esc_url( $login_url ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Sign in', 'lm-308-security' ); ?></a>
                        </p>
                    </div>
                </div>

                <!-- Connect form -->
                <h2 class="lm308-section-h"><?php esc_html_e( 'Paste your API key', 'lm-308-security' ); ?></h2>
                <div class="lm308-card">
                    <p style="margin:0 0 14px;color:var(--lm308-text-soft);">
                        <?php
                        printf(
                            /* translators: 1: dashboard URL, 2: dashboard host */
                            esc_html__( "Sign in to %1\$s, copy your site API key, and paste it below. The plugin handles the rest.", 'lm-308-security' ),
                            '<a href="' . esc_url( $dashboard_url ) . '" target="_blank" rel="noopener">' . esc_html( $service_host ) . '</a>'
                        );
                        ?>
                    </p>

                    <form method="post">
                        <?php wp_nonce_field( 'lm308_connect_verify' ); ?>

                        <div class="lm308-connect-field">
                            <label for="sb_api_key" class="lm308-connect-label"><?php esc_html_e( 'API key', 'lm-308-security' ); ?></label>
                            <input
                                type="password"
                                name="sb_api_key"
                                id="sb_api_key"
                                class="lm308-connect-input"
                                placeholder="ss_••••••••••••••••••••••••••••"
                                required
                                autocomplete="off"
                                autocapitalize="off"
                                spellcheck="false"
                            />
                            <p class="lm308-connect-help">
                                <span class="dashicons dashicons-shield" style="font-size:14px;width:14px;height:14px;vertical-align:middle;color:var(--lm308-text-mute);"></span>
                                <?php esc_html_e( 'Stored encrypted in your database. Never sent to anyone else.', 'lm-308-security' ); ?>
                            </p>
                        </div>

                        <p style="margin-top:16px;">
                            <button type="submit" name="lm308_connect_verify" class="button button-primary"><?php esc_html_e( 'Connect this site', 'lm-308-security' ); ?></button>
                        </p>
                    </form>
                </div>

                <!-- Service info, collapsed -->
                <details class="lm308-connect-advanced">
                    <summary><?php esc_html_e( 'Advanced: self-hosting or custom service URL', 'lm-308-security' ); ?></summary>
                    <div style="padding:14px 16px;background:var(--lm308-bg-soft);border-radius:var(--lm308-radius-sm);margin-top:8px;font-size:13px;color:var(--lm308-text-soft);line-height:1.6;">
                        <p style="margin:0 0 8px;">
                            <?php esc_html_e( 'The plugin connects to:', 'lm-308-security' ); ?>
                            <code><?php echo esc_html( $service_url ); ?></code>
                        </p>
                        <p style="margin:0;">
                            <?php esc_html_e( 'Running your own LM 308 Security proxy? Override the service URL by adding this line to wp-config.php:', 'lm-308-security' ); ?>
                        </p>
                        <code style="display:block;margin-top:6px;padding:8px 12px;background:var(--lm308-bg);border-radius:var(--lm308-radius-sm);font-size:12px;">define('LM308_SERVICE_URL', 'https://your-proxy.example.com');</code>
                    </div>
                </details>

            <?php else : ?>

                <!-- Connected status -->
                <div class="lm308-card lm308-callout lm308-callout--success" style="padding:18px 20px;margin-bottom:18px;">
                    <span class="dashicons dashicons-yes-alt"></span>
                    <div>
                        <strong style="font-size:15px;"><?php esc_html_e( 'This site is connected to LM 308 Security Cloud', 'lm-308-security' ); ?></strong>
                        <p style="margin:4px 0 0;">
                            <a href="<?php echo esc_url( $dashboard_url ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Open your central dashboard →', 'lm-308-security' ); ?></a>
                        </p>
                    </div>
                </div>

                <h2 class="lm308-section-h"><?php esc_html_e( 'Connection status', 'lm-308-security' ); ?></h2>
                <div class="lm308-card">
                    <table class="widefat striped">
                        <tbody>
                            <tr><th><?php esc_html_e( 'Service', 'lm-308-security' ); ?></th><td><code><?php echo esc_html( $s['sb_url'] ); ?></code></td></tr>
                            <tr><th><?php esc_html_e( 'Connected at', 'lm-308-security' ); ?></th><td><?php echo esc_html( $s['sb_connected_at'] ?: __( 'unknown', 'lm-308-security' ) ); ?></td></tr>
                            <tr><th><?php esc_html_e( 'Last heartbeat', 'lm-308-security' ); ?></th>
                                <td><?php echo esc_html( $s['sb_last_heartbeat'] ?: __( 'never', 'lm-308-security' ) ); ?>
                                    <a class="button button-small" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=lm-308-security-connect&lm308_action=connect_heartbeat' ), 'lm308_connect_heartbeat' ) ); ?>"><?php esc_html_e( 'Send now', 'lm-308-security' ); ?></a>
                                </td></tr>
                            <tr><th><?php esc_html_e( 'Last poll', 'lm-308-security' ); ?></th>
                                <td><?php echo esc_html( $s['sb_last_poll'] ?: __( 'never', 'lm-308-security' ) ); ?>
                                    <a class="button button-small" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=lm-308-security-connect&lm308_action=connect_poll' ), 'lm308_connect_poll' ) ); ?>"><?php esc_html_e( 'Poll now', 'lm-308-security' ); ?></a>
                                </td></tr>
                            <tr><th><?php esc_html_e( 'Event queue', 'lm-308-security' ); ?></th>
                                <td><?php
                                /* translators: %d: pending events count */
                                echo esc_html( sprintf( __( '%d events pending', 'lm-308-security' ), $queue_size ) );
                                ?>
                                    <a class="button button-small" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=lm-308-security-connect&lm308_action=connect_flush' ), 'lm308_connect_flush' ) ); ?>"><?php esc_html_e( 'Flush now', 'lm-308-security' ); ?></a>
                                </td></tr>
                        </tbody>
                    </table>
                </div>

                <h2 class="lm308-section-h"><?php esc_html_e( 'What gets sent', 'lm-308-security' ); ?></h2>
                <div class="lm308-card">
                    <form method="post">
                        <?php wp_nonce_field( 'lm308_connect_save' ); ?>
                        <table class="form-table" style="margin-top:0;">
                            <tr><th><?php esc_html_e( 'Send security events', 'lm-308-security' ); ?></th>
                                <td><label><input type="checkbox" name="sb_send_events" <?php checked( $s['sb_send_events'], 1 ); ?> /> <?php esc_html_e( 'Forward logs in 5-minute batches', 'lm-308-security' ); ?></label></td></tr>
                            <tr><th><?php esc_html_e( 'Accept admin commands', 'lm-308-security' ); ?></th>
                                <td><label><input type="checkbox" name="sb_accept_commands" <?php checked( $s['sb_accept_commands'], 1 ); ?> /> <?php esc_html_e( 'Allow remote unblock / block commands from the central dashboard', 'lm-308-security' ); ?></label></td></tr>
                        </table>
                        <p><button type="submit" name="lm308_save_connect" class="button button-primary"><?php esc_html_e( 'Save preferences', 'lm-308-security' ); ?></button></p>
                    </form>
                </div>

                <p style="margin-top:24px;">
                    <a class="button button-link-delete" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=lm-308-security-connect&lm308_action=connect_disconnect' ), 'lm308_connect_disconnect' ) ); ?>">
                        <?php esc_html_e( 'Disconnect this site', 'lm-308-security' ); ?>
                    </a>
                </p>

            <?php endif; ?>
        </div>
        <?php
    }

    private function save_settings() {
        // Defense in depth: even though handle_actions() called
        // check_admin_referer( 'lm308_settings' ) before us, re-verify here so
        // PCP can see the nonce check inline.
        if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ), 'lm308_settings' ) ) {
            return;
        }
        if ( ! current_user_can( 'manage_options' ) ) return;

        // Sanitization note: the integer inputs below each run through
        // sanitize_text_field() before being cast to int + clamped. Cast
        // alone would be safe, but Plugin Check wants to see an explicit
        // sanitizer first; this satisfies it without changing behavior.
        $values = array(
            'login_max_attempts'    => max( 1, min( 50, (int) sanitize_text_field( wp_unslash( $_POST['login_max_attempts'] ?? '5' ) ) ) ),
            'login_lockout_minutes' => max( 1, min( 10080, (int) sanitize_text_field( wp_unslash( $_POST['login_lockout_minutes'] ?? '30' ) ) ) ),
            'login_window_minutes'  => max( 1, min( 1440, (int) sanitize_text_field( wp_unslash( $_POST['login_window_minutes'] ?? '15' ) ) ) ),
            'firewall_enabled'      => isset( $_POST['firewall_enabled'] ) ? 1 : 0,
            'block_xmlrpc'          => isset( $_POST['block_xmlrpc'] ) ? 1 : 0,
            'block_user_enum'       => isset( $_POST['block_user_enum'] ) ? 1 : 0,
            'block_suspicious_ua'   => isset( $_POST['block_suspicious_ua'] ) ? 1 : 0,
            'block_sql_patterns'    => isset( $_POST['block_sql_patterns'] ) ? 1 : 0,
            'block_sql_advanced'    => isset( $_POST['block_sql_advanced'] ) ? 1 : 0,
            'block_malware_scan'    => isset( $_POST['block_malware_scan'] ) ? 1 : 0,
            'spam_guard_enabled'    => isset( $_POST['spam_guard_enabled'] ) ? 1 : 0,
            'file_monitor_enabled'  => isset( $_POST['file_monitor_enabled'] ) ? 1 : 0,
            'alert_email'           => sanitize_email( wp_unslash( $_POST['alert_email'] ?? '' ) ),
            'alert_on_lockout'      => isset( $_POST['alert_on_lockout'] ) ? 1 : 0,
            'alert_on_file_change'  => isset( $_POST['alert_on_file_change'] ) ? 1 : 0,
            'alert_on_admin_login'  => isset( $_POST['alert_on_admin_login'] ) ? 1 : 0,
            'log_retention_days'    => max( 1, min( 365, (int) sanitize_text_field( wp_unslash( $_POST['log_retention_days'] ?? '30' ) ) ) ),
            'trust_proxy_header'    => in_array(
                sanitize_text_field( wp_unslash( $_POST['trust_proxy_header'] ?? '' ) ),
                array( '', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' ),
                true
            ) ? sanitize_text_field( wp_unslash( $_POST['trust_proxy_header'] ?? '' ) ) : '',

            // Commerce protections (apply to all active platform adapters)
            'commerce_protect_checkout_rate_limit' => isset( $_POST['commerce_protect_checkout_rate_limit'] ) ? 1 : 0,
            'commerce_protect_payment_failures'    => isset( $_POST['commerce_protect_payment_failures'] ) ? 1 : 0,
            'commerce_protect_coupon_brute_force'  => isset( $_POST['commerce_protect_coupon_brute_force'] ) ? 1 : 0,
            'commerce_protect_signup_throttle'     => isset( $_POST['commerce_protect_signup_throttle'] ) ? 1 : 0,
            'commerce_protect_price_tampering'     => isset( $_POST['commerce_protect_price_tampering'] ) ? 1 : 0,
            'commerce_protect_ip_velocity'         => isset( $_POST['commerce_protect_ip_velocity'] ) ? 1 : 0,
            'commerce_protect_refund_abuse'        => isset( $_POST['commerce_protect_refund_abuse'] ) ? 1 : 0,
            'commerce_protect_coupon_stacking'     => isset( $_POST['commerce_protect_coupon_stacking'] ) ? 1 : 0,
            'commerce_protect_api_rate_limit'      => isset( $_POST['commerce_protect_api_rate_limit'] ) ? 1 : 0,
            'woo_badge_enabled'     => isset( $_POST['woo_badge_enabled'] ) ? 1 : 0,
            'woo_badge_footer'      => isset( $_POST['woo_badge_footer'] ) ? 1 : 0,
        );
        $raw_paths = sanitize_textarea_field( wp_unslash( $_POST['file_scan_paths'] ?? '' ) );
        $values['file_scan_paths'] = array_values( array_filter( array_map( 'trim', explode( "\n", $raw_paths ) ) ) );

        LM308_Settings::update( $values );
        add_action( 'admin_notices', function () {
            echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Settings saved.', 'lm-308-security' ) . '</p></div>';
        } );
    }

    /**
     * Save the hide-login form. Special care: validate the slug and email
     * the admin the new URL on first activation.
     */
    private function save_hide_login() {
        if ( ! isset( $_POST['_wpnonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ), 'lm308_hide_login' ) ) {
            return;
        }
        if ( ! current_user_can( 'manage_options' ) ) return;

        $enabled = isset( $_POST['hide_login_enabled'] ) ? 1 : 0;
        $slug    = isset( $_POST['hide_login_slug'] ) ? sanitize_key( wp_unslash( $_POST['hide_login_slug'] ) ) : '';

        if ( $enabled && ! $this->core->login_hide->valid_slug( $slug ) ) {
            add_action( 'admin_notices', function () {
                echo '<div class="notice notice-error is-dismissible"><p>' .
                    esc_html__( 'Invalid login slug. Use 4-50 letters, digits, dashes, or underscores. Reserved words like "login" or "admin" cannot be used.', 'lm-308-security' ) .
                '</p></div>';
            } );
            return;
        }

        $was_enabled = (int) LM308_Settings::get( 'hide_login_enabled', 0 );
        LM308_Settings::update( array(
            'hide_login_enabled' => $enabled,
            'hide_login_slug'    => $slug,
        ) );

        // If this is the first time enabling, email the admin the new URL.
        if ( $enabled && ! $was_enabled ) {
            $url = home_url( '/' . $slug . '/' );
            $this->core->alerts->send(
                __( 'Your custom login URL', 'lm-308-security' ),
                sprintf(
                    /* translators: %s: new login URL */
                    __( "You just enabled LM 308 Security's Hide Login feature.\n\nYour new login URL is:\n%s\n\nSave this URL. The old /wp-login.php now returns a 404.\n\nIf you ever lock yourself out, you can disable hiding by adding this line to wp-config.php:\n\ndefine('LM308_HIDE_LOGIN_OVERRIDE', true);", 'lm-308-security' ),
                    $url
                ),
                'hide_login_enabled'
            );
            $this->core->logger->log(
                'login_hide_enabled',
                sprintf( 'Hide-login enabled with slug %s', $slug ),
                LM308_Logger::SEVERITY_INFO
            );
        }

        add_action( 'admin_notices', function () use ( $enabled, $slug ) {
            if ( $enabled ) {
                $url = esc_html( home_url( '/' . $slug . '/' ) );
                echo '<div class="notice notice-success is-dismissible"><p><strong>' .
                    esc_html__( 'Hide login saved.', 'lm-308-security' ) . '</strong> ' .
                    esc_html__( 'Your new login URL:', 'lm-308-security' ) .
                    ' <code>' . esc_html( $url ) . '</code></p></div>';
            } else {
                echo '<div class="notice notice-success is-dismissible"><p>' .
                    esc_html__( 'Hide login disabled. /wp-login.php is back to default.', 'lm-308-security' ) .
                '</p></div>';
            }
        } );
    }

    /**
     * Compute the Site Risk Score from current configuration + recent activity + site health.
     * Returns array of [score (0-100), grade (A/B/C/D/F), label, issues[]].
     */
    private function risk_score() {
        $score = 100;
        $issues = array();
        $s = LM308_Settings::all();

        if ( ! $s['firewall_enabled'] ) { $score -= 25; $issues[] = __( 'Firewall is disabled', 'lm-308-security' ); }
        if ( ! $s['block_xmlrpc'] )     { $score -= 5;  $issues[] = __( 'XML-RPC blocking is off', 'lm-308-security' ); }
        if ( ! $s['block_sql_patterns']){ $score -= 10; $issues[] = __( 'SQL injection pattern blocking is off', 'lm-308-security' ); }
        if ( ! $s['file_monitor_enabled'] ) { $score -= 15; $issues[] = __( 'File integrity monitoring is disabled', 'lm-308-security' ); }
        if ( ! is_email( $s['alert_email'] ) ) { $score -= 10; $issues[] = __( 'No alert email configured', 'lm-308-security' ); }
        if ( $this->core->file_monitor->file_count() === 0 ) {
            $score -= 10; $issues[] = __( 'File integrity baseline not built yet', 'lm-308-security' );
        }
        if ( ! $s['hide_login_enabled'] ) {
            $score -= 5; $issues[] = __( 'Login URL is at default /wp-login.php', 'lm-308-security' );
        }
        if ( $this->has_admin_user_named_admin() ) {
            $score -= 10; $issues[] = __( 'A user named "admin" exists — primary brute-force target', 'lm-308-security' );
        }

        // Penalize recent critical events that haven't been investigated.
        $stats = $this->core->logger->stats_24h();
        if ( $stats['critical'] > 0 ) { $score -= min( 20, $stats['critical'] * 2 ); $issues[] = sprintf(
            /* translators: %d: number of critical events in last 24h */
            __( '%d critical event(s) in the last 24 hours', 'lm-308-security' ),
            $stats['critical']
        ); }

        // Site Health findings: each unhealthy check subtracts based on weight + severity.
        $health = $this->core->health->get_cached();
        foreach ( $health['checks'] as $hc ) {
            if ( $hc['status'] === 'warn' ) {
                $penalty = (int) round( $hc['weight'] * 0.5 );
                $score -= $penalty;
                $issues[] = $hc['title'] . ': ' . $hc['detail'];
            } elseif ( $hc['status'] === 'crit' ) {
                $score -= (int) $hc['weight'];
                $issues[] = $hc['title'] . ': ' . $hc['detail'];
            }
        }

        $score = max( 0, min( 100, $score ) );
        if ( $score >= 90 )      { $grade = 'A'; $label = __( 'Low risk', 'lm-308-security' ); }
        elseif ( $score >= 75 )  { $grade = 'B'; $label = __( 'Moderate risk', 'lm-308-security' ); }
        elseif ( $score >= 60 )  { $grade = 'C'; $label = __( 'Elevated risk', 'lm-308-security' ); }
        elseif ( $score >= 40 )  { $grade = 'D'; $label = __( 'High risk', 'lm-308-security' ); }
        else                     { $grade = 'F'; $label = __( 'Critical risk', 'lm-308-security' ); }

        return compact( 'score', 'grade', 'label', 'issues' );
    }

    public function render_dashboard() {
        $stats     = $this->core->logger->stats_24h();
        $hourly    = $this->core->logger->hourly_24h();
        $offenders = $this->core->logger->top_offenders( 5 );
        $recent    = $this->core->logger->recent( 8 );
        $blocked   = $this->core->firewall->list_blocked( 5 );
        $risk      = $this->risk_score();
        $file_count = $this->core->file_monitor->file_count();
        $last_scan  = $this->core->file_monitor->last_scan();

        $max_hourly = max( 1, max( array_column( $hourly, 'count' ) ) );
        ?>
        <div class="wrap lm308-wrap">
            <div class="lm308-header">
                <div class="lm308-header-icon"><span class="dashicons dashicons-shield"></span></div>
                <div class="lm308-header-title">
                    <h1><?php esc_html_e( 'LM 308 Security', 'lm-308-security' ); ?></h1>
                    <p class="lm308-tagline"><?php esc_html_e( 'WordPress security dashboard', 'lm-308-security' ); ?></p>
                </div>
            </div>

            <?php // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Informational flash set by nonced handle_actions() redirect. ?>
            <?php if ( isset( $_GET['rebuilt'] ) ) : ?>
                <div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'File integrity baseline rebuilt.', 'lm-308-security' ); ?></p></div>
            <?php endif; ?>

            <div class="lm308-hero">
                <div class="lm308-score lm308-score--<?php echo esc_attr( strtolower( $risk['grade'] ) ); ?>">
                    <div class="lm308-score-grade"><?php echo esc_html( $risk['grade'] ); ?></div>
                    <div class="lm308-score-num"><?php echo esc_html( $risk['score'] ); ?>/100</div>
                    <div class="lm308-score-label"><?php echo esc_html( $risk['label'] ); ?></div>
                    <div class="lm308-score-title"><?php esc_html_e( 'Site Risk Score', 'lm-308-security' ); ?></div>
                </div>
                <div class="lm308-hero-issues">
                    <h2><?php esc_html_e( 'Risk findings', 'lm-308-security' ); ?></h2>
                    <?php if ( empty( $risk['issues'] ) ) : ?>
                        <p class="lm308-all-good"><span class="dashicons dashicons-yes-alt"></span> <?php esc_html_e( 'No active risks found. All recommended protections are on.', 'lm-308-security' ); ?></p>
                    <?php else : ?>
                        <ul class="lm308-issues">
                            <?php foreach ( $risk['issues'] as $issue ) : ?>
                                <li><span class="dashicons dashicons-warning"></span> <?php echo esc_html( $issue ); ?></li>
                            <?php endforeach; ?>
                        </ul>
                        <p style="margin-top:12px;font-size:12px;">
                            <a href="<?php echo esc_url( admin_url( 'admin.php?page=lm-308-security-health' ) ); ?>"><?php esc_html_e( 'See full Site Health report →', 'lm-308-security' ); ?></a>
                        </p>
                    <?php endif; ?>
                </div>
            </div>

            <div class="lm308-stat-row">
                <div class="lm308-stat">
                    <div class="lm308-stat-icon"><span class="dashicons dashicons-chart-bar"></span></div>
                    <div class="lm308-stat-num"><?php echo esc_html( number_format_i18n( $stats['total'] ) ); ?></div>
                    <div class="lm308-stat-label"><?php esc_html_e( 'Events (24h)', 'lm-308-security' ); ?></div>
                </div>
                <div class="lm308-stat lm308-stat--warning">
                    <div class="lm308-stat-icon"><span class="dashicons dashicons-warning"></span></div>
                    <div class="lm308-stat-num"><?php echo esc_html( number_format_i18n( $stats['warning'] ) ); ?></div>
                    <div class="lm308-stat-label"><?php esc_html_e( 'Warnings', 'lm-308-security' ); ?></div>
                </div>
                <div class="lm308-stat lm308-stat--critical">
                    <div class="lm308-stat-icon"><span class="dashicons dashicons-dismiss"></span></div>
                    <div class="lm308-stat-num"><?php echo esc_html( number_format_i18n( $stats['critical'] ) ); ?></div>
                    <div class="lm308-stat-label"><?php esc_html_e( 'Critical', 'lm-308-security' ); ?></div>
                </div>
                <div class="lm308-stat">
                    <div class="lm308-stat-icon"><span class="dashicons dashicons-lock"></span></div>
                    <div class="lm308-stat-num"><?php echo esc_html( number_format_i18n( $stats['failed_logins'] ) ); ?></div>
                    <div class="lm308-stat-label"><?php esc_html_e( 'Failed logins', 'lm-308-security' ); ?></div>
                </div>
                <div class="lm308-stat">
                    <div class="lm308-stat-icon"><span class="dashicons dashicons-shield"></span></div>
                    <div class="lm308-stat-num"><?php echo esc_html( number_format_i18n( count( $blocked ) ) ); ?></div>
                    <div class="lm308-stat-label"><?php esc_html_e( 'Blocked IPs', 'lm-308-security' ); ?></div>
                </div>
                <div class="lm308-stat">
                    <div class="lm308-stat-icon"><span class="dashicons dashicons-media-default"></span></div>
                    <div class="lm308-stat-num"><?php echo esc_html( number_format_i18n( $file_count ) ); ?></div>
                    <div class="lm308-stat-label"><?php esc_html_e( 'Files watched', 'lm-308-security' ); ?></div>
                </div>
            </div>

            <?php if ( $this->core->commerce && $this->core->commerce->has_any() ) :
                $cs        = $this->core->commerce->aggregate_stats_24h();
                $adapters  = $this->core->commerce->adapters();
                $platform_names = array();
                foreach ( $adapters as $a ) $platform_names[] = $a->platform_label();
                ?>
                <div class="lm308-card lm308-woo-card">
                    <div class="lm308-card-head">
                        <h2><span class="dashicons dashicons-cart" style="vertical-align:middle;margin-right:6px;color:#7e57c2;"></span> <?php esc_html_e( 'Commerce protection (24h)', 'lm-308-security' ); ?></h2>
                        <span class="lm308-woo-status"><span class="dashicons dashicons-yes-alt" style="color:#00a32a;"></span> <?php echo esc_html( implode( ' + ', $platform_names ) ); ?></span>
                    </div>
                    <div class="lm308-woo-stats">
                        <div class="lm308-woo-stat">
                            <div class="lm308-woo-stat-icon" style="background:#fee2e2;color:#991b1b;"><span class="dashicons dashicons-cart"></span></div>
                            <div>
                                <div class="lm308-woo-stat-num"><?php echo esc_html( number_format_i18n( $cs['checkout_blocked'] ) ); ?></div>
                                <div class="lm308-woo-stat-label"><?php esc_html_e( 'Checkout abuse blocks', 'lm-308-security' ); ?></div>
                            </div>
                        </div>
                        <div class="lm308-woo-stat">
                            <div class="lm308-woo-stat-icon" style="background:#fef3c7;color:#92400e;"><span class="dashicons dashicons-money-alt"></span></div>
                            <div>
                                <div class="lm308-woo-stat-num"><?php echo esc_html( number_format_i18n( $cs['payment_failed'] ) ); ?></div>
                                <div class="lm308-woo-stat-label"><?php esc_html_e( 'Payment failures', 'lm-308-security' ); ?></div>
                            </div>
                        </div>
                        <div class="lm308-woo-stat">
                            <div class="lm308-woo-stat-icon" style="background:#fce7f3;color:#9d174d;"><span class="dashicons dashicons-tickets-alt"></span></div>
                            <div>
                                <div class="lm308-woo-stat-num"><?php echo esc_html( number_format_i18n( $cs['coupon_blocked'] ) ); ?></div>
                                <div class="lm308-woo-stat-label"><?php esc_html_e( 'Coupon abuse', 'lm-308-security' ); ?></div>
                            </div>
                        </div>
                        <div class="lm308-woo-stat">
                            <div class="lm308-woo-stat-icon" style="background:#dbeafe;color:#1e40af;"><span class="dashicons dashicons-admin-users"></span></div>
                            <div>
                                <div class="lm308-woo-stat-num"><?php echo esc_html( number_format_i18n( $cs['signup_blocked'] ) ); ?></div>
                                <div class="lm308-woo-stat-label"><?php esc_html_e( 'Fake signups stopped', 'lm-308-security' ); ?></div>
                            </div>
                        </div>
                        <?php if ( $cs['fraud_blocked'] > 0 ) : ?>
                        <div class="lm308-woo-stat lm308-woo-stat--alert">
                            <div class="lm308-woo-stat-icon" style="background:#fef2f2;color:#991b1b;"><span class="dashicons dashicons-warning"></span></div>
                            <div>
                                <div class="lm308-woo-stat-num"><?php echo esc_html( number_format_i18n( $cs['fraud_blocked'] ) ); ?></div>
                                <div class="lm308-woo-stat-label"><?php esc_html_e( 'Fraud orders blocked', 'lm-308-security' ); ?></div>
                            </div>
                        </div>
                        <?php endif; ?>
                    </div>
                </div>
            <?php endif; ?>

            <div class="lm308-card">
                <h2><?php esc_html_e( 'Activity — last 24 hours', 'lm-308-security' ); ?></h2>
                <div class="lm308-chart">
                    <?php foreach ( $hourly as $h ) :
                        $pct = (int) round( ( $h['count'] / $max_hourly ) * 100 );
                        $tone = $h['count'] === 0 ? 'zero' : ( $h['count'] > $max_hourly * 0.66 ? 'high' : ( $h['count'] > $max_hourly * 0.33 ? 'mid' : 'low' ) );
                    ?>
                        <div class="lm308-bar lm308-bar--<?php echo esc_attr( $tone ); ?>" title="<?php echo esc_attr( $h['label'] . ': ' . $h['count'] ); ?>">
                            <div class="lm308-bar-fill" style="height: <?php echo esc_attr( max( 2, $pct ) ); ?>%"></div>
                            <div class="lm308-bar-label"><?php echo esc_html( $h['label'] ); ?></div>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>

            <div class="lm308-grid">
                <div class="lm308-card">
                    <h2><?php esc_html_e( 'Top offenders (7d)', 'lm-308-security' ); ?></h2>
                    <?php if ( empty( $offenders ) ) : ?>
                        <p class="lm308-empty"><?php esc_html_e( 'No suspicious IPs detected this week.', 'lm-308-security' ); ?></p>
                    <?php else : ?>
                        <ul class="lm308-iplist">
                            <?php foreach ( $offenders as $o ) : ?>
                                <li>
                                    <span class="lm308-ip-addr"><?php echo esc_html( $o->ip_address ); ?></span>
                                    <span class="lm308-ip-meta">
                                        <span class="lm308-ip-hits"><?php echo (int) $o->hits; ?> <?php esc_html_e( 'hits', 'lm-308-security' ); ?></span>
                                        <span><?php echo esc_html( human_time_diff( strtotime( $o->last_seen ) ) ); ?> <?php esc_html_e( 'ago', 'lm-308-security' ); ?></span>
                                    </span>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                    <?php endif; ?>
                </div>

                <div class="lm308-card">
                    <div class="lm308-card-head">
                        <h2><?php esc_html_e( 'Currently blocked', 'lm-308-security' ); ?></h2>
                        <a class="button button-small" href="<?php echo esc_url( admin_url( 'admin.php?page=lm-308-security-blocklist' ) ); ?>"><?php esc_html_e( 'Manage', 'lm-308-security' ); ?></a>
                    </div>
                    <?php if ( empty( $blocked ) ) : ?>
                        <p class="lm308-empty"><?php esc_html_e( 'No IPs are currently blocked.', 'lm-308-security' ); ?></p>
                    <?php else : ?>
                        <ul class="lm308-iplist">
                            <?php foreach ( $blocked as $row ) : ?>
                                <li>
                                    <span class="lm308-ip-addr"><?php echo esc_html( $row->ip_address ); ?></span>
                                    <span class="lm308-ip-meta">
                                        <span><?php echo esc_html( $row->reason ); ?></span>
                                        <span><?php /* phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- returns pre-escaped HTML */ echo $this->expires_html( $row ); ?></span>
                                    </span>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                    <?php endif; ?>
                </div>
            </div>

            <div class="lm308-card">
                <h2><?php esc_html_e( 'Recent activity', 'lm-308-security' ); ?></h2>
                <?php $this->render_log_table( $this->group_log_events( $recent ), true ); ?>
                <p><a class="button button-small" href="<?php echo esc_url( admin_url( 'admin.php?page=lm-308-security-logs' ) ); ?>"><?php esc_html_e( 'View all activity', 'lm-308-security' ); ?></a></p>
            </div>

            <div class="lm308-card">
                <h2><?php esc_html_e( 'File integrity', 'lm-308-security' ); ?></h2>
                <div class="lm308-file-card">
                    <div class="lm308-file-info">
                        <div class="lm308-file-icon"><span class="dashicons dashicons-media-default"></span></div>
                        <div class="lm308-file-text">
                            <?php if ( $file_count === 0 ) : ?>
                                <div class="lm308-file-count"><?php esc_html_e( 'Baseline not built', 'lm-308-security' ); ?></div>
                                <div class="lm308-file-meta"><?php esc_html_e( 'Click to scan your WordPress core files now', 'lm-308-security' ); ?></div>
                            <?php else : ?>
                                <div class="lm308-file-count"><?php echo esc_html( number_format_i18n( $file_count ) ); ?> <?php esc_html_e( 'files indexed', 'lm-308-security' ); ?></div>
                                <div class="lm308-file-meta"><?php esc_html_e( 'Last scan:', 'lm-308-security' ); ?> <?php echo $last_scan ? esc_html( human_time_diff( strtotime( $last_scan ) ) ) . ' ' . esc_html__( 'ago', 'lm-308-security' ) : esc_html__( 'never', 'lm-308-security' ); ?></div>
                            <?php endif; ?>
                        </div>
                    </div>
                    <a class="button button-primary" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=lm-308-security&lm308_action=rebuild_baseline' ), 'lm308_rebuild_baseline' ) ); ?>">
                        <?php esc_html_e( 'Rebuild baseline now', 'lm-308-security' ); ?>
                    </a>
                </div>
            </div>
        </div>
        <?php
    }

    public function render_logs() {
        // Filter params are read-only, used to narrow the log view. Page is
        // gated by manage_options; these are not state-changing inputs.
        // phpcs:disable WordPress.Security.NonceVerification.Recommended
        $severity_filter = isset( $_GET['severity'] ) ? (int) sanitize_text_field( wp_unslash( $_GET['severity'] ) ) : 0;
        $type_filter     = isset( $_GET['event_type'] ) ? sanitize_key( wp_unslash( $_GET['event_type'] ) ) : '';
        // phpcs:enable
        $rows = $this->core->logger->recent( 300, array(
            'severity'   => $severity_filter,
            'event_type' => $type_filter,
        ) );
        ?>
        <div class="wrap lm308-wrap">
            <div class="lm308-header">
                <div class="lm308-header-icon"><span class="dashicons dashicons-list-view"></span></div>
                <div class="lm308-header-title">
                    <h1><?php esc_html_e( 'Activity Log', 'lm-308-security' ); ?></h1>
                    <p class="lm308-tagline"><?php esc_html_e( 'Every security event, in one feed', 'lm-308-security' ); ?></p>
                </div>
            </div>

            <?php // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Informational flash set by nonced handle_actions() redirect. ?>
            <?php if ( isset( $_GET['cleared'] ) ) : ?>
                <div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Logs cleared.', 'lm-308-security' ); ?></p></div>
            <?php endif; ?>

            <form method="get" class="lm308-filter-bar">
                <input type="hidden" name="page" value="lm-308-security-logs" />
                <label><?php esc_html_e( 'Min severity', 'lm-308-security' ); ?>
                    <select name="severity">
                        <option value="0" <?php selected( $severity_filter, 0 ); ?>><?php esc_html_e( 'Any', 'lm-308-security' ); ?></option>
                        <option value="2" <?php selected( $severity_filter, 2 ); ?>><?php esc_html_e( 'Notice+', 'lm-308-security' ); ?></option>
                        <option value="3" <?php selected( $severity_filter, 3 ); ?>><?php esc_html_e( 'Warning+', 'lm-308-security' ); ?></option>
                        <option value="4" <?php selected( $severity_filter, 4 ); ?>><?php esc_html_e( 'Critical', 'lm-308-security' ); ?></option>
                    </select>
                </label>
                <label><?php esc_html_e( 'Event type', 'lm-308-security' ); ?>
                    <input type="text" name="event_type" value="<?php echo esc_attr( $type_filter ); ?>" placeholder="login_failed" />
                </label>
                <button class="button"><?php esc_html_e( 'Filter', 'lm-308-security' ); ?></button>
                <a class="button button-link-delete" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=lm-308-security-logs&lm308_action=clear_logs' ), 'lm308_clear_logs' ) ); ?>" onclick="return confirm('<?php echo esc_js( __( 'Clear all logs?', 'lm-308-security' ) ); ?>');">
                    <?php esc_html_e( 'Clear all logs', 'lm-308-security' ); ?>
                </a>
            </form>

            <?php
            // Group noisy consecutive events (same type + IP within 5 min) so
            // a flood of bot_suspicious entries doesn't bury the real signal.
            // Grouping is UI-only — the underlying events are still individually
            // stored and retrievable via "Expand" or by clicking the IP.
            $grouped = $this->group_log_events( $rows );
            $this->render_log_table( $grouped, false );
            ?>
        </div>
        <?php
    }

    /**
     * Group consecutive rows that share (event_type, ip_address) and fall
     * within a 5-minute window. Returns an array of row objects, each with
     * an added ->group_count and ->group_span_seconds for rendering.
     *
     * Non-grouped rows get group_count = 1.
     *
     * @since 1.0.0
     */
    private function group_log_events( $rows ) {
        $grouped = array();
        $window  = 5 * MINUTE_IN_SECONDS;

        foreach ( $rows as $row ) {
            $ts   = strtotime( $row->event_time );
            $type = $row->event_type;
            $ip   = $row->ip_address;

            // Try to merge into the last group (iterate most recent first)
            $last_key = count( $grouped ) - 1;
            if ( $last_key >= 0 ) {
                $last = $grouped[ $last_key ];
                $last_ts = strtotime( $last->event_time );
                if (
                    $last->event_type === $type
                    && $last->ip_address === $ip
                    && ! empty( $ip )  // Don't group events without an IP
                    && abs( $last_ts - $ts ) <= $window
                ) {
                    // Merge: bump the count, track the oldest time in this group
                    $grouped[ $last_key ]->group_count++;
                    $grouped[ $last_key ]->group_oldest_time = $row->event_time;
                    $grouped[ $last_key ]->group_ids[] = (int) $row->id;
                    continue;
                }
            }

            // Start a new group
            $row->group_count = 1;
            $row->group_oldest_time = $row->event_time;
            $row->group_ids = array( (int) $row->id );
            $grouped[] = $row;
        }

        return $grouped;
    }

    private function render_log_table( $rows, $compact = false ) {
        if ( empty( $rows ) ) {
            echo '<p class="lm308-empty">' . esc_html__( 'No events to display.', 'lm-308-security' ) . '</p>';
            return;
        }
        ?>
        <ul class="lm308-feed">
            <?php foreach ( $rows as $row ) :
                $sev        = (int) $row->severity;
                $icon       = $this->event_icon( $row->event_type );
                $count      = isset( $row->group_count ) ? (int) $row->group_count : 1;
                $is_grouped = $count > 1;
            ?>
                <li class="lm308-event lm308-event--severity-<?php echo esc_attr( $sev ); ?><?php echo $is_grouped ? ' lm308-event--grouped' : ''; ?>">
                    <div class="lm308-event-icon"><span class="dashicons dashicons-<?php echo esc_attr( $icon ); ?>"></span></div>
                    <div class="lm308-event-time"><?php /* phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- returns pre-escaped HTML */ echo $this->event_time_html( $row->event_time ); ?></div>
                    <div class="lm308-event-body">
                        <div class="lm308-event-message">
                            <?php echo esc_html( $row->message ); ?>
                            <?php if ( $is_grouped ) : ?>
                                <span class="lm308-event-group-count" title="<?php echo esc_attr(
                                    sprintf(
                                        /* translators: 1: count, 2: time window */
                                        __( '%1$d similar events within %2$s', 'lm-308-security' ),
                                        $count,
                                        human_time_diff( strtotime( $row->group_oldest_time ), strtotime( $row->event_time ) )
                                    )
                                ); ?>">
                                    <?php
                                    /* translators: %s: number of repeated events */
                                    echo esc_html( sprintf( _n( '×%s event', '×%s events', $count, 'lm-308-security' ), number_format_i18n( $count ) ) );
                                    ?>
                                </span>
                            <?php endif; ?>
                        </div>
                        <div class="lm308-event-meta">
                            <span class="lm308-meta-item"><code><?php echo esc_html( $row->event_type ); ?></code></span>
                            <?php if ( ! empty( $row->ip_address ) ) : ?>
                                <span class="lm308-meta-item"><span class="dashicons dashicons-location"></span><?php echo esc_html( $row->ip_address ); ?></span>
                            <?php endif; ?>
                            <?php if ( ! $compact && ! empty( $row->username ) ) : ?>
                                <span class="lm308-meta-item"><span class="dashicons dashicons-admin-users"></span><?php echo esc_html( $row->username ); ?></span>
                            <?php endif; ?>
                        </div>
                    </div>
                    <div class="lm308-event-badge"><span class="lm308-badge lm308-badge-<?php echo esc_attr( $sev ); ?>"><?php echo esc_html( $this->severity_label( $sev ) ); ?></span></div>
                </li>
            <?php endforeach; ?>
        </ul>
        <?php
    }

    private function severity_label( $level ) {
        switch ( (int) $level ) {
            case 4: return __( 'Critical', 'lm-308-security' );
            case 3: return __( 'Warning',  'lm-308-security' );
            case 2: return __( 'Notice',   'lm-308-security' );
            default: return __( 'Info',    'lm-308-security' );
        }
    }

    public function render_blocklist() {
        $rows = $this->core->firewall->list_blocked( 500 );
        ?>
        <div class="wrap lm308-wrap">
            <div class="lm308-header">
                <div class="lm308-header-icon"><span class="dashicons dashicons-shield"></span></div>
                <div class="lm308-header-title">
                    <h1><?php esc_html_e( 'Firewall Blocklist', 'lm-308-security' ); ?></h1>
                    <p class="lm308-tagline"><?php esc_html_e( 'IPs currently denied access to your site', 'lm-308-security' ); ?></p>
                </div>
            </div>

            <?php // phpcs:disable WordPress.Security.NonceVerification.Recommended -- Informational flashes set by nonced handle_actions() redirects. ?>
            <?php if ( isset( $_GET['unblocked'] ) ) : ?>
                <div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'IP unblocked.', 'lm-308-security' ); ?></p></div>
            <?php endif; ?>
            <?php if ( isset( $_GET['blocked'] ) ) : ?>
                <div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'IP added to blocklist.', 'lm-308-security' ); ?></p></div>
            <?php endif; ?>
            <?php // phpcs:enable ?>

            <div class="lm308-card">
                <h2><?php esc_html_e( 'Manually block an IP', 'lm-308-security' ); ?></h2>
                <form method="post" action="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=lm-308-security-blocklist&lm308_action=block' ), 'lm308_block' ) ); ?>" class="lm308-inline-form">
                    <input type="text" name="ip" placeholder="203.0.113.42" required pattern="[0-9a-fA-F\.:]+" />
                    <button type="submit" class="button button-primary"><?php esc_html_e( 'Block permanently', 'lm-308-security' ); ?></button>
                </form>
            </div>

            <div class="lm308-card">
                <h2><?php esc_html_e( 'Currently blocked', 'lm-308-security' ); ?></h2>
                <?php if ( empty( $rows ) ) : ?>
                    <p class="lm308-empty"><?php esc_html_e( 'No IPs are currently blocked.', 'lm-308-security' ); ?></p>
                <?php else : ?>
                    <div class="lm308-block-list">
                        <?php foreach ( $rows as $row ) : ?>
                            <div class="lm308-block-row<?php echo ! empty( $row->permanent ) ? ' lm308-block-row--permanent' : ''; ?>">
                                <div class="lm308-block-icon"><span class="dashicons dashicons-<?php echo ! empty( $row->permanent ) ? 'lock' : 'dismiss'; ?>"></span></div>
                                <div class="lm308-block-body">
                                    <div class="lm308-block-ip"><?php echo esc_html( $row->ip_address ); ?></div>
                                    <div class="lm308-block-reason">
                                        <span><?php echo esc_html( $row->reason ); ?></span>
                                        <span class="lm308-block-hits"><?php echo (int) $row->hit_count; ?> <?php esc_html_e( 'hits', 'lm-308-security' ); ?></span>
                                        <span><?php esc_html_e( 'Blocked', 'lm-308-security' ); ?> <?php echo esc_html( human_time_diff( strtotime( $row->blocked_at ) ) ); ?> <?php esc_html_e( 'ago', 'lm-308-security' ); ?></span>
                                    </div>
                                </div>
                                <div class="lm308-block-expires"><?php /* phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- returns pre-escaped HTML */ echo $this->expires_html( $row ); ?></div>
                                <a class="button button-small" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=lm-308-security-blocklist&lm308_action=unblock&ip=' . rawurlencode( $row->ip_address ) ), 'lm308_unblock' ) ); ?>">
                                    <?php esc_html_e( 'Unblock', 'lm-308-security' ); ?>
                                </a>
                            </div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            </div>
        </div>
        <?php
    }

    public function render_settings() {
        $s = LM308_Settings::all();
        $paths_text = implode( "\n", (array) $s['file_scan_paths'] );
        ?>
        <div class="wrap lm308-wrap">
            <div class="lm308-header">
                <div class="lm308-header-icon"><span class="dashicons dashicons-admin-generic"></span></div>
                <div class="lm308-header-title">
                    <h1><?php esc_html_e( 'Settings', 'lm-308-security' ); ?></h1>
                    <p class="lm308-tagline"><?php esc_html_e( 'Tune LM 308 Security to fit your site', 'lm-308-security' ); ?></p>
                </div>
            </div>

            <form method="post" class="lm308-settinss-form">
                <?php wp_nonce_field( 'lm308_settings' ); ?>

                <!-- LOGIN PROTECTION -->
                <div class="lm308-settinss-card">
                    <div class="lm308-settinss-card-head">
                        <div class="lm308-settinss-icon" style="background:#dbeafe;color:#1e40af;"><span class="dashicons dashicons-lock"></span></div>
                        <div>
                            <h2><?php esc_html_e( 'Login protection', 'lm-308-security' ); ?></h2>
                            <p><?php esc_html_e( 'Lock out IPs that try too many wrong passwords.', 'lm-308-security' ); ?></p>
                        </div>
                    </div>
                    <div class="lm308-settinss-card-body">
                        <div class="lm308-field-grid">
                            <div class="lm308-field">
                                <label for="login_max_attempts"><?php esc_html_e( 'Max failed attempts', 'lm-308-security' ); ?></label>
                                <div class="lm308-field-input">
                                    <input type="number" name="login_max_attempts" id="login_max_attempts" value="<?php echo esc_attr( $s['login_max_attempts'] ); ?>" min="1" max="50" />
                                    <span class="lm308-field-unit"><?php esc_html_e( 'attempts', 'lm-308-security' ); ?></span>
                                </div>
                            </div>
                            <div class="lm308-field">
                                <label for="login_window_minutes"><?php esc_html_e( 'Tracking window', 'lm-308-security' ); ?></label>
                                <div class="lm308-field-input">
                                    <input type="number" name="login_window_minutes" id="login_window_minutes" value="<?php echo esc_attr( $s['login_window_minutes'] ); ?>" min="1" max="1440" />
                                    <span class="lm308-field-unit"><?php esc_html_e( 'minutes', 'lm-308-security' ); ?></span>
                                </div>
                            </div>
                            <div class="lm308-field">
                                <label for="login_lockout_minutes"><?php esc_html_e( 'Lockout duration', 'lm-308-security' ); ?></label>
                                <div class="lm308-field-input">
                                    <input type="number" name="login_lockout_minutes" id="login_lockout_minutes" value="<?php echo esc_attr( $s['login_lockout_minutes'] ); ?>" min="1" max="10080" />
                                    <span class="lm308-field-unit"><?php esc_html_e( 'minutes', 'lm-308-security' ); ?></span>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- FIREWALL -->
                <div class="lm308-settinss-card">
                    <div class="lm308-settinss-card-head">
                        <div class="lm308-settinss-icon" style="background:#fee2e2;color:#991b1b;"><span class="dashicons dashicons-shield"></span></div>
                        <div>
                            <h2><?php esc_html_e( 'Firewall', 'lm-308-security' ); ?></h2>
                            <p><?php esc_html_e( 'Inspect every request before WordPress sees it.', 'lm-308-security' ); ?></p>
                        </div>
                    </div>
                    <div class="lm308-settinss-card-body">
                        <?php $this->toggle_row( 'firewall_enabled',      $s, __( 'Enable firewall', 'lm-308-security' ),           __( 'Inspect incoming requests for known attack patterns', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'block_xmlrpc',          $s, __( 'Block XML-RPC', 'lm-308-security' ),             __( 'Reject xmlrpc.php — the legacy endpoint attackers use to amplify brute-force', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'block_user_enum',       $s, __( 'Block user enumeration', 'lm-308-security' ),    __( 'Reject ?author=N probes that reveal valid usernames', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'block_suspicious_ua',   $s, __( 'Block scanner user-agents', 'lm-308-security' ), __( 'Reject requests from sqlmap, nikto, wpscan, and other recon tools', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'block_sql_patterns',    $s, __( 'Block malicious patterns', 'lm-308-security' ),  __( 'Reject SQL injection, file inclusion, and XSS payload patterns in URLs', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'block_sql_advanced',    $s, __( 'Advanced SQLi protection', 'lm-308-security' ),  __( 'Block CVE-style WAF bypasses: comment-based evasion, hex encoding, blind SQLi, NoSQL injection. Slightly stricter — enable after testing on your site.', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'block_malware_scan',    $s, __( 'Malware signature scanning', 'lm-308-security' ), __( 'Scan PHP and JS files for known malicious code patterns during file integrity scans. Findings appear on the Malware page for review.', 'lm-308-security' ) ); ?>
                    </div>
                </div>

                <!-- FILE MONITOR -->
                <div class="lm308-settinss-card">
                    <div class="lm308-settinss-card-head">
                        <div class="lm308-settinss-icon" style="background:#ecfdf5;color:#065f46;"><span class="dashicons dashicons-media-default"></span></div>
                        <div>
                            <h2><?php esc_html_e( 'File integrity monitor', 'lm-308-security' ); ?></h2>
                            <p><?php esc_html_e( 'Hash WordPress files and alert when something changes unexpectedly.', 'lm-308-security' ); ?></p>
                        </div>
                    </div>
                    <div class="lm308-settinss-card-body">
                        <?php $this->toggle_row( 'file_monitor_enabled', $s, __( 'Enable file monitor', 'lm-308-security' ), __( 'Hash watched files twice daily and detect modifications', 'lm-308-security' ) ); ?>
                        <div class="lm308-field lm308-field--full">
                            <label for="file_scan_paths"><?php esc_html_e( 'Paths to monitor', 'lm-308-security' ); ?></label>
                            <textarea name="file_scan_paths" id="file_scan_paths" rows="4"><?php echo esc_textarea( $paths_text ); ?></textarea>
                            <p class="lm308-field-help"><?php esc_html_e( 'One path per line, relative to WordPress root. Default: wp-admin, wp-includes.', 'lm-308-security' ); ?></p>
                        </div>
                    </div>
                </div>

                <!-- ALERTS -->
                <div class="lm308-settinss-card">
                    <div class="lm308-settinss-card-head">
                        <div class="lm308-settinss-icon" style="background:#fef3c7;color:#92400e;"><span class="dashicons dashicons-email-alt"></span></div>
                        <div>
                            <h2><?php esc_html_e( 'Email alerts', 'lm-308-security' ); ?></h2>
                            <p><?php esc_html_e( 'Get notified when something needs your attention.', 'lm-308-security' ); ?></p>
                        </div>
                    </div>
                    <div class="lm308-settinss-card-body">
                        <div class="lm308-field lm308-field--full">
                            <label for="alert_email"><?php esc_html_e( 'Alert email address', 'lm-308-security' ); ?></label>
                            <input type="email" name="alert_email" id="alert_email" value="<?php echo esc_attr( $s['alert_email'] ); ?>" />
                            <p class="lm308-field-help"><?php esc_html_e( 'Where to send security alerts. Defaults to your WordPress admin email.', 'lm-308-security' ); ?></p>
                        </div>
                        <?php $this->toggle_row( 'alert_on_lockout',      $s, __( 'Notify on lockout', 'lm-308-security' ),     __( 'Email me when an IP gets locked out for too many failed logins', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'alert_on_file_change',  $s, __( 'Notify on file change', 'lm-308-security' ), __( 'Email me when monitored files are modified, added, or removed', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'alert_on_admin_login',  $s, __( 'Notify on admin login', 'lm-308-security' ), __( 'Email me every time an administrator signs in successfully', 'lm-308-security' ) ); ?>
                    </div>
                </div>

                <!-- COMMENT SPAM -->
                <div class="lm308-settinss-card">
                    <div class="lm308-settinss-card-head">
                        <div class="lm308-settinss-icon" style="background:#fce7f3;color:#9d174d;"><span class="dashicons dashicons-format-chat"></span></div>
                        <div>
                            <h2><?php esc_html_e( 'Comment spam filter', 'lm-308-security' ); ?></h2>
                            <p><?php esc_html_e( 'Rule-based filter for blog comments. No external API calls.', 'lm-308-security' ); ?></p>
                        </div>
                    </div>
                    <div class="lm308-settinss-card-body">
                        <?php $this->toggle_row( 'spam_guard_enabled', $s, __( 'Enable spam filter', 'lm-308-security' ), __( 'Score incoming comments against disposable email lists, spam phrases, URL density, and honeypot triggers. Comments scoring 6+ are marked as spam (recoverable from the WP spam queue).', 'lm-308-security' ) ); ?>
                    </div>
                </div>

                <!-- LOGS -->
                <div class="lm308-settinss-card">
                    <div class="lm308-settinss-card-head">
                        <div class="lm308-settinss-icon" style="background:#f3e8ff;color:#6b21a8;"><span class="dashicons dashicons-list-view"></span></div>
                        <div>
                            <h2><?php esc_html_e( 'Activity logs', 'lm-308-security' ); ?></h2>
                            <p><?php esc_html_e( 'How long to keep recorded events.', 'lm-308-security' ); ?></p>
                        </div>
                    </div>
                    <div class="lm308-settinss-card-body">
                        <div class="lm308-field">
                            <label for="log_retention_days"><?php esc_html_e( 'Retention period', 'lm-308-security' ); ?></label>
                            <div class="lm308-field-input">
                                <input type="number" name="log_retention_days" id="log_retention_days" value="<?php echo esc_attr( $s['log_retention_days'] ); ?>" min="1" max="365" />
                                <span class="lm308-field-unit"><?php esc_html_e( 'days', 'lm-308-security' ); ?></span>
                            </div>
                            <p class="lm308-field-help"><?php esc_html_e( 'Older events are deleted daily to keep the database lean.', 'lm-308-security' ); ?></p>
                        </div>

                        <div class="lm308-field">
                            <label for="trust_proxy_header"><?php esc_html_e( 'Trust proxy header for client IP', 'lm-308-security' ); ?></label>
                            <div class="lm308-field-input">
                                <?php $tph = (string) ( $s['trust_proxy_header'] ?? '' ); ?>
                                <select name="trust_proxy_header" id="trust_proxy_header">
                                    <option value="" <?php selected( $tph, '' ); ?>><?php esc_html_e( 'None — use REMOTE_ADDR (default, recommended)', 'lm-308-security' ); ?></option>
                                    <option value="HTTP_CF_CONNECTING_IP" <?php selected( $tph, 'HTTP_CF_CONNECTING_IP' ); ?>><?php esc_html_e( 'CF-Connecting-IP (Cloudflare)', 'lm-308-security' ); ?></option>
                                    <option value="HTTP_X_FORWARDED_FOR" <?php selected( $tph, 'HTTP_X_FORWARDED_FOR' ); ?>><?php esc_html_e( 'X-Forwarded-For (nginx, HAProxy, AWS ELB)', 'lm-308-security' ); ?></option>
                                    <option value="HTTP_X_REAL_IP" <?php selected( $tph, 'HTTP_X_REAL_IP' ); ?>><?php esc_html_e( 'X-Real-IP (nginx realip module)', 'lm-308-security' ); ?></option>
                                </select>
                            </div>
                            <p class="lm308-field-help">
                                <strong><?php esc_html_e( 'Warning:', 'lm-308-security' ); ?></strong>
                                <?php esc_html_e( 'Only change this if your site is actually behind a reverse proxy. If you enable a proxy header on a site that is not behind one, visitors can forge any IP they want and defeat every per-IP control in the plugin.', 'lm-308-security' ); ?>
                            </p>
                        </div>
                    </div>
                </div>

                <!-- WOOCOMMERCE -->
                <div class="lm308-settinss-card">
                    <div class="lm308-settinss-card-head">
                        <div class="lm308-settinss-icon" style="background:#f5f3ff;color:#5b21b6;"><span class="dashicons dashicons-cart"></span></div>
                        <div>
                            <h2><?php esc_html_e( 'Commerce protections', 'lm-308-security' ); ?></h2>
                            <p><?php esc_html_e( 'Defenses for online stores, downloads, memberships, and payment forms. Inactive on sites with no e-commerce plugin.', 'lm-308-security' ); ?></p>
                        </div>
                    </div>
                    <div class="lm308-settinss-card-body">
                        <?php $this->toggle_row( 'commerce_protect_checkout_rate_limit', $s, __( 'Checkout rate limit', 'lm-308-security' ),       __( 'Block IPs running more than 5 checkouts per minute (card-testing defense)', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'commerce_protect_payment_failures', $s, __( 'Payment failure alerts', 'lm-308-security' ),    __( 'Email me when 5+ payments fail within 10 minutes', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'commerce_protect_coupon_brute_force',  $s, __( 'Coupon brute-force protection', 'lm-308-security' ), __( 'Block IPs after 5 invalid coupon attempts in 5 min', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'commerce_protect_signup_throttle',  $s, __( 'New-customer signup throttle', 'lm-308-security' ),  __( 'Limit to 3 new accounts per IP per hour', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'commerce_protect_price_tampering', $s, __( 'Order price tampering', 'lm-308-security' ),  __( 'Reject orders where submitted totals don\'t match server calculation', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'commerce_protect_ip_velocity', $s, __( 'IP velocity alerts', 'lm-308-security' ),  __( 'Alert when one IP places 5+ orders in an hour', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'commerce_protect_refund_abuse', $s, __( 'Refund abuse detection', 'lm-308-security' ),  __( 'Alert when a customer accumulates 3+ refunds in 90 days', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'commerce_protect_api_rate_limit',      $s, __( 'REST API rate limit', 'lm-308-security' ),       __( 'Throttle unauthenticated commerce REST endpoints at 60/min', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'woo_badge_enabled',    $s, __( 'Allow "Secure Store" badge', 'lm-308-security' ), __( 'Enable the [lm308_protected_badge] shortcode for use anywhere on your site', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'woo_badge_footer',     $s, __( 'Pin badge to footer', 'lm-308-security' ),       __( 'Show the badge in the bottom-right corner of every front-end page', 'lm-308-security' ) ); ?>
                    </div>
                </div>

                <div class="lm308-settinss-savebar">
                    <button type="submit" name="lm308_save_settings" class="button button-primary button-hero"><?php esc_html_e( 'Save all settings', 'lm-308-security' ); ?></button>
                    <span class="lm308-settinss-savebar-note"><?php esc_html_e( 'Changes apply immediately after saving.', 'lm-308-security' ); ?></span>
                </div>
            </form>
        </div>
        <?php
    }

    /**
     * Render a single toggle row in the settings card style.
     */
    private function toggle_row( $key, $s, $label, $help = '' ) {
        $checked = ! empty( $s[ $key ] );
        ?>
        <label class="lm308-toggle-row">
            <input type="checkbox" name="<?php echo esc_attr( $key ); ?>" class="lm308-toggle-input" <?php checked( $checked, true ); ?> />
            <span class="lm308-toggle-switch" aria-hidden="true"></span>
            <span class="lm308-toggle-body">
                <span class="lm308-toggle-label"><?php echo esc_html( $label ); ?></span>
                <?php if ( $help ) : ?>
                    <span class="lm308-toggle-help"><?php echo esc_html( $help ); ?></span>
                <?php endif; ?>
            </span>
        </label>
        <?php
    }

    /**
     * Commerce protection page — platform-aware. Shows status across all
     * detected e-commerce/payment plugins, plus settings, recent events,
     * and an "available platforms" panel for ones that aren't installed.
     */
    public function render_commerce() {
        $catalog  = LM308_Commerce::platforms_catalog();
        $active   = array();
        $inactive = array();
        foreach ( $catalog as $p ) {
            if ( $p['active'] ) $active[] = $p;
            else                $inactive[] = $p;
        }

        $stats = $this->core->commerce ? $this->core->commerce->aggregate_stats_24h() : array(
            'checkout_blocked' => 0, 'payment_failed' => 0, 'coupon_blocked' => 0,
            'signup_blocked' => 0, 'fraud_blocked' => 0, 'ip_velocity' => 0, 'refund_abuse' => 0,
        );

        $s          = LM308_Settings::all();
        $recent     = $this->core->logger->recent( 10, array( 'event_type_like' => 'commerce_' ) );

        ?>
        <div class="wrap lm308-wrap">
            <div class="lm308-header">
                <div class="lm308-header-icon" style="background:linear-gradient(135deg,#7c3aed 0%,#5b21b6 100%);box-shadow:0 2px 6px rgba(124,58,237,.3);"><span class="dashicons dashicons-cart"></span></div>
                <div class="lm308-header-title">
                    <h1><?php esc_html_e( 'Commerce protection', 'lm-308-security' ); ?></h1>
                    <p class="lm308-tagline"><?php esc_html_e( 'Fraud and abuse defenses across every e-commerce, download, membership, and payment plugin on this site.', 'lm-308-security' ); ?></p>
                </div>
            </div>

            <?php if ( empty( $active ) ) : ?>
                <!-- No commerce platforms — discovery state -->
                <div class="lm308-card" style="text-align:center;padding:40px 20px;">
                    <div style="font-size:48px;color:var(--lm308-text-mute);margin-bottom:16px;"><span class="dashicons dashicons-cart" style="font-size:48px;width:48px;height:48px;"></span></div>
                    <h2 style="margin:0 0 8px;font-size:18px;"><?php esc_html_e( 'No commerce plugin detected', 'lm-308-security' ); ?></h2>
                    <p style="margin:0;color:var(--lm308-text-soft);max-width:520px;margin-left:auto;margin-right:auto;line-height:1.55;">
                        <?php esc_html_e( "LM 308 Security protects WooCommerce, Easy Digital Downloads, MemberPress, and WP Simple Pay out of the box. When you install any of them, the matching protections activate automatically.", 'lm-308-security' ); ?>
                    </p>
                </div>
            <?php else : ?>

                <!-- Active platforms summary -->
                <h2 class="lm308-section-h"><?php esc_html_e( 'Active platforms', 'lm-308-security' ); ?></h2>
                <div class="lm308-platform-grid">
                    <?php foreach ( $active as $p ) :
                        $adapter = $this->core->commerce ? $this->core->commerce->get( $p['id'] ) : null;
                        $supported = $adapter ? $adapter->supported_protections() : array();
                        ?>
                        <div class="lm308-platform-card lm308-platform-card--active">
                            <div class="lm308-platform-card-head">
                                <strong><?php echo esc_html( $p['label'] ); ?></strong>
                                <span class="lm308-platform-badge lm308-platform-badge--active"><?php esc_html_e( 'Active', 'lm-308-security' ); ?></span>
                            </div>
                            <p style="margin:0;font-size:12px;color:var(--lm308-text-soft);">
                                <?php
                                printf(
                                    /* translators: %d: count */
                                    esc_html( _n( '%d protection enabled', '%d protections enabled', count( $supported ), 'lm-308-security' ) ),
                                    count( $supported )
                                );
                                ?>
                            </p>
                        </div>
                    <?php endforeach; ?>
                </div>

                <!-- 24h stats -->
                <h2 class="lm308-section-h"><?php esc_html_e( 'Last 24 hours', 'lm-308-security' ); ?></h2>
                <div class="lm308-fraud-stats">
                    <div class="lm308-fraud-stat lm308-fraud-stat--warn">
                        <div class="lm308-fraud-stat-icon"><span class="dashicons dashicons-cart"></span></div>
                        <div class="lm308-fraud-stat-body">
                            <div class="lm308-fraud-stat-num"><?php echo (int) $stats['checkout_blocked']; ?></div>
                            <div class="lm308-fraud-stat-label"><?php esc_html_e( 'Checkout abuses blocked', 'lm-308-security' ); ?></div>
                        </div>
                    </div>
                    <div class="lm308-fraud-stat lm308-fraud-stat--warn">
                        <div class="lm308-fraud-stat-icon"><span class="dashicons dashicons-money-alt"></span></div>
                        <div class="lm308-fraud-stat-body">
                            <div class="lm308-fraud-stat-num"><?php echo (int) $stats['payment_failed']; ?></div>
                            <div class="lm308-fraud-stat-label"><?php esc_html_e( 'Payment failures recorded', 'lm-308-security' ); ?></div>
                        </div>
                    </div>
                    <div class="lm308-fraud-stat lm308-fraud-stat--warn">
                        <div class="lm308-fraud-stat-icon"><span class="dashicons dashicons-tickets-alt"></span></div>
                        <div class="lm308-fraud-stat-body">
                            <div class="lm308-fraud-stat-num"><?php echo (int) $stats['coupon_blocked']; ?></div>
                            <div class="lm308-fraud-stat-label"><?php esc_html_e( 'Coupon abuse blocks', 'lm-308-security' ); ?></div>
                        </div>
                    </div>
                    <div class="lm308-fraud-stat lm308-fraud-stat--critical">
                        <div class="lm308-fraud-stat-icon"><span class="dashicons dashicons-dismiss"></span></div>
                        <div class="lm308-fraud-stat-body">
                            <div class="lm308-fraud-stat-num"><?php echo (int) $stats['fraud_blocked']; ?></div>
                            <div class="lm308-fraud-stat-label"><?php esc_html_e( 'Fraud orders blocked', 'lm-308-security' ); ?></div>
                        </div>
                    </div>
                </div>

                <!-- Per-platform breakdown -->
                <?php if ( $this->core->commerce && count( $active ) > 1 ) : ?>
                    <h2 class="lm308-section-h"><?php esc_html_e( 'By platform', 'lm-308-security' ); ?></h2>
                    <div class="lm308-card" style="padding:0;">
                        <table class="widefat striped" style="border:none;">
                            <thead>
                                <tr>
                                    <th><?php esc_html_e( 'Platform', 'lm-308-security' ); ?></th>
                                    <th style="text-align:right;"><?php esc_html_e( 'Checkout blocks', 'lm-308-security' ); ?></th>
                                    <th style="text-align:right;"><?php esc_html_e( 'Payment failures', 'lm-308-security' ); ?></th>
                                    <th style="text-align:right;"><?php esc_html_e( 'IP velocity', 'lm-308-security' ); ?></th>
                                    <th style="text-align:right;"><?php esc_html_e( 'Refund alerts', 'lm-308-security' ); ?></th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ( $this->core->commerce->adapters() as $id => $adapter ) :
                                    $ps = $adapter->stats_24h();
                                    ?>
                                    <tr>
                                        <td><strong><?php echo esc_html( $adapter->platform_label() ); ?></strong></td>
                                        <td style="text-align:right;font-variant-numeric:tabular-nums;"><?php echo (int) $ps['checkout_blocked']; ?></td>
                                        <td style="text-align:right;font-variant-numeric:tabular-nums;"><?php echo (int) $ps['payment_failed']; ?></td>
                                        <td style="text-align:right;font-variant-numeric:tabular-nums;"><?php echo (int) $ps['ip_velocity']; ?></td>
                                        <td style="text-align:right;font-variant-numeric:tabular-nums;"><?php echo (int) $ps['refund_abuse']; ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>

                <!-- Recent commerce events -->
                <?php if ( ! empty( $recent ) ) : ?>
                    <h2 class="lm308-section-h"><?php esc_html_e( 'Recent commerce events', 'lm-308-security' ); ?></h2>
                    <div class="lm308-card" style="padding:0;">
                        <ul class="lm308-feed">
                            <?php foreach ( $recent as $event ) :
                                $sev = (int) $event->severity;
                                $context = $event->context ? json_decode( $event->context, true ) : array();
                                $platform_label = '';
                                if ( ! empty( $context['platform'] ) && $this->core->commerce ) {
                                    $ad = $this->core->commerce->get( $context['platform'] );
                                    if ( $ad ) $platform_label = $ad->platform_label();
                                }
                                ?>
                                <li class="lm308-event lm308-event--severity-<?php echo esc_attr( $sev ); ?>">
                                    <div class="lm308-event-icon"><span class="dashicons dashicons-cart"></span></div>
                                    <div class="lm308-event-time"><?php /* phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- returns pre-escaped HTML */ echo $this->event_time_html( $event->event_time ); ?></div>
                                    <div class="lm308-event-body">
                                        <div class="lm308-event-message"><?php echo esc_html( $event->message ); ?></div>
                                        <div class="lm308-event-meta">
                                            <?php if ( $platform_label ) : ?>
                                                <span class="lm308-meta-item"><strong><?php echo esc_html( $platform_label ); ?></strong></span>
                                            <?php endif; ?>
                                            <?php if ( ! empty( $event->ip_address ) ) : ?>
                                                <span class="lm308-meta-item"><span class="dashicons dashicons-location"></span><?php echo esc_html( $event->ip_address ); ?></span>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                    </div>
                <?php endif; ?>

            <?php endif; // active platforms exist ?>

            <!-- Available platforms (inactive) -->
            <?php if ( ! empty( $inactive ) ) : ?>
                <h2 class="lm308-section-h"><?php esc_html_e( 'Other supported platforms', 'lm-308-security' ); ?></h2>
                <div class="lm308-card">
                    <p style="margin:0 0 12px;color:var(--lm308-text-soft);">
                        <?php esc_html_e( "Install any of these and LM 308 Security's commerce protections activate automatically. No configuration required.", 'lm-308-security' ); ?>
                    </p>
                    <div class="lm308-platform-grid">
                        <?php foreach ( $inactive as $p ) : ?>
                            <div class="lm308-platform-card">
                                <div class="lm308-platform-card-head">
                                    <strong><?php echo esc_html( $p['label'] ); ?></strong>
                                    <span class="lm308-platform-badge"><?php esc_html_e( 'Available', 'lm-308-security' ); ?></span>
                                </div>
                                <p style="margin:0;font-size:12px;">
                                    <a href="<?php echo esc_url( $p['install'] ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Get it →', 'lm-308-security' ); ?></a>
                                </p>
                            </div>
                        <?php endforeach; ?>
                    </div>
                </div>
            <?php endif; ?>

            <p style="margin-top:20px;color:var(--lm308-text-soft);font-size:12px;">
                <?php
                printf(
                    /* translators: %s: Settings page link */
                    esc_html__( 'Configure which protections run on the %s page under "Commerce protections".', 'lm-308-security' ),
                    '<a href="' . esc_url( admin_url( 'admin.php?page=lm-308-security-settings' ) ) . '">' . esc_html__( 'Settings', 'lm-308-security' ) . '</a>'
                );
                ?>
            </p>
        </div>
        <?php
    }


    /**
     * Site Health page: 6 plugin-side health checks with drill-down.
     */
    public function render_health() {
        $cache    = $this->core->health->get_cached();
        $checks   = $cache['checks'];
        $last_run = (int) $cache['last_run'];

        // Tally counts.
        $ok_count = $warn_count = $crit_count = 0;
        foreach ( $checks as $c ) {
            if ( $c['status'] === 'ok' )   $ok_count++;
            if ( $c['status'] === 'warn' ) $warn_count++;
            if ( $c['status'] === 'crit' ) $crit_count++;
        }

        $scan_url = wp_nonce_url( admin_url( 'admin.php?page=lm-308-security-health&lm308_action=health_scan' ), 'lm308_health_scan' );

        ?>
        <div class="wrap lm308-wrap">
            <div class="lm308-header">
                <div class="lm308-header-icon" style="background:linear-gradient(135deg,#10b981 0%,#059669 100%);box-shadow:0 2px 6px rgba(16,185,129,.3);"><span class="dashicons dashicons-heart"></span></div>
                <div class="lm308-header-title">
                    <h1><?php esc_html_e( 'Site Health', 'lm-308-security' ); ?></h1>
                    <p class="lm308-tagline"><?php esc_html_e( 'Six automated checks that scan your site daily for risks beyond brute-force attacks.', 'lm-308-security' ); ?></p>
                </div>
            </div>

            <?php // phpcs:disable WordPress.Security.NonceVerification.Recommended -- Informational flashes set by nonced handle_actions() redirects. ?>
            <?php if ( isset( $_GET['scanned'] ) ) : ?>
                <div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Site health scan complete.', 'lm-308-security' ); ?></p></div>
            <?php endif; ?>
            <?php if ( isset( $_GET['qdeleted'] ) ) : ?>
                <div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Suspicious file permanently deleted.', 'lm-308-security' ); ?></p></div>
            <?php endif; ?>
            <?php if ( isset( $_GET['qdismissed'] ) ) : ?>
                <div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Finding marked as a false positive.', 'lm-308-security' ); ?></p></div>
            <?php endif; ?>
            <?php if ( isset( $_GET['qerror'] ) ) : ?>
                <div class="notice notice-error is-dismissible"><p><?php echo esc_html( sanitize_text_field( wp_unslash( $_GET['qerror'] ) ) ); ?></p></div>
            <?php endif; ?>
            <?php // phpcs:enable ?>

            <!-- Summary card -->
            <div class="lm308-health-summary lm308-card">
                <div class="lm308-health-summary-counts">
                    <div class="lm308-health-tally lm308-health-tally--ok">
                        <strong><?php echo (int) $ok_count; ?></strong>
                        <span><?php esc_html_e( 'Healthy', 'lm-308-security' ); ?></span>
                    </div>
                    <div class="lm308-health-tally lm308-health-tally--warn">
                        <strong><?php echo (int) $warn_count; ?></strong>
                        <span><?php esc_html_e( 'Warnings', 'lm-308-security' ); ?></span>
                    </div>
                    <div class="lm308-health-tally lm308-health-tally--crit">
                        <strong><?php echo (int) $crit_count; ?></strong>
                        <span><?php esc_html_e( 'Critical', 'lm-308-security' ); ?></span>
                    </div>
                </div>
                <div class="lm308-health-summary-meta">
                    <p style="margin:0 0 6px;color:var(--lm308-text-soft);font-size:13px;">
                        <?php
                        if ( $last_run ) {
                            printf(
                                /* translators: %s: human time diff */
                                esc_html__( 'Last scanned %s ago. Scans run automatically once a day.', 'lm-308-security' ),
                                esc_html( human_time_diff( $last_run, time() ) )
                            );
                        } else {
                            esc_html_e( 'No scan recorded yet.', 'lm-308-security' );
                        }
                        ?>
                    </p>
                    <a href="<?php echo esc_url( $scan_url ); ?>" class="button button-secondary"><span class="dashicons dashicons-update" style="margin-top:3px;"></span> <?php esc_html_e( 'Run scan now', 'lm-308-security' ); ?></a>
                </div>
            </div>

            <?php if ( empty( $checks ) ) : ?>
                <div class="lm308-card" style="text-align:center;padding:40px 20px;">
                    <div style="font-size:48px;color:var(--lm308-text-mute);margin-bottom:16px;"><span class="dashicons dashicons-search" style="font-size:48px;width:48px;height:48px;"></span></div>
                    <h2 style="margin:0 0 8px;font-size:18px;"><?php esc_html_e( "No scan yet", 'lm-308-security' ); ?></h2>
                    <p style="margin:0 0 18px;color:var(--lm308-text-soft);max-width:480px;margin-left:auto;margin-right:auto;">
                        <?php esc_html_e( "Run the first health scan to check for outdated plugins, weak admin accounts, login attack patterns, server issues, SSL expiry, and SEO spam. It takes about 10-15 seconds.", 'lm-308-security' ); ?>
                    </p>
                    <a href="<?php echo esc_url( $scan_url ); ?>" class="button button-primary button-hero"><span class="dashicons dashicons-update" style="margin-top:3px;"></span> <?php esc_html_e( 'Run first scan', 'lm-308-security' ); ?></a>
                </div>
            <?php else : ?>
            <!-- Individual checks -->
            <?php foreach ( $checks as $c ) : ?>
                <div class="lm308-health-check lm308-card lm308-health-check--<?php echo esc_attr( $c['status'] ); ?>">
                    <div class="lm308-health-check-head">
                        <div class="lm308-health-status-icon lm308-health-status-icon--<?php echo esc_attr( $c['status'] ); ?>">
                            <span class="dashicons dashicons-<?php
                                echo $c['status'] === 'ok'   ? 'yes-alt' :
                                    ($c['status'] === 'warn' ? 'warning' : 'dismiss');
                            ?>"></span>
                        </div>
                        <div class="lm308-health-check-title">
                            <h3><?php echo esc_html( $c['title'] ); ?></h3>
                            <p><?php echo esc_html( $c['detail'] ); ?></p>
                        </div>
                        <div class="lm308-health-check-action">
                            <?php if ( ! empty( $c['action_url'] ) ) : ?>
                                <a class="button button-small" href="<?php echo esc_url( $c['action_url'] ); ?>"><?php echo esc_html( $c['action_label'] ?: __( 'Fix', 'lm-308-security' ) ); ?></a>
                            <?php endif; ?>
                        </div>
                    </div>

                    <?php if ( ! empty( $c['items'] ) ) : ?>
                        <ul class="lm308-health-items">
                            <?php foreach ( $c['items'] as $item ) : ?>
                                <li class="lm308-health-item lm308-health-item--<?php echo esc_attr( $item['severity'] ?? 'warn' ); ?>">
                                    <span class="lm308-health-item-sev"><?php
                                        $sev = $item['severity'] ?? 'warn';
                                        echo $sev === 'crit' ? '⚠' : '•';
                                    ?></span>
                                    <span class="lm308-health-item-body">
                                        <?php if ( ! empty( $item['plugin'] ) ) : ?>
                                            <strong><?php echo esc_html( $item['plugin'] ); ?></strong> —
                                        <?php elseif ( ! empty( $item['user'] ) ) : ?>
                                            <strong><?php echo esc_html( $item['user'] ); ?></strong>
                                            <?php if ( ! empty( $item['email'] ) ) : ?>
                                                <span style="color:var(--lm308-text-mute);font-size:12px;">(<?php echo esc_html( $item['email'] ); ?>)</span>
                                            <?php endif; ?>
                                            —
                                        <?php endif; ?>
                                        <?php echo esc_html( $item['reason'] ); ?>
                                    </span>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                    <?php endif; ?>
                </div>
            <?php endforeach; ?>
            <?php endif; ?>

            <!-- Malware quarantine section -->
            <?php $this->render_malware_section(); ?>

            <p style="margin-top:20px;color:var(--lm308-text-soft);font-size:12px;text-align:center;">
                <?php esc_html_e( 'Tip: more checks (DNS, Google Safe Browsing, malware reputation) are coming in the proxy-side scan.', 'lm-308-security' ); ?>
            </p>
        </div>
        <?php
    }

    /**
     * Render the malware findings section on the Site Health page.
     *
     * v1.12.13: quarantine removed. Flagged files stay in place; the admin
     * decides what to do: Delete permanently (wp_delete_file()) or Mark
     * as a false positive (dismisses the finding).
     */
    private function render_malware_section() {
        $scanner   = new LM308_Malware_Scanner( $this->core->logger, $this->core->alerts );
        $findings  = $scanner->findings();
        $last_scan = $scanner->last_scan();
        ?>
        <h2 class="lm308-section-h" style="margin-top:32px;"><?php esc_html_e( 'Malware scanner', 'lm-308-security' ); ?></h2>

        <div class="lm308-card">
            <p style="margin:0 0 4px;color:var(--lm308-text-soft);">
                <?php
                if ( $last_scan ) {
                    printf(
                        /* translators: %s: human time diff */
                        esc_html__( 'Last malware scan: %s ago. Runs automatically with file integrity scans.', 'lm-308-security' ),
                        esc_html( human_time_diff( $last_scan, time() ) )
                    );
                } else {
                    esc_html_e( 'No malware scan yet — runs with the next file integrity scan (twice daily).', 'lm-308-security' );
                }
                ?>
            </p>

            <?php if ( empty( $findings ) ) : ?>
                <div style="text-align:center;padding:24px 0;">
                    <span class="dashicons dashicons-yes-alt" style="color:#10b981;font-size:32px;width:32px;height:32px;"></span>
                    <p style="margin:10px 0 0;color:var(--lm308-text-soft);"><?php esc_html_e( 'No malware detected. Your files look clean.', 'lm-308-security' ); ?></p>
                </div>
            <?php else : ?>
                <h3 style="margin:18px 0 8px;font-size:14px;"><?php esc_html_e( 'Findings from the latest scan', 'lm-308-security' ); ?></h3>
                <p style="margin:0 0 12px;font-size:12px;color:var(--lm308-text-soft);">
                    <?php esc_html_e( 'Review each file. Delete the ones you confirm are malware. Mark anything you recognize as legitimate as a false positive — it will not be flagged on the next scan.', 'lm-308-security' ); ?>
                </p>
                <ul class="lm308-quarantine-list">
                    <?php foreach ( $findings as $f ) : ?>
                        <li class="lm308-quarantine-item">
                            <div class="lm308-quarantine-body">
                                <strong><?php echo esc_html( str_replace( ABSPATH, '', $f['path'] ) ); ?></strong>
                                <span class="lm308-quarantine-meta">
                                    <?php echo esc_html( $f['pattern'] ); ?>
                                    <?php if ( $f['severity'] === 'critical' ) : ?>
                                        <span style="color:#b91c1c;font-size:12px;margin-left:6px;font-weight:600;">⚠ <?php esc_html_e( 'critical', 'lm-308-security' ); ?></span>
                                    <?php endif; ?>
                                </span>
                            </div>
                            <div class="lm308-quarantine-actions">
                                <a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=lm-308-security-health&lm308_action=malware_dismiss&path=' . rawurlencode( $f['path'] ) ), 'lm308_malware_dismiss' ) ); ?>" class="button button-small">
                                    <?php esc_html_e( 'False positive', 'lm-308-security' ); ?>
                                </a>
                                <a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=lm-308-security-health&lm308_action=malware_delete&path=' . rawurlencode( $f['path'] ) ), 'lm308_malware_delete' ) ); ?>" class="button button-small button-link-delete" onclick="return confirm('<?php echo esc_js( __( 'Permanently delete this file? This cannot be undone.', 'lm-308-security' ) ); ?>');">
                                    <?php esc_html_e( 'Delete', 'lm-308-security' ); ?>
                                </a>
                            </div>
                        </li>
                    <?php endforeach; ?>
                </ul>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * Fraud Activity page: dedicated view of fraud_* event types
     * with stats, recent events, and a guide explaining each detector.
     */
    public function render_fraud() {
        global $wpdb;
        // Whitelisted table name — see LM308_DB::table().
        $table  = LM308_DB::table( 'logs' );
        $cutoff = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );

        // Pull stats from the unified commerce_* event types
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $stats = array(
            'price_tamper' => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $table WHERE event_type='commerce_fraud_blocked' AND event_time >= %s", $cutoff ) ),
            'velocity_ip'  => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $table WHERE event_type='commerce_ip_velocity' AND event_time >= %s", $cutoff ) ),
            'refund_abuse' => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $table WHERE event_type='commerce_refund_abuse' AND event_time >= %s", $cutoff ) ),
            'coupon_stack' => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $table WHERE event_type='commerce_coupon_stack' AND event_time >= %s", $cutoff ) ),
        );

        // Recent fraud events: cover new commerce_* names AND legacy fraud_*
        // so users upgrading from <1.10 still see their historical events.
        $recent = $wpdb->get_results( $wpdb->prepare(
            "SELECT * FROM $table
             WHERE event_type IN ('commerce_fraud_blocked', 'commerce_ip_velocity', 'commerce_refund_abuse', 'commerce_coupon_stack',
                                  'fraud_price_tamper', 'fraud_velocity_ip', 'fraud_refund_abuse', 'fraud_coupon_stack')
             ORDER BY event_time DESC LIMIT %d",
            50
        ) );
        // phpcs:enable

        $any_commerce_active = $this->core->commerce && $this->core->commerce->has_any();
        ?>
        <div class="wrap lm308-wrap">
            <div class="lm308-header">
                <div class="lm308-header-icon" style="background:linear-gradient(135deg,#dc2626 0%,#991b1b 100%);box-shadow:0 2px 6px rgba(220,38,38,.3);"><span class="dashicons dashicons-warning"></span></div>
                <div class="lm308-header-title">
                    <h1><?php esc_html_e( 'Fraud Activity', 'lm-308-security' ); ?></h1>
                    <p class="lm308-tagline"><?php esc_html_e( 'Detection of order tampering and suspicious purchase patterns.', 'lm-308-security' ); ?></p>
                </div>
            </div>

            <?php if ( ! $any_commerce_active ) : ?>
                <div class="lm308-card" style="text-align:center;padding:40px 20px;">
                    <div style="font-size:48px;color:var(--lm308-text-mute);margin-bottom:16px;"><span class="dashicons dashicons-cart" style="font-size:48px;width:48px;height:48px;"></span></div>
                    <h2 style="margin:0 0 8px;font-size:18px;"><?php esc_html_e( 'No commerce platform active', 'lm-308-security' ); ?></h2>
                    <p style="margin:0;color:var(--lm308-text-soft);max-width:480px;margin-left:auto;margin-right:auto;">
                        <?php esc_html_e( 'Fraud detection runs on every supported commerce platform: WooCommerce, Easy Digital Downloads, MemberPress, and WP Simple Pay. Install any of them to activate the detectors.', 'lm-308-security' ); ?>
                    </p>
                </div>
            <?php else : ?>

            <!-- 24h stats -->
            <div class="lm308-fraud-stats">
                <div class="lm308-fraud-stat lm308-fraud-stat--critical">
                    <div class="lm308-fraud-stat-icon"><span class="dashicons dashicons-dismiss"></span></div>
                    <div class="lm308-fraud-stat-body">
                        <div class="lm308-fraud-stat-num"><?php echo (int) $stats['price_tamper']; ?></div>
                        <div class="lm308-fraud-stat-label"><?php esc_html_e( 'Tampering attempts blocked', 'lm-308-security' ); ?></div>
                    </div>
                </div>
                <div class="lm308-fraud-stat lm308-fraud-stat--warn">
                    <div class="lm308-fraud-stat-icon"><span class="dashicons dashicons-cart"></span></div>
                    <div class="lm308-fraud-stat-body">
                        <div class="lm308-fraud-stat-num"><?php echo (int) $stats['velocity_ip']; ?></div>
                        <div class="lm308-fraud-stat-label"><?php esc_html_e( 'IP velocity warnings', 'lm-308-security' ); ?></div>
                    </div>
                </div>
                <div class="lm308-fraud-stat lm308-fraud-stat--warn">
                    <div class="lm308-fraud-stat-icon"><span class="dashicons dashicons-undo"></span></div>
                    <div class="lm308-fraud-stat-body">
                        <div class="lm308-fraud-stat-num"><?php echo (int) $stats['refund_abuse']; ?></div>
                        <div class="lm308-fraud-stat-label"><?php esc_html_e( 'Refund patterns flagged', 'lm-308-security' ); ?></div>
                    </div>
                </div>
                <div class="lm308-fraud-stat lm308-fraud-stat--info">
                    <div class="lm308-fraud-stat-icon"><span class="dashicons dashicons-tickets-alt"></span></div>
                    <div class="lm308-fraud-stat-body">
                        <div class="lm308-fraud-stat-num"><?php echo (int) $stats['coupon_stack']; ?></div>
                        <div class="lm308-fraud-stat-label"><?php esc_html_e( 'Coupon stacking events', 'lm-308-security' ); ?></div>
                    </div>
                </div>
            </div>

            <p style="font-size:12px;color:var(--lm308-text-mute);margin:8px 0 20px;text-align:right;"><?php esc_html_e( 'Last 24 hours', 'lm-308-security' ); ?></p>

            <!-- Recent events -->
            <h2 class="lm308-section-h"><?php esc_html_e( 'Recent fraud events', 'lm-308-security' ); ?></h2>
            <?php if ( empty( $recent ) ) : ?>
                <div class="lm308-card" style="text-align:center;padding:30px 20px;">
                    <span class="dashicons dashicons-yes-alt" style="color:#10b981;font-size:32px;width:32px;height:32px;"></span>
                    <p style="margin:10px 0 0;color:var(--lm308-text-soft);"><?php esc_html_e( 'No fraud events detected. Your store looks clean.', 'lm-308-security' ); ?></p>
                </div>
            <?php else : ?>
                <div class="lm308-card" style="padding:0;">
                    <ul class="lm308-feed">
                        <?php foreach ( $recent as $event ) :
                            $sev  = (int) $event->severity;
                            $icon = $this->event_icon( $event->event_type );
                            $context = $event->context ? json_decode( $event->context, true ) : array();
                            ?>
                            <li class="lm308-event lm308-event--severity-<?php echo esc_attr( $sev ); ?>">
                                <div class="lm308-event-icon"><span class="dashicons dashicons-<?php echo esc_attr( $icon ); ?>"></span></div>
                                <div class="lm308-event-time"><?php /* phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- returns pre-escaped HTML */ echo $this->event_time_html( $event->event_time ); ?></div>
                                <div class="lm308-event-body">
                                    <div class="lm308-event-message"><?php echo esc_html( $event->message ); ?></div>
                                    <div class="lm308-event-meta">
                                        <span class="lm308-meta-item"><strong><?php echo esc_html( $this->event_type_label( $event->event_type ) ); ?></strong></span>
                                        <?php if ( ! empty( $event->ip_address ) ) : ?>
                                            <span class="lm308-meta-item"><span class="dashicons dashicons-location"></span><?php echo esc_html( $event->ip_address ); ?></span>
                                        <?php endif; ?>
                                        <?php if ( ! empty( $context['order_id'] ) ) : ?>
                                            <span class="lm308-meta-item">
                                                <a href="<?php echo esc_url( admin_url( 'post.php?post=' . (int) $context['order_id'] . '&action=edit' ) ); ?>">
                                                    <span class="dashicons dashicons-cart"></span>
                                                    <?php /* translators: %d: order number */ echo esc_html( sprintf( __( 'Order #%d', 'lm-308-security' ), (int) $context['order_id'] ) ); ?>
                                                </a>
                                            </span>
                                        <?php endif; ?>
                                    </div>
                                </div>
                                <div class="lm308-event-badge"><span class="lm308-badge lm308-badge-<?php echo esc_attr( $sev ); ?>"><?php echo esc_html( $this->severity_label( $sev ) ); ?></span></div>
                            </li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            <?php endif; ?>

            <!-- Detector explanations -->
            <h2 class="lm308-section-h"><?php esc_html_e( 'How fraud detection works', 'lm-308-security' ); ?></h2>
            <div class="lm308-feature-grid">
                <?php foreach ( $this->fraud_detectors() as $d ) : ?>
                    <div class="lm308-feature">
                        <div class="lm308-feature-head">
                            <div class="lm308-feature-icon" style="background:<?php echo esc_attr( $d['bg'] ); ?>;color:<?php echo esc_attr( $d['color'] ); ?>;">
                                <span class="dashicons dashicons-<?php echo esc_attr( $d['icon'] ); ?>"></span>
                            </div>
                            <span class="lm308-feature-status lm308-feature-status--<?php echo esc_attr( $d['action_class'] ); ?>"><?php echo esc_html( $d['action'] ); ?></span>
                        </div>
                        <h3 class="lm308-feature-title"><?php echo esc_html( $d['title'] ); ?></h3>
                        <p class="lm308-feature-desc"><?php echo esc_html( $d['desc'] ); ?></p>
                        <div class="lm308-feature-howto">
                            <strong><?php esc_html_e( 'What triggers it:', 'lm-308-security' ); ?></strong>
                            <span><?php echo esc_html( $d['trigger'] ); ?></span>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>

            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * Static metadata for the four detectors.
     */
    private function fraud_detectors() {
        return array(
            array(
                'icon'  => 'dismiss', 'bg' => '#fee2e2', 'color' => '#991b1b',
                'action' => __( 'Auto-blocks', 'lm-308-security' ), 'action_class' => 'off',
                'title' => __( 'Price tampering', 'lm-308-security' ),
                'desc'  => __( "Recomputes order totals server-side from your cart contents and rejects the order if the submitted total doesn't match. Catches browser-side checkout manipulation where attackers modify POST data to lower prices.", 'lm-308-security' ),
                'trigger' => __( 'Submitted total differs from server calculation, or any cart line has a negative price/quantity.', 'lm-308-security' ),
            ),
            array(
                'icon'  => 'cart', 'bg' => '#fef3c7', 'color' => '#92400e',
                'action' => __( 'Alerts only', 'lm-308-security' ), 'action_class' => 'ready',
                'title' => __( 'IP velocity', 'lm-308-security' ),
                'desc'  => __( "Flags when one IP places 5+ orders in 60 minutes. A classic card-testing signature — but offices, schools, and NAT can hit this legitimately, so we alert instead of blocking.", 'lm-308-security' ),
                'trigger' => __( '5+ successful orders from the same IP in 60 minutes.', 'lm-308-security' ),
            ),
            array(
                'icon'  => 'undo', 'bg' => '#fef3c7', 'color' => '#92400e',
                'action' => __( 'Alerts only', 'lm-308-security' ), 'action_class' => 'ready',
                'title' => __( 'Refund abuse', 'lm-308-security' ),
                'desc'  => __( "Detects customers accumulating refunds over time. 'Friendly fraud' is the fastest-growing chargeback category: a customer claims their order never arrived or was unauthorized, refunds it, and keeps the goods.", 'lm-308-security' ),
                'trigger' => __( '3+ orders refunded for the same billing email within 90 days.', 'lm-308-security' ),
            ),
            array(
                'icon'  => 'tickets-alt', 'bg' => '#e0f2fe', 'color' => '#075985',
                'action' => __( 'Logs only', 'lm-308-security' ), 'action_class' => 'on',
                'title' => __( 'Coupon stacking', 'lm-308-security' ),
                'desc'  => __( "Records orders that apply multiple coupons. Legitimate on many stores; useful as audit trail when leaked influencer or staff codes get abused at scale.", 'lm-308-security' ),
                'trigger' => __( '2 or more coupons applied to a single order.', 'lm-308-security' ),
            ),
        );
    }

    /**
     * Friendly label for fraud event types.
     */
    private function event_type_label( $type ) {
        $labels = array(
            // New (v1.10+) commerce event types
            'commerce_fraud_blocked'    => __( 'Price tampering', 'lm-308-security' ),
            'commerce_ip_velocity'      => __( 'IP velocity', 'lm-308-security' ),
            'commerce_refund_abuse'     => __( 'Refund pattern', 'lm-308-security' ),
            'commerce_coupon_stack'     => __( 'Coupon stacking', 'lm-308-security' ),
            'commerce_checkout_blocked' => __( 'Checkout abuse', 'lm-308-security' ),
            'commerce_payment_failed'   => __( 'Payment failure', 'lm-308-security' ),
            'commerce_coupon_blocked'   => __( 'Coupon brute-force', 'lm-308-security' ),
            'commerce_signup_blocked'   => __( 'Signup throttle', 'lm-308-security' ),
            // Legacy (pre-v1.10), kept so historical events still render properly
            'fraud_price_tamper' => __( 'Price tampering', 'lm-308-security' ),
            'fraud_velocity_ip'  => __( 'IP velocity', 'lm-308-security' ),
            'fraud_refund_abuse' => __( 'Refund pattern', 'lm-308-security' ),
            'fraud_coupon_stack' => __( 'Coupon stacking', 'lm-308-security' ),
        );
        return $labels[ $type ] ?? $type;
    }

    /**
     * Bot Defense page: stats, recent events, layer-by-layer toggles + guide.
     */
    public function render_bots() {
        // Settings save handler
        if ( isset( $_POST['lm308_save_bots'] ) ) {
            check_admin_referer( 'lm308_save_bots' );
            LM308_Settings::update( array(
                'bot_defense_enabled'    => isset( $_POST['bot_defense_enabled'] ) ? 1 : 0,
                'bot_block_always'       => isset( $_POST['bot_block_always'] ) ? 1 : 0,
                'bot_block_ai_scrapers'  => isset( $_POST['bot_block_ai_scrapers'] ) ? 1 : 0,
                'bot_block_seo_scrapers' => isset( $_POST['bot_block_seo_scrapers'] ) ? 1 : 0,
                'bot_behavioral_enabled' => isset( $_POST['bot_behavioral_enabled'] ) ? 1 : 0,
                'bot_verify_search_bots' => isset( $_POST['bot_verify_search_bots'] ) ? 1 : 0,
            ) );
            add_action( 'admin_notices', function () {
                echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Bot defense settings saved.', 'lm-308-security' ) . '</p></div>';
            } );
        }

        $s = LM308_Settings::all();

        // Stats: instantiate a transient bot defense to read stats (works on
        // admin pages even though it's normally only loaded on front-end).
        $bot    = new LM308_Bot_Defense( $this->core->logger, $this->core->alerts, $this->core->firewall );
        $stats  = $bot->stats_24h();
        $total  = array_sum( $stats );

        $recent = $this->core->logger->recent( 50, array( 'event_type_like' => 'bot_' ) );
        ?>
        <div class="wrap lm308-wrap">
            <div class="lm308-header">
                <div class="lm308-header-icon" style="background:linear-gradient(135deg,#7c3aed 0%,#5b21b6 100%);box-shadow:0 2px 6px rgba(124,58,237,.3);"><span class="dashicons dashicons-admin-network"></span></div>
                <div class="lm308-header-title">
                    <h1><?php esc_html_e( 'Bot Defense', 'lm-308-security' ); ?></h1>
                    <p class="lm308-tagline"><?php esc_html_e( 'Three-layer bot detection: reputation, behavior, and spoofing checks.', 'lm-308-security' ); ?></p>
                </div>
            </div>

            <!-- Stats grid -->
            <div class="lm308-fraud-stats">
                <div class="lm308-fraud-stat lm308-fraud-stat--warn">
                    <div class="lm308-fraud-stat-icon"><span class="dashicons dashicons-block-default"></span></div>
                    <div class="lm308-fraud-stat-body">
                        <div class="lm308-fraud-stat-num"><?php echo (int) ( $stats['blocked'] + $stats['ai_scraper'] + $stats['seo_scraper'] ); ?></div>
                        <div class="lm308-fraud-stat-label"><?php esc_html_e( 'Bots blocked by reputation', 'lm-308-security' ); ?></div>
                    </div>
                </div>
                <div class="lm308-fraud-stat lm308-fraud-stat--warn">
                    <div class="lm308-fraud-stat-icon"><span class="dashicons dashicons-admin-site-alt3"></span></div>
                    <div class="lm308-fraud-stat-body">
                        <div class="lm308-fraud-stat-num"><?php echo (int) $stats['behavioral']; ?></div>
                        <div class="lm308-fraud-stat-label"><?php esc_html_e( 'Behavioral blocks', 'lm-308-security' ); ?></div>
                    </div>
                </div>
                <div class="lm308-fraud-stat lm308-fraud-stat--critical">
                    <div class="lm308-fraud-stat-icon"><span class="dashicons dashicons-visibility"></span></div>
                    <div class="lm308-fraud-stat-body">
                        <div class="lm308-fraud-stat-num"><?php echo (int) $stats['spoofed']; ?></div>
                        <div class="lm308-fraud-stat-label"><?php esc_html_e( 'Spoofed search bots caught', 'lm-308-security' ); ?></div>
                    </div>
                </div>
                <div class="lm308-fraud-stat lm308-fraud-stat--info">
                    <div class="lm308-fraud-stat-icon"><span class="dashicons dashicons-search"></span></div>
                    <div class="lm308-fraud-stat-body">
                        <div class="lm308-fraud-stat-num"><?php echo (int) $stats['sensitive_probe']; ?></div>
                        <div class="lm308-fraud-stat-label"><?php esc_html_e( 'Sensitive-path probes', 'lm-308-security' ); ?></div>
                    </div>
                </div>
            </div>
            <p style="font-size:12px;color:var(--lm308-text-mute);margin:8px 0 20px;text-align:right;"><?php esc_html_e( 'Last 24 hours', 'lm-308-security' ); ?></p>

            <!-- Settings -->
            <h2 class="lm308-section-h"><?php esc_html_e( 'Configuration', 'lm-308-security' ); ?></h2>
            <form method="post">
                <?php wp_nonce_field( 'lm308_save_bots' ); ?>

                <div class="lm308-settinss-card">
                    <div class="lm308-settinss-card-head">
                        <div class="lm308-settinss-icon" style="background:#ede9fe;color:#5b21b6;"><span class="dashicons dashicons-admin-network"></span></div>
                        <div>
                            <h2><?php esc_html_e( 'Master switch', 'lm-308-security' ); ?></h2>
                            <p><?php esc_html_e( 'Turn the entire bot defense module on or off.', 'lm-308-security' ); ?></p>
                        </div>
                    </div>
                    <div class="lm308-settinss-card-body">
                        <?php $this->toggle_row( 'bot_defense_enabled', $s, __( 'Enable bot defense', 'lm-308-security' ), __( 'When off, none of the layers below run.', 'lm-308-security' ) ); ?>
                    </div>
                </div>

                <div class="lm308-settinss-card">
                    <div class="lm308-settinss-card-head">
                        <div class="lm308-settinss-icon" style="background:#fee2e2;color:#991b1b;"><span class="dashicons dashicons-block-default"></span></div>
                        <div>
                            <h2><?php esc_html_e( 'Layer 1: Reputation blocking', 'lm-308-security' ); ?></h2>
                            <p><?php esc_html_e( 'Block bots by their User-Agent. Fast, exact, low-noise.', 'lm-308-security' ); ?></p>
                        </div>
                    </div>
                    <div class="lm308-settinss-card-body">
                        <?php $this->toggle_row( 'bot_block_always', $s, __( 'Block always-bad bots', 'lm-308-security' ), __( 'Headless browsers, curl, wget, libwww-perl, python-requests, Go-http-client, Apache-HttpClient, okhttp. These are never legitimate browser traffic.', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'bot_block_ai_scrapers', $s, __( 'Block AI training scrapers', 'lm-308-security' ), __( 'GPTBot, ClaudeBot, CCBot, Bytespider, PerplexityBot, FacebookBot, Amazonbot, and ~10 others. Prevents your content from being used to train AI models.', 'lm-308-security' ) ); ?>
                        <?php $this->toggle_row( 'bot_block_seo_scrapers', $s, __( 'Block SEO scrapers', 'lm-308-security' ), __( 'AhrefsBot, SemrushBot, MJ12bot, DotBot, BLEXBot, PetalBot, DataForSeoBot. Off by default — useful only if you don\'t need backlink monitoring tools.', 'lm-308-security' ) ); ?>
                    </div>
                </div>

                <div class="lm308-settinss-card">
                    <div class="lm308-settinss-card-head">
                        <div class="lm308-settinss-icon" style="background:#dbeafe;color:#1e40af;"><span class="dashicons dashicons-admin-site-alt3"></span></div>
                        <div>
                            <h2><?php esc_html_e( 'Layer 2: Behavioral detection', 'lm-308-security' ); ?></h2>
                            <p><?php esc_html_e( 'Score each IP across multiple signals: request rate, path diversity, sensitive-path probing, missing headers.', 'lm-308-security' ); ?></p>
                        </div>
                    </div>
                    <div class="lm308-settinss-card-body">
                        <?php $this->toggle_row( 'bot_behavioral_enabled', $s, __( 'Enable behavioral scoring', 'lm-308-security' ), __( 'Logs suspicious behavior at score ≥ 8, blocks at score ≥ 12 for 15 minutes. Tracks per-IP state for 5 minutes via WP transients (no extra DB load).', 'lm-308-security' ) ); ?>
                    </div>
                </div>

                <div class="lm308-settinss-card">
                    <div class="lm308-settinss-card-head">
                        <div class="lm308-settinss-icon" style="background:#ecfdf5;color:#065f46;"><span class="dashicons dashicons-visibility"></span></div>
                        <div>
                            <h2><?php esc_html_e( 'Layer 3: Spoofing detection', 'lm-308-security' ); ?></h2>
                            <p><?php esc_html_e( 'When a request claims to be Googlebot or another search bot, verify via reverse DNS.', 'lm-308-security' ); ?></p>
                        </div>
                    </div>
                    <div class="lm308-settinss-card-body">
                        <?php $this->toggle_row( 'bot_verify_search_bots', $s, __( 'Verify search bots via reverse DNS', 'lm-308-security' ), __( 'Real Googlebot/Bingbot/etc. have verifiable reverse-DNS records. Spoofers get logged. Results cached 24 hours per IP — negligible performance impact after the first hit.', 'lm-308-security' ) ); ?>
                    </div>
                </div>

                <div class="lm308-settinss-savebar">
                    <button type="submit" name="lm308_save_bots" class="button button-primary button-hero"><?php esc_html_e( 'Save bot defense settings', 'lm-308-security' ); ?></button>
                </div>
            </form>

            <!-- Recent events -->
            <h2 class="lm308-section-h" style="margin-top:30px;"><?php esc_html_e( 'Recent bot activity', 'lm-308-security' ); ?></h2>
            <?php if ( empty( $recent ) ) : ?>
                <div class="lm308-card" style="text-align:center;padding:30px 20px;">
                    <span class="dashicons dashicons-yes-alt" style="color:#10b981;font-size:32px;width:32px;height:32px;"></span>
                    <p style="margin:10px 0 0;color:var(--lm308-text-soft);"><?php esc_html_e( 'No bot activity in the activity log yet. Bot defense is monitoring silently.', 'lm-308-security' ); ?></p>
                </div>
            <?php else : ?>
                <div class="lm308-card" style="padding:0;">
                    <ul class="lm308-feed">
                        <?php foreach ( $recent as $event ) :
                            $sev  = (int) $event->severity;
                            $icon = $this->event_icon( $event->event_type );
                            $context = $event->context ? json_decode( $event->context, true ) : array();
                            ?>
                            <li class="lm308-event lm308-event--severity-<?php echo esc_attr( $sev ); ?>">
                                <div class="lm308-event-icon"><span class="dashicons dashicons-<?php echo esc_attr( $icon ); ?>"></span></div>
                                <div class="lm308-event-time"><?php /* phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- returns pre-escaped HTML */ echo $this->event_time_html( $event->event_time ); ?></div>
                                <div class="lm308-event-body">
                                    <div class="lm308-event-message"><?php echo esc_html( $event->message ); ?></div>
                                    <div class="lm308-event-meta">
                                        <?php if ( ! empty( $event->ip_address ) ) : ?>
                                            <span class="lm308-meta-item"><span class="dashicons dashicons-location"></span><?php echo esc_html( $event->ip_address ); ?></span>
                                        <?php endif; ?>
                                        <?php if ( ! empty( $context['ua'] ) ) : ?>
                                            <span class="lm308-meta-item" style="font-family:ui-monospace,monospace;font-size:11px;"><?php echo esc_html( mb_substr( $context['ua'], 0, 80 ) ); ?></span>
                                        <?php endif; ?>
                                    </div>
                                </div>
                            </li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * Login Security page: hide-login config + live status checks + best practices guide.
     */
    public function render_login_security() {
        $s            = LM308_Settings::all();
        $hide_enabled = (bool) $s['hide_login_enabled'];
        $hide_slug    = (string) $s['hide_login_slug'];
        $new_url      = $this->core->login_hide->new_login_url();

        // Live status checks.
        $checks = $this->login_security_checks();
        $passed = count( array_filter( $checks, function ( $c ) { return $c['pass']; } ) );
        $total  = count( $checks );
        $pct    = $total ? (int) round( ( $passed / $total ) * 100 ) : 0;
        ?>
        <div class="wrap lm308-wrap">
            <div class="lm308-header">
                <div class="lm308-header-icon" style="background:linear-gradient(135deg,#0891b2 0%,#0e7490 100%);box-shadow:0 2px 6px rgba(8,145,178,.3);"><span class="dashicons dashicons-lock"></span></div>
                <div class="lm308-header-title">
                    <h1><?php esc_html_e( 'Login Security', 'lm-308-security' ); ?></h1>
                    <p class="lm308-tagline"><?php esc_html_e( 'Harden the front door. Most attacks start at /wp-login.php.', 'lm-308-security' ); ?></p>
                </div>
            </div>

            <!-- Status summary -->
            <div class="lm308-login-status lm308-card">
                <div class="lm308-login-status-bar">
                    <div class="lm308-login-status-num">
                        <span><?php echo (int) $passed; ?></span>
                        <small>/ <?php echo (int) $total; ?></small>
                    </div>
                    <div class="lm308-login-status-text">
                        <strong style="font-size:15px;"><?php
                            if ( $passed === $total )      esc_html_e( 'Your login is well hardened', 'lm-308-security' );
                            elseif ( $passed >= $total/2 ) esc_html_e( 'Your login is moderately protected', 'lm-308-security' );
                            else                            esc_html_e( 'Your login has gaps to address', 'lm-308-security' );
                        ?></strong>
                        <p style="margin:2px 0 0;color:var(--lm308-text-soft);font-size:13px;"><?php esc_html_e( 'Security checks passed', 'lm-308-security' ); ?></p>
                    </div>
                </div>
                <div class="lm308-login-status-track">
                    <div class="lm308-login-status-fill" style="width:<?php echo (int) $pct; ?>%;"></div>
                </div>
            </div>

            <!-- Hide WP Login -->
            <h2 class="lm308-section-h"><?php esc_html_e( 'Hide WordPress login URL', 'lm-308-security' ); ?></h2>
            <div class="lm308-card">
                <p style="margin-top:0;color:var(--lm308-text-soft);">
                    <?php esc_html_e( 'Move your login form away from /wp-login.php to a private slug only you know. Eliminates 99% of brute-force bot traffic, which scans the public internet for default WordPress login URLs.', 'lm-308-security' ); ?>
                </p>

                <?php if ( $hide_enabled && $hide_slug ) : ?>
                    <div class="lm308-callout lm308-callout--success">
                        <span class="dashicons dashicons-yes-alt"></span>
                        <div>
                            <strong><?php esc_html_e( 'Login is hidden', 'lm-308-security' ); ?></strong>
                            <p style="margin:2px 0 0;"><?php esc_html_e( 'Your new login URL is:', 'lm-308-security' ); ?> <code style="font-size:13px;"><?php echo esc_html( $new_url ); ?></code></p>
                        </div>
                    </div>
                <?php endif; ?>

                <form method="post" style="margin-top:16px;">
                    <?php wp_nonce_field( 'lm308_hide_login' ); ?>
                    <table class="form-table" style="margin-top:0;">
                        <tr>
                            <th><label for="hide_login_enabled"><?php esc_html_e( 'Hide /wp-login.php', 'lm-308-security' ); ?></label></th>
                            <td>
                                <label><input type="checkbox" name="hide_login_enabled" id="hide_login_enabled" <?php checked( $hide_enabled, true ); ?> />
                                    <?php esc_html_e( 'Replace /wp-login.php with my custom slug', 'lm-308-security' ); ?></label>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="hide_login_slug"><?php esc_html_e( 'Custom slug', 'lm-308-security' ); ?></label></th>
                            <td>
                                <code><?php echo esc_html( home_url() ); ?>/</code><input type="text" name="hide_login_slug" id="hide_login_slug" value="<?php echo esc_attr( $hide_slug ); ?>" placeholder="my-secret-portal" pattern="[a-zA-Z0-9_\-]{4,50}" />
                                <p class="description"><?php esc_html_e( '4-50 characters. Letters, digits, dashes, underscores. Avoid obvious words like "login" or "admin".', 'lm-308-security' ); ?></p>
                            </td>
                        </tr>
                    </table>

                    <div class="lm308-callout lm308-callout--warning">
                        <span class="dashicons dashicons-warning"></span>
                        <div>
                            <strong><?php esc_html_e( 'Before you save', 'lm-308-security' ); ?></strong>
                            <ul style="margin:6px 0 0 18px;padding:0;font-size:13px;line-height:1.55;">
                                <li><?php esc_html_e( "Write down your new URL — you'll need it every time you log in.", 'lm-308-security' ); ?></li>
                                <li><?php esc_html_e( "Bookmark it. Update any saved logins in your password manager.", 'lm-308-security' ); ?></li>
                                <li><?php esc_html_e( "If you ever get locked out, add this line to wp-config.php to disable hiding:", 'lm-308-security' ); ?>
                                    <br><code style="font-size:12px;margin-top:3px;display:inline-block;">define('LM308_HIDE_LOGIN_OVERRIDE', true);</code>
                                </li>
                            </ul>
                        </div>
                    </div>

                    <p style="margin-top:16px;">
                        <button type="submit" name="lm308_save_hide_login" class="button button-primary"><?php esc_html_e( 'Save login URL', 'lm-308-security' ); ?></button>
                    </p>
                </form>
            </div>

            <!-- Security checks -->
            <h2 class="lm308-section-h"><?php esc_html_e( 'Security checks', 'lm-308-security' ); ?></h2>
            <div class="lm308-card" style="padding:8px 0;">
                <ul class="lm308-checklist">
                    <?php foreach ( $checks as $c ) : ?>
                        <li class="lm308-check lm308-check--<?php echo $c['pass'] ? 'pass' : 'fail'; ?>">
                            <span class="lm308-check-icon">
                                <span class="dashicons dashicons-<?php echo $c['pass'] ? 'yes-alt' : 'warning'; ?>"></span>
                            </span>
                            <div class="lm308-check-body">
                                <strong><?php echo esc_html( $c['title'] ); ?></strong>
                                <p><?php echo esc_html( $c['desc'] ); ?></p>
                            </div>
                            <?php if ( ! empty( $c['action_url'] ) ) : ?>
                                <a class="button button-small" href="<?php echo esc_url( $c['action_url'] ); ?>"><?php echo esc_html( $c['action_label'] ?? __( 'Fix', 'lm-308-security' ) ); ?></a>
                            <?php endif; ?>
                        </li>
                    <?php endforeach; ?>
                </ul>
            </div>

            <!-- Best practices guide -->
            <h2 class="lm308-section-h"><?php esc_html_e( 'Best practices for WordPress login security', 'lm-308-security' ); ?></h2>
            <div class="lm308-feature-grid">
                <?php foreach ( $this->login_best_practices() as $bp ) : ?>
                    <div class="lm308-feature">
                        <div class="lm308-feature-head">
                            <div class="lm308-feature-icon" style="background:<?php echo esc_attr( $bp['bg'] ); ?>;color:<?php echo esc_attr( $bp['color'] ); ?>;">
                                <span class="dashicons dashicons-<?php echo esc_attr( $bp['icon'] ); ?>"></span>
                            </div>
                            <span class="lm308-feature-status lm308-feature-status--<?php echo esc_attr( $bp['priority_class'] ); ?>"><?php echo esc_html( $bp['priority'] ); ?></span>
                        </div>
                        <h3 class="lm308-feature-title"><?php echo esc_html( $bp['title'] ); ?></h3>
                        <p class="lm308-feature-desc"><?php echo esc_html( $bp['desc'] ); ?></p>
                        <?php if ( ! empty( $bp['howto'] ) ) : ?>
                            <div class="lm308-feature-howto">
                                <strong><?php esc_html_e( 'How to do it:', 'lm-308-security' ); ?></strong>
                                <span><?php echo wp_kses_post( $bp['howto'] ); ?></span>
                            </div>
                        <?php endif; ?>
                    </div>
                <?php endforeach; ?>
            </div>
        </div>
        <?php
    }

    /**
     * Live login-security checks. Each returns ['title', 'desc', 'pass', 'action_url'?, 'action_label'?].
     */
    private function login_security_checks() {
        $s = LM308_Settings::all();
        $checks = array();

        $checks[] = array(
            'title' => __( 'Login URL is hidden', 'lm-308-security' ),
            'desc'  => $s['hide_login_enabled']
                ? __( 'Your login page lives at a custom URL, hidden from bots.', 'lm-308-security' )
                : __( "Your login is still at /wp-login.php — the first URL every bot tries.", 'lm-308-security' ),
            'pass'  => (bool) $s['hide_login_enabled'],
        );

        $checks[] = array(
            'title' => __( 'Brute-force lockout active', 'lm-308-security' ),
            'desc'  => sprintf(
                /* translators: %1$d max attempts, %2$d window minutes */
                __( 'Lock IPs after %1$d failed login attempts in %2$d minutes.', 'lm-308-security' ),
                (int) $s['login_max_attempts'],
                (int) $s['login_window_minutes']
            ),
            'pass'  => (int) $s['login_max_attempts'] > 0 && (int) $s['login_max_attempts'] <= 10,
        );

        $checks[] = array(
            'title' => __( 'User enumeration blocked', 'lm-308-security' ),
            'desc'  => $s['block_user_enum']
                ? __( "Probes like ?author=1 that reveal valid usernames are blocked.", 'lm-308-security' )
                : __( "Attackers can still probe ?author=1 to discover your admin's username.", 'lm-308-security' ),
            'pass'  => (bool) $s['block_user_enum'],
            'action_url'   => admin_url( 'admin.php?page=lm-308-security-settings' ),
            'action_label' => $s['block_user_enum'] ? '' : __( 'Enable in Settings', 'lm-308-security' ),
        );

        $checks[] = array(
            'title' => __( 'XML-RPC blocked', 'lm-308-security' ),
            'desc'  => $s['block_xmlrpc']
                ? __( "XML-RPC is blocked — attackers can't use it to amplify brute-force attempts.", 'lm-308-security' )
                : __( 'XML-RPC is reachable. Attackers can try hundreds of passwords in a single request.', 'lm-308-security' ),
            'pass'  => (bool) $s['block_xmlrpc'],
        );

        $checks[] = array(
            'title' => __( "Admin user is not named \"admin\"", 'lm-308-security' ),
            'desc'  => $this->has_admin_user_named_admin()
                ? __( 'You have a user named "admin" — the most-guessed username on the internet.', 'lm-308-security' )
                : __( 'No user is named "admin". Good.', 'lm-308-security' ),
            'pass'  => ! $this->has_admin_user_named_admin(),
            'action_url' => $this->has_admin_user_named_admin() ? admin_url( 'users.php' ) : '',
            'action_label' => $this->has_admin_user_named_admin() ? __( 'Review users', 'lm-308-security' ) : '',
        );

        $checks[] = array(
            'title' => __( 'Alert email configured', 'lm-308-security' ),
            'desc'  => is_email( $s['alert_email'] )
                /* translators: %s: number of days */
                ? sprintf( __( 'Login alerts will go to %s.', 'lm-308-security' ), $s['alert_email'] )
                : __( 'No alert email set. You won\'t know if someone is attacking your login.', 'lm-308-security' ),
            'pass'  => is_email( $s['alert_email'] ),
            'action_url' => is_email( $s['alert_email'] ) ? '' : admin_url( 'admin.php?page=lm-308-security-settings' ),
            'action_label' => is_email( $s['alert_email'] ) ? '' : __( 'Set in Settings', 'lm-308-security' ),
        );

        $checks[] = array(
            'title' => __( 'Admin login notifications on', 'lm-308-security' ),
            'desc'  => $s['alert_on_admin_login']
                ? __( "You'll get an email every time an admin signs in.", 'lm-308-security' )
                : __( "Admin logins happen silently — you won't know about unauthorized sign-ins.", 'lm-308-security' ),
            'pass'  => (bool) $s['alert_on_admin_login'],
        );

        $checks[] = array(
            'title' => __( 'Site is on HTTPS', 'lm-308-security' ),
            'desc'  => is_ssl()
                ? __( 'Login credentials travel over an encrypted connection.', 'lm-308-security' )
                : __( 'Your site is not on HTTPS. Passwords are sent in plain text.', 'lm-308-security' ),
            'pass'  => is_ssl(),
        );

        return $checks;
    }

    private function has_admin_user_named_admin() {
        $user = get_user_by( 'login', 'admin' );
        return $user && in_array( 'administrator', (array) $user->roles, true );
    }

    /**
     * Static best-practices guide content.
     */
    private function login_best_practices() {
        return array(
            array(
                'icon'  => 'admin-network', 'bg' => '#fee2e2', 'color' => '#991b1b',
                'priority' => __( 'Essential', 'lm-308-security' ), 'priority_class' => 'off',
                'title' => __( 'Use a password manager', 'lm-308-security' ),
                'desc'  => __( "The single biggest upgrade you can make. A password manager generates and remembers a unique 20-character random password for every site. You only ever type one master password.", 'lm-308-security' ),
                'howto' => __( "Install 1Password, Bitwarden (free), or Dashlane. Change your WordPress admin password to a generated one stored in the manager. Never type WP passwords again.", 'lm-308-security' ),
            ),
            array(
                'icon'  => 'shield-alt', 'bg' => '#fee2e2', 'color' => '#991b1b',
                'priority' => __( 'Essential', 'lm-308-security' ), 'priority_class' => 'off',
                'title' => __( 'Enable two-factor authentication (2FA)', 'lm-308-security' ),
                'desc'  => __( "Even if attackers steal your password, they can't get in without your phone. 2FA stops credential-stuffing dead. Free plugins make this easy.", 'lm-308-security' ),
                'howto' => __( "Install Wordfence Login Security or Two Factor (free). Scan the QR code with Google Authenticator or 1Password. Enforce for all admin and editor accounts.", 'lm-308-security' ),
            ),
            array(
                'icon'  => 'admin-users', 'bg' => '#fef3c7', 'color' => '#92400e',
                'priority' => __( 'Important', 'lm-308-security' ), 'priority_class' => 'ready',
                'title' => __( 'Never use "admin" as a username', 'lm-308-security' ),
                'desc'  => __( "Bots try \"admin\" first in every brute-force attempt. If your username is admin, attackers have already guessed half your credentials.", 'lm-308-security' ),
                'howto' => __( "Create a new administrator with a non-obvious username. Log out, log in as the new user, then delete the old admin (and reassign their content to the new user).", 'lm-308-security' ),
            ),
            array(
                'icon'  => 'visibility', 'bg' => '#fef3c7', 'color' => '#92400e',
                'priority' => __( 'Important', 'lm-308-security' ), 'priority_class' => 'ready',
                'title' => __( 'Use unique nicknames and display names', 'lm-308-security' ),
                'desc'  => __( "WordPress shows your display name on every post you write. If your username and display name match, attackers know exactly what to brute-force.", 'lm-308-security' ),
                'howto' => __( "Users → your profile → set Display Name to something different from your username. Set Nickname too if you use the author archive.", 'lm-308-security' ),
            ),
            array(
                'icon'  => 'lock', 'bg' => '#dbeafe', 'color' => '#1e40af',
                'priority' => __( 'Important', 'lm-308-security' ), 'priority_class' => 'ready',
                'title' => __( 'Limit admin accounts ruthlessly', 'lm-308-security' ),
                'desc'  => __( "Every admin account is an attack target. Most sites have admin accounts they don't need: old developers, departed team members, agency staff. Prune them.", 'lm-308-security' ),
                'howto' => __( "Users → All Users → filter by Administrator → delete any account that doesn't need that level of access. Downgrade content editors to Editor, not Administrator.", 'lm-308-security' ),
            ),
            array(
                'icon'  => 'update-alt', 'bg' => '#dbeafe', 'color' => '#1e40af',
                'priority' => __( 'Important', 'lm-308-security' ), 'priority_class' => 'ready',
                'title' => __( 'Force a password reset for all users twice a year', 'lm-308-security' ),
                'desc'  => __( "Passwords leak. Old passwords end up in data breaches even if you didn't reuse them — a vendor you used may have leaked them. Periodic resets cap the damage.", 'lm-308-security' ),
                'howto' => __( "Use the Expire User Passwords plugin, or manually go through Users → All Users → check accounts → 'Send Password Reset' once every 6 months.", 'lm-308-security' ),
            ),
            array(
                'icon'  => 'email-alt', 'bg' => '#e0e7ff', 'color' => '#3730a3',
                'priority' => __( 'Recommended', 'lm-308-security' ), 'priority_class' => 'on',
                'title' => __( 'Use a dedicated email for WordPress admin', 'lm-308-security' ),
                'desc'  => __( "If your WordPress admin email is also on your business cards, it's already in attackers' hands. Use a separate address that nothing else publishes.", 'lm-308-security' ),
                'howto' => __( "Create wp-admin@yourdomain.com, set it as your WordPress admin email, and never use it anywhere else.", 'lm-308-security' ),
            ),
            array(
                'icon'  => 'desktop', 'bg' => '#ede9fe', 'color' => '#5b21b6',
                'priority' => __( 'Recommended', 'lm-308-security' ), 'priority_class' => 'on',
                'title' => __( 'Log out before walking away', 'lm-308-security' ),
                'desc'  => __( "Session hijacking happens when someone gets physical or network access to a logged-in browser. Sessions can persist for days. Treat your WordPress admin like online banking.", 'lm-308-security' ),
                'howto' => __( "Click your name in the top-right → Log Out before closing your laptop. Don't log in on shared or public computers, and never click 'Remember Me' there.", 'lm-308-security' ),
            ),
            array(
                'icon'  => 'shield', 'bg' => '#d1fae5', 'color' => '#065f46',
                'priority' => __( 'Recommended', 'lm-308-security' ), 'priority_class' => 'on',
                'title' => __( 'Disable file editing in wp-admin', 'lm-308-security' ),
                'desc'  => __( "WordPress lets admins edit theme and plugin files directly from the dashboard. If anyone hijacks an admin session, they can inject malicious code in 10 seconds. Disable it.", 'lm-308-security' ),
                'howto' => __( "Add to wp-config.php:", 'lm-308-security' ) . " <code>define('DISALLOW_FILE_EDIT', true);</code>",
            ),
            array(
                'icon'  => 'shield', 'bg' => '#d1fae5', 'color' => '#065f46',
                'priority' => __( 'Recommended', 'lm-308-security' ), 'priority_class' => 'on',
                'title' => __( "Keep WordPress, themes, and plugins updated", 'lm-308-security' ),
                'desc'  => __( "Most successful WordPress hacks exploit known vulnerabilities in outdated plugins. The fix has been out for months; the admin just didn't update.", 'lm-308-security' ),
                'howto' => __( "Enable automatic minor-release updates, and check Dashboard → Updates weekly. Remove plugins you don't use — uninstalled plugins are still attack surface if they sit on disk.", 'lm-308-security' ),
            ),
        );
    }

    /**
     * Map event type → dashicon name for visual feed.
     */
    private function event_icon( $event_type ) {
        $map = array(
            'login_failed'        => 'lock',
            'login_lockout'       => 'shield-alt',
            'login_success'       => 'unlock',
            'admin_login'         => 'admin-users',
            'login_hide_enabled'  => 'lock',
            'login_hide_probe'    => 'visibility',
            'health_scan'           => 'heart',
            'fraud_price_tamper'    => 'dismiss',
            'fraud_velocity_ip'     => 'cart',
            'fraud_refund_abuse'    => 'undo',
            'fraud_coupon_stack'    => 'tickets-alt',
            'commerce_checkout_blocked' => 'cart',
            'commerce_payment_failed'   => 'money-alt',
            'commerce_coupon_blocked'   => 'tickets-alt',
            'commerce_signup_blocked'   => 'admin-users',
            'commerce_fraud_blocked'    => 'dismiss',
            'commerce_ip_velocity'      => 'admin-site-alt3',
            'commerce_refund_abuse'     => 'undo',
            'commerce_coupon_stack'     => 'tickets-alt',
            'firewall_advanced'     => 'shield-alt',
            'malware_found'         => 'warning',
            'malware_deleted'       => 'trash',
            'malware_dismissed'     => 'dismiss',
            'spam_blocked'          => 'no',
            'bot_blocked'           => 'block-default',
            'bot_ai_scraper'        => 'admin-network',
            'bot_seo_scraper'       => 'chart-line',
            'bot_spoofed'           => 'visibility',
            'bot_behavioral'        => 'admin-site-alt3',
            'bot_sensitive_probe'   => 'search',
            'bot_suspicious'        => 'admin-generic',
            'firewall_user_enum'  => 'visibility',
            'firewall_pattern'    => 'shield',
            'firewall_xmlrpc'     => 'rest-api',
            'firewall_bad_ua'     => 'no-alt',
            'firewall_method'     => 'arrow-down-alt',
            'auto_block'          => 'dismiss',
            'manual_block'        => 'lock',
            'manual_unblock'      => 'unlock',
            'file_baseline'       => 'media-default',
            'file_changed'        => 'warning',
            'file_added'          => 'plus-alt',
            'file_removed'        => 'minus',
            'vuln_found'          => 'warning',
            'woo_checkout_blocked'=> 'cart',
            'woo_payment_failed'  => 'money-alt',
            'woo_payment_spike'   => 'warning',
            'woo_coupon_blocked'  => 'tickets-alt',
            'woo_coupon_invalid'  => 'tickets-alt',
            'woo_signup_blocked'  => 'admin-users',
            'woo_api_throttled'   => 'rest-api',
        );
        return isset( $map[ $event_type ] ) ? $map[ $event_type ] : 'marker';
    }

    /**
     * Format an SQL timestamp as a human-friendly relative string with ISO title for hover.
     */
    private function event_time_html( $sql_time ) {
        $ts = strtotime( $sql_time );
        if ( ! $ts ) return esc_html( $sql_time );
        $diff = time() - $ts;
        if ( $diff < 60 )       $label = $diff . 's ago';
        elseif ( $diff < 3600 ) $label = (int) ( $diff / 60 )    . 'm ago';
        elseif ( $diff < 86400) $label = (int) ( $diff / 3600 )  . 'h ago';
        else                    $label = (int) ( $diff / 86400 ) . 'd ago';
        return '<time datetime="' . esc_attr( gmdate( 'c', $ts ) ) . '" title="' . esc_attr( $sql_time ) . '">' . esc_html( $label ) . '</time>';
    }

    /**
     * Format an expiry timestamp as "X min left" or "Permanent".
     */
    private function expires_html( $row ) {
        if ( ! empty( $row->permanent ) ) {
            return '<strong>' . esc_html__( 'Permanent', 'lm-308-security' ) . '</strong>';
        }
        if ( empty( $row->expires_at ) ) return '—';
        $ts = strtotime( $row->expires_at );
        $diff = $ts - time();
        if ( $diff <= 0 ) return esc_html__( 'expired', 'lm-308-security' );
        if ( $diff < 3600 )  return '<strong>' . (int) ( $diff / 60 )   . esc_html__( ' min', 'lm-308-security' ) . '</strong> ' . esc_html__( 'left', 'lm-308-security' );
        if ( $diff < 86400 ) return '<strong>' . (int) ( $diff / 3600 ) . esc_html__( ' hr',  'lm-308-security' ) . '</strong> ' . esc_html__( 'left', 'lm-308-security' );
        return '<strong>' . (int) ( $diff / 86400 ) . esc_html__( ' day', 'lm-308-security' ) . '</strong> ' . esc_html__( 'left', 'lm-308-security' );
    }
}
