<?php
/**
 * Core orchestrator.
 *
 * Wires modules with two performance principles:
 *  1. On front-end (non-admin, non-cron, non-AJAX) requests, only the modules
 *     whose hooks could fire are loaded.
 *  2. Heavy modules (Health, Connect) require their feature flag/configuration
 *     before being instantiated.
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Core {

    private static $instance = null;

    /** @var LM308_Logger */          public $logger;
    /** @var LM308_Alerts */          public $alerts;
    /** @var LM308_Firewall|null */   public $firewall = null;
    /** @var LM308_Bot_Defense|null */ public $bot_defense = null;
    /** @var LM308_Login_Guard|null */public $login_guard = null;
    /** @var LM308_Login_Hide|null */ public $login_hide = null;
    /** @var LM308_File_Monitor|null*/public $file_monitor = null;
    /** @var LM308_Commerce|null */   public $commerce = null;
    /** @var LM308_Spam_Guard|null */ public $spam_guard = null;
    /** @var LM308_Health|null */     public $health = null;
    /** @var LM308_Connect|null */    public $connect = null;

    public static function instance() {
        if ( null === self::$instance ) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    private function __construct() {
        // ALWAYS LOADED: logger + alerts are used by every other module.
        $this->logger = new LM308_Logger();
        $this->alerts = new LM308_Alerts( $this->logger );

        $s         = LM308_Settings::all();
        $is_cron   = ( defined( 'DOING_CRON' ) && DOING_CRON );
        $is_admin  = is_admin();
        $is_cli    = ( defined( 'WP_CLI' ) && WP_CLI );

        // ─── Firewall ─────────────────────────────────────────────
        // Always instantiate — login_guard depends on it for blocklist
        // checks and other modules use it as well. But only register the
        // `init` request-inspection hook when firewall is enabled and the
        // context can actually serve a request (skip cron/CLI).
        $this->firewall = new LM308_Firewall( $this->logger, $this->alerts );
        if ( ! empty( $s['firewall_enabled'] ) && ! $is_cron && ! $is_cli ) {
            add_action( 'init', array( $this->firewall, 'inspect_request' ), 1 );
        }

        // ─── Bot Defense ──────────────────────────────────────────
        // Hooks into the same `init` cycle as firewall but runs slightly
        // later so the firewall's blocklist check happens first (cheaper).
        // Only loaded when enabled AND we're on a real request.
        if ( ! empty( $s['bot_defense_enabled'] ) && ! empty( $s['firewall_enabled'] ) && ! $is_cron && ! $is_cli && ! $is_admin ) {
            $this->bot_defense = new LM308_Bot_Defense( $this->logger, $this->alerts, $this->firewall );
            add_action( 'init', array( $this, 'run_bot_defense' ), 2 );
        }

        // ─── Login Guard ──────────────────────────────────────────
        // Always loaded — every authenticate/login call needs it.
        $this->login_guard = new LM308_Login_Guard( $this->logger, $this->alerts, $this->firewall );

        // ─── Login Hide ───────────────────────────────────────────
        // Front-end: skip entirely unless the feature is enabled (saves 4 filters).
        // Admin: always load so the Login Security settings UI can use it.
        if ( $is_admin || ( ! empty( $s['hide_login_enabled'] ) && ! empty( $s['hide_login_slug'] ) ) ) {
            $this->login_hide = new LM308_Login_Hide( $this->logger, $this->alerts );
        }

        // ─── File Monitor ─────────────────────────────────────────
        // Only needs to exist for cron + admin pages. Skip on front-end.
        if ( $is_admin || $is_cron ) {
            $this->file_monitor = new LM308_File_Monitor( $this->logger, $this->alerts );
            add_action( 'lm308_file_scan', array( $this->file_monitor, 'run_scan' ) );
        }

        // ─── Commerce ─────────────────────────────────────────────
        // Coordinator that detects active e-commerce/payment plugins
        // and instantiates the matching adapters. Skips entirely if
        // nothing is installed.
        $this->commerce = new LM308_Commerce( $this->logger, $this->alerts, $this->firewall );

        // ─── Spam Guard ──────────────────────────────────────────
        // Always loaded — comment forms appear on front-end pages.
        // The filter is cheap (only runs on comment submissions).
        if ( ! empty( $s['spam_guard_enabled'] ) ) {
            $this->spam_guard = new LM308_Spam_Guard( $this->logger );
        }

        // ─── Health ───────────────────────────────────────────────
        // Only needed on admin and cron contexts. Front-end never reads it.
        if ( $is_admin || $is_cron ) {
            $this->health = new LM308_Health( $this->logger, $this->alerts );
        }

        // ─── Connect (proxy) ──────────────────────────────────────
        // Front-end: only load if actually configured + connected.
        // Admin: always load so the "Connect" page can call verify(), queue_size(), etc.
        if ( $is_admin || ( ! empty( $s['sb_enabled'] ) && ! empty( $s['sb_api_key'] ) ) ) {
            $this->connect = new LM308_Connect( $this->logger, $this );
            // Wire event forwarding only when actually connected, so we don't
            // queue events that will never be sent.
            if ( ! empty( $s['sb_enabled'] ) && ! empty( $s['sb_api_key'] ) ) {
                $this->logger->on_log( array( $this->connect, 'enqueue_event' ) );
            }
        }

        // Daily cleanup is needed for log retention. Cron context only.
        if ( $is_cron ) {
            add_action( 'lm308_cleanup', array( $this, 'cleanup' ) );
        }

        // Admin UI — autoloader pulls in the file on first reference.
        if ( $is_admin ) {
            new LM308_Admin( $this );
        }
    }

    public function cleanup() {
        $retention_days = (int) LM308_Settings::get( 'log_retention_days', 30 );
        $this->logger->prune( $retention_days );
        if ( $this->firewall ) {
            $this->firewall->prune_blocklist();
        }
    }

    /**
     * Bot defense entry point — called from `init` priority 2 (after firewall
     * blocklist check at priority 1). Applies the same skip-checks the
     * firewall uses so logged-in admins and internal requests pass through
     * untouched.
     */
    public function run_bot_defense() {
        if ( ! $this->bot_defense ) return;

        // Skip for logged-in users (they passed auth).
        if ( is_user_logged_in() ) return;

        // Skip AJAX, REST, cron, CLI — same as firewall.
        if ( wp_doing_ajax() ) return;
        if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) return;
        if ( defined( 'DOING_CRON' ) && DOING_CRON ) return;
        if ( defined( 'WP_CLI' ) && WP_CLI ) return;

        // Skip favicon/static-ish requests that don't need scoring.
        $uri = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
        if ( preg_match( '#\.(ico|css|js|map|jpg|jpeg|png|gif|svg|webp|woff2?|ttf|eot)(\?|$)#i', $uri ) ) return;

        $this->bot_defense->inspect_request();
    }
}
