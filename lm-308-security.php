<?php
/**
 * Plugin Name:       LM 308 Security
 * Description:       Firewall, login limits, file integrity monitoring, malware scanner, bot defense, commerce fraud protection, and activity logging in one plugin. Optional cloud connection for fleet management.
 * Version:           1.0.1
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            LM 308 Security
 * Author URI:        https://wpgridsecure.com/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       lm-308-security
 * Domain Path:       /languages
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

define( 'LM308_VERSION', '1.0.1' );
define( 'LM308_FILE', __FILE__ );
define( 'LM308_DIR', plugin_dir_path( __FILE__ ) );
define( 'LM308_URL', plugin_dir_url( __FILE__ ) );

// The official LM 308 Security service URL. Self-hosted users / agencies can
// override this with a LM308_SERVICE_URL constant in wp-config.php
// to point at their own proxy deployment.
if ( ! defined( 'LM308_SERVICE_URL' ) ) {
    define( 'LM308_SERVICE_URL', 'https://app.wpgridsecure.com' );
}

// Eager-load the small modules that nearly every request touches.
require_once LM308_DIR . 'includes/class-lm308-db.php';
require_once LM308_DIR . 'includes/class-lm308-settings.php';
require_once LM308_DIR . 'includes/class-lm308-logger.php';
require_once LM308_DIR . 'includes/class-lm308-alerts.php';
require_once LM308_DIR . 'includes/class-lm308-core.php';

// Lazy-load the rest via a tiny class-map autoloader. Each class file is
// only require'd if/when something actually constructs the class. This skips
// file IO + OPcache validation for unused modules (e.g. Health on front-end,
// Admin on cron, Woo guard on non-Woo sites).
spl_autoload_register( function ( $class ) {
    static $map = array(
        'LM308_Firewall'     => 'includes/class-lm308-firewall.php',
        'LM308_Login_Guard'  => 'includes/class-lm308-login-guard.php',
        'LM308_Login_Hide'   => 'includes/class-lm308-login-hide.php',
        'LM308_File_Monitor' => 'includes/class-lm308-file-monitor.php',
        'LM308_Commerce'           => 'includes/class-lm308-commerce.php',
        'LM308_Commerce_Adapter'   => 'includes/class-lm308-commerce-adapter.php',
        'LM308_Adapter_Woo'        => 'includes/class-lm308-adapter-woo.php',
        'LM308_Adapter_EDD'        => 'includes/class-lm308-adapter-edd.php',
        'LM308_Adapter_MemberPress'=> 'includes/class-lm308-adapter-memberpress.php',
        'LM308_Adapter_SimplePay'  => 'includes/class-lm308-adapter-simplepay.php',
        'LM308_Spam_Guard'   => 'includes/class-lm308-spam-guard.php',
        'LM308_Malware_Scanner' => 'includes/class-lm308-malware-scanner.php',
        'LM308_Bot_Defense'  => 'includes/class-lm308-bot-defense.php',
        'LM308_Privacy'      => 'includes/class-lm308-privacy.php',
        'LM308_Health'       => 'includes/class-lm308-health.php',
        'LM308_Connect'      => 'includes/class-lm308-connect.php',
        'LM308_Admin'        => 'admin/class-lm308-admin.php',
    );
    if ( isset( $map[ $class ] ) ) {
        require_once LM308_DIR . $map[ $class ];
    }
} );

/**
 * Activation. Handles both single-site and multisite (network activation).
 *
 * @param bool $network_wide True when the plugin is being activated at the
 *                           network level on a multisite install.
 */
function lm308_activate( $network_wide = false ) {
    if ( is_multisite() && $network_wide ) {
        // Network activation: run per-site setup on every site in the network.
        $sites = get_sites( array( 'number' => 1000 ) );
        foreach ( $sites as $site ) {
            switch_to_blog( (int) $site->blog_id );
            lm308_activate_single_site();
            restore_current_blog();
        }
    } else {
        lm308_activate_single_site();
    }
}
register_activation_hook( __FILE__, 'lm308_activate' );

/**
 * Per-site activation: creates DB tables, seeds settings, schedules
 * recurring events. Safe to re-run.
 */
function lm308_activate_single_site() {
    LM308_DB::install();
    LM308_Settings::seed_defaults();

    if ( ! wp_next_scheduled( 'lm308_file_scan' ) ) {
        wp_schedule_event( time() + 300, 'twicedaily', 'lm308_file_scan' );
    }
    if ( ! wp_next_scheduled( 'lm308_cleanup' ) ) {
        wp_schedule_event( time() + 600, 'daily', 'lm308_cleanup' );
    }
    // Connect crons are scheduled on demand when the user connects,
    // not at activation. Skips two never-fired cron jobs on disconnected sites.
}

/**
 * When a new site is created on a multisite network and the plugin is
 * network-active, install our tables + settings on that new site.
 */
function lm308_on_new_blog( $new_site ) {
    if ( ! is_plugin_active_for_network( plugin_basename( __FILE__ ) ) ) {
        return;
    }
    $blog_id = is_object( $new_site ) ? (int) $new_site->blog_id : (int) $new_site;
    switch_to_blog( $blog_id );
    lm308_activate_single_site();
    restore_current_blog();
}
add_action( 'wp_initialize_site', 'lm308_on_new_blog', 10, 1 );

// Custom 5-minute cron interval.
add_filter( 'cron_schedules', function ( $s ) {
    if ( ! isset( $s['lm308_5min'] ) ) {
        $s['lm308_5min'] = array( 'interval' => 300, 'display' => __( 'Every 5 minutes (LM 308 Security)', 'lm-308-security' ) );
    }
    return $s;
} );

function lm308_deactivate() {
    wp_clear_scheduled_hook( 'lm308_file_scan' );
    wp_clear_scheduled_hook( 'lm308_cleanup' );
    wp_clear_scheduled_hook( 'lm308_supabase_heartbeat' );
    wp_clear_scheduled_hook( 'lm308_supabase_poll' );
    wp_clear_scheduled_hook( 'lm308_health_scan' );
}
register_deactivation_hook( __FILE__, 'lm308_deactivate' );

// Translation loading note: since WordPress 4.6 the core has loaded
// plugin translations automatically for plugins hosted on wordpress.org,
// and an explicit load_plugin_textdomain() call for such a plugin is
// discouraged by the Plugin Directory. The /languages folder and the
// Domain Path header are still shipped so WordPress can find the local
// translation files it loads on its own.

/**
 * Boot.
 */
function lm308_run() {
    // Settings seeding: cheap, idempotent, and ensures upgrades via zip
    // pick up new keys without a dedicated upgrade routine.
    if ( get_option( 'lm308_db_version' ) !== LM308_VERSION ) {
        LM308_Settings::seed_defaults();
        update_option( 'lm308_db_version', LM308_VERSION, false );
    }
    LM308_Core::instance();

    // Register GDPR / CCPA privacy exporter + eraser so site admins
    // can honor Subject Access Requests from the standard WP tool.
    LM308_Privacy::register();

    /**
     * Fires after LM 308 Security has fully initialized. Third-party plugins
     * can use this to safely call the public API.
     *
     * @since 1.0.0
     */
    do_action( 'lm308_loaded' );
}
add_action( 'plugins_loaded', 'lm308_run' );
