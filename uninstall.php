<?php
/**
 * LM 308 Security uninstall handler.
 *
 * Runs ONLY when the user deletes the plugin via WordPress admin
 * (Plugins → LM 308 Security → Delete), not on simple deactivation.
 * Removes every piece of data the plugin created so the site is left
 * exactly as it was before installation.
 *
 * Users who want to keep their data should back up the three
 * lm308_* tables and the lm308_settings option
 * BEFORE deleting the plugin.
 *
 * @package LM308
 */

// Safeguard: only run when invoked by WordPress's uninstall process.
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
    exit;
}

/**
 * Run the full per-site uninstall sweep.
 *
 * Wrapped in a function so every local variable is function-scoped
 * rather than a file-level global. The Plugin Directory's
 * PrefixAllGlobals sniff flags unprefixed variables defined at the
 * top level of a plugin file; scoping them to a function removes
 * the sniff entirely without the noise of prefixing every ephemeral
 * `$t` and `$tbl`.
 */
function lm308_do_uninstall() {
    global $wpdb;

    // -------- 1. Drop custom tables --------
    // Using the same naming pattern as LM308_DB::table().
    $ss_tables = array(
        $wpdb->prefix . 'lm308_logs',
        $wpdb->prefix . 'lm308_blocklist',
        $wpdb->prefix . 'lm308_file_hashes',
    );
    foreach ( $ss_tables as $ss_table ) {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $wpdb->query( "DROP TABLE IF EXISTS `{$ss_table}`" );
    }

    // -------- 2. Delete all plugin options --------
    $ss_options = array(
        'lm308_settings',
        'lm308_db_version',
        'lm308_schema_version',
        'lm308_health_cache',
        'lm308_health_baseline_home_ms',
        'lm308_malware_last_scan',
        'lm308_malware_findings',
    );
    foreach ( $ss_options as $ss_option ) {
        delete_option( $ss_option );
    }

    // -------- 3. Delete transients the plugin created --------
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
    $wpdb->query(
        "DELETE FROM {$wpdb->options}
         WHERE option_name LIKE '\\_transient\\_syntax\\_security\\_%'
            OR option_name LIKE '\\_transient\\_timeout\\_syntax\\_security\\_%'"
    );

    // -------- 4. Delete user_meta keys set by the plugin --------
    $ss_usermeta_keys = array(
        'lm308_hide_login_seen_at',
        'lm308_last_login_ts',
        'lm308_password_reset_ts',
    );
    foreach ( $ss_usermeta_keys as $ss_mk ) {
        delete_metadata( 'user', 0, $ss_mk, '', true );
    }

    // -------- 5. Unschedule cron events --------
    $ss_crons = array(
        'lm308_file_scan',
        'lm308_cleanup',
        'lm308_connect_heartbeat',
        'lm308_connect_poll',
        'lm308_supabase_heartbeat',
        'lm308_supabase_poll',
        'lm308_health_scan',
    );
    foreach ( $ss_crons as $ss_hook ) {
        $ss_timestamp = wp_next_scheduled( $ss_hook );
        while ( $ss_timestamp ) {
            wp_unschedule_event( $ss_timestamp, $ss_hook );
            $ss_timestamp = wp_next_scheduled( $ss_hook );
        }
        wp_clear_scheduled_hook( $ss_hook );
    }
}

/**
 * Multisite entry: run the per-site sweep on every site in the
 * network. Called once by the top-level uninstall dispatcher below.
 */
function lm308_do_uninstall_multisite() {
    $ss_sites = get_sites( array( 'number' => 1000 ) );
    foreach ( $ss_sites as $ss_site ) {
        switch_to_blog( (int) $ss_site->blog_id );
        lm308_do_uninstall();
        restore_current_blog();
    }
}

// Dispatch.
if ( is_multisite() ) {
    lm308_do_uninstall_multisite();
} else {
    lm308_do_uninstall();
}
