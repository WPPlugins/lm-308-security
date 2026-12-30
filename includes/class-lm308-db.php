<?php
/**
 * Database schema.
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_DB {

    const SCHEMA_VERSION = '1.0.0';

    public static function table( $name ) {
        global $wpdb;
        // Whitelist: we only have a fixed set of tables. Any caller asking
        // for something else is a bug and should fail fast rather than
        // returning an unrendered name.
        static $known = array( 'logs', 'blocklist', 'file_hashes' );
        if ( ! in_array( $name, $known, true ) ) {
            return $wpdb->prefix . 'lm308_invalid';
        }
        return $wpdb->prefix . 'lm308_' . $name;
    }

    public static function install() {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';

        $charset_collate = $wpdb->get_charset_collate();
        $logs        = self::table( 'logs' );
        $blocklist   = self::table( 'blocklist' );
        $file_hashes = self::table( 'file_hashes' );

        $sql_logs = "CREATE TABLE {$logs} (
            id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            event_time DATETIME NOT NULL,
            event_type VARCHAR(50) NOT NULL,
            severity TINYINT(1) NOT NULL DEFAULT 1,
            ip_address VARCHAR(45) NOT NULL DEFAULT '',
            user_id BIGINT(20) UNSIGNED NOT NULL DEFAULT 0,
            username VARCHAR(100) NOT NULL DEFAULT '',
            request_uri VARCHAR(500) NOT NULL DEFAULT '',
            user_agent VARCHAR(500) NOT NULL DEFAULT '',
            message TEXT NOT NULL,
            context LONGTEXT NULL,
            PRIMARY KEY (id),
            KEY idx_event_time (event_time),
            KEY idx_event_type (event_type),
            KEY idx_ip (ip_address),
            KEY idx_severity (severity)
        ) {$charset_collate};";

        $sql_blocklist = "CREATE TABLE {$blocklist} (
            id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            ip_address VARCHAR(45) NOT NULL,
            reason VARCHAR(255) NOT NULL DEFAULT '',
            blocked_at DATETIME NOT NULL,
            expires_at DATETIME NULL,
            permanent TINYINT(1) NOT NULL DEFAULT 0,
            hit_count INT(11) NOT NULL DEFAULT 0,
            PRIMARY KEY (id),
            UNIQUE KEY uniq_ip (ip_address),
            KEY idx_expires (expires_at)
        ) {$charset_collate};";

        $sql_hashes = "CREATE TABLE {$file_hashes} (
            id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            file_path VARCHAR(500) NOT NULL,
            file_hash CHAR(64) NOT NULL,
            file_size BIGINT(20) NOT NULL DEFAULT 0,
            last_seen DATETIME NOT NULL,
            PRIMARY KEY (id),
            UNIQUE KEY uniq_path (file_path(191)),
            KEY idx_last_seen (last_seen)
        ) {$charset_collate};";

        dbDelta( $sql_logs );
        dbDelta( $sql_blocklist );
        dbDelta( $sql_hashes );

        update_option( 'lm308_schema_version', self::SCHEMA_VERSION );
    }
}
