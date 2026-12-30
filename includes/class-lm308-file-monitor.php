<?php
/**
 * File integrity monitor.
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_File_Monitor {

    /** @var LM308_Logger */
    private $logger;
    /** @var LM308_Alerts */
    private $alerts;

    private $watched_extensions = array( 'php', 'phtml', 'phar', 'js', 'htaccess' );
    const MAX_FILESIZE = 16777216;

    public function __construct( LM308_Logger $logger, LM308_Alerts $alerts ) {
        $this->logger = $logger;
        $this->alerts = $alerts;
    }

    private function resolve_paths() {
        $configured = LM308_Settings::get( 'file_scan_paths', array( 'wp-admin', 'wp-includes' ) );
        $paths      = array();
        foreach ( (array) $configured as $rel ) {
            $rel  = ltrim( str_replace( '..', '', (string) $rel ), '/\\' );
            $full = ABSPATH . $rel;
            if ( $rel && is_dir( $full ) ) {
                $paths[] = rtrim( $full, '/\\' );
            }
        }
        return $paths;
    }

    private function each_file( $roots ) {
        foreach ( $roots as $root ) {
            try {
                $iter = new RecursiveIteratorIterator(
                    new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ),
                    RecursiveIteratorIterator::SELF_FIRST
                );
            } catch ( Exception $e ) {
                continue;
            }
            foreach ( $iter as $file ) {
                if ( ! $file->isFile() || ! $file->isReadable() ) continue;
                if ( $file->getSize() > self::MAX_FILESIZE ) continue;
                $ext      = strtolower( $file->getExtension() );
                $basename = $file->getBasename();
                $is_watched = in_array( $ext, $this->watched_extensions, true ) || '.htaccess' === $basename;
                if ( ! $is_watched ) continue;
                yield $file;
            }
        }
    }

    private function relative_path( $absolute ) {
        $abs_root = rtrim( ABSPATH, '/\\' );
        if ( 0 === strpos( $absolute, $abs_root ) ) {
            return ltrim( substr( $absolute, strlen( $abs_root ) ), '/\\' );
        }
        return $absolute;
    }

    public function run_scan() {
        if ( ! LM308_Settings::get( 'file_monitor_enabled' ) ) return;

        global $wpdb;
        // Whitelisted table name — see LM308_DB::table().
        $table = LM308_DB::table( 'file_hashes' );
        $roots = $this->resolve_paths();
        if ( empty( $roots ) ) return;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $rows = $wpdb->get_results( "SELECT file_path, file_hash FROM {$table}" );
        $baseline = array();
        foreach ( $rows as $row ) {
            $baseline[ $row->file_path ] = $row->file_hash;
        }
        $is_first_run = empty( $baseline );

        $added    = array();
        $modified = array();
        $seen     = array();
        $abs_paths = array(); // For malware scanner
        $now      = current_time( 'mysql' );

        foreach ( $this->each_file( $roots ) as $file ) {
            $abs = $file->getPathname();
            $rel = $this->relative_path( $abs );
            $hash = @hash_file( 'sha256', $abs );
            if ( false === $hash ) continue;
            $seen[ $rel ] = true;
            $abs_paths[] = $abs;

            // File integrity scan writes are intentionally direct: this
            // cron does a full sweep and persists the current hash tree.
            // No user-facing caching layer is relevant here; wp_cache_*
            // doesn't help and would hold stale data between scans.
            // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
            if ( ! isset( $baseline[ $rel ] ) ) {
                $added[] = $rel;
                $wpdb->insert( $table, array(
                    'file_path' => $rel, 'file_hash' => $hash,
                    'file_size' => $file->getSize(), 'last_seen' => $now,
                ) );
            } elseif ( $baseline[ $rel ] !== $hash ) {
                $modified[] = $rel;
                $wpdb->update( $table,
                    array( 'file_hash' => $hash, 'file_size' => $file->getSize(), 'last_seen' => $now ),
                    array( 'file_path' => $rel )
                );
            } else {
                $wpdb->update( $table, array( 'last_seen' => $now ), array( 'file_path' => $rel ) );
            }
            // phpcs:enable
        }

        $deleted = array();
        foreach ( $baseline as $path => $_h ) {
            if ( ! isset( $seen[ $path ] ) ) {
                $deleted[] = $path;
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
                $wpdb->delete( $table, array( 'file_path' => $path ) );
            }
        }

        if ( $is_first_run ) {
            $this->logger->log(
                'file_baseline',
                sprintf( 'File-monitor baseline created (%d files indexed)', count( $added ) ),
                LM308_Logger::SEVERITY_INFO
            );
            return;
        }

        $total = count( $added ) + count( $modified ) + count( $deleted );
        if ( $total > 0 ) {
            $severity = ( count( $modified ) + count( $added ) ) > 0
                ? LM308_Logger::SEVERITY_CRITICAL
                : LM308_Logger::SEVERITY_WARNING;

            $this->logger->log(
                'file_changes',
                sprintf( 'File integrity: %d added, %d modified, %d deleted',
                    count( $added ), count( $modified ), count( $deleted ) ),
                $severity,
                array( 'context' => array(
                    'added' => $added, 'modified' => $modified, 'deleted' => $deleted,
                ) )
            );
            $this->alerts->notify_file_changes( array(
                'added' => $added, 'modified' => $modified, 'deleted' => $deleted,
            ) );
        }

        // Piggyback the malware signature scan onto the same file walk.
        // The scanner gets the list of absolute paths we already touched.
        if ( LM308_Settings::get( 'block_malware_scan' ) && ! empty( $abs_paths ) ) {
            $scanner = new LM308_Malware_Scanner( $this->logger, $this->alerts );
            $scanner->scan_paths( $abs_paths );
            // Also walk uploads/ looking for PHP files (uploads should never
            // contain executable code). Integrity monitor skips uploads.
            $scanner->scan_uploads();
        }
    }

    public function rebuild_baseline() {
        global $wpdb;
        // Whitelisted table name — see LM308_DB::table().
        $table = LM308_DB::table( 'file_hashes' );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $wpdb->query( "TRUNCATE TABLE {$table}" );
        $this->run_scan();
    }

    public function file_count() {
        global $wpdb;
        $table = LM308_DB::table( 'file_hashes' );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        return (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" );
    }

    public function last_scan() {
        global $wpdb;
        $table = LM308_DB::table( 'file_hashes' );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        return $wpdb->get_var( "SELECT MAX(last_seen) FROM {$table}" );
    }
}
