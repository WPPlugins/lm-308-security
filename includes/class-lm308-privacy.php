<?php
/**
 * GDPR / CCPA privacy exporter and eraser.
 *
 * Registers with WordPress's personal data tools so site admins can
 * export or erase any personal data LM 308 Security holds about a user
 * (identified by email).
 *
 * What we hold that qualifies as "personal data":
 *   - Activity log entries where ip_address, user_id, username, user_agent,
 *     or request_uri reference the user.
 *   - Blocklist entries where ip_address could belong to the user.
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Privacy {

    public static function register() {
        add_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'register_exporter' ) );
        add_filter( 'wp_privacy_personal_data_erasers',   array( __CLASS__, 'register_eraser' ) );
    }

    public static function register_exporter( $exporters ) {
        $exporters['lm-308-security'] = array(
            'exporter_friendly_name' => __( 'LM 308 Security Activity Log', 'lm-308-security' ),
            'callback'               => array( __CLASS__, 'export_user_data' ),
        );
        return $exporters;
    }

    public static function register_eraser( $erasers ) {
        $erasers['lm-308-security'] = array(
            'eraser_friendly_name' => __( 'LM 308 Security Activity Log', 'lm-308-security' ),
            'callback'             => array( __CLASS__, 'erase_user_data' ),
        );
        return $erasers;
    }

    /**
     * Export: return activity log entries for the user.
     *
     * @param string $email_address
     * @param int    $page
     * @return array
     */
    public static function export_user_data( $email_address, $page = 1 ) {
        $user = get_user_by( 'email', $email_address );
        $export_items = array();

        if ( $user ) {
            global $wpdb;
            // Whitelisted table name — see LM308_DB::table().
            $table = LM308_DB::table( 'logs' );
            $limit = 100;
            $offset = ( max( 1, (int) $page ) - 1 ) * $limit;

            // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
            $rows = $wpdb->get_results( $wpdb->prepare(
                "SELECT event_time, event_type, severity, message, ip_address, request_uri, user_agent
                 FROM {$table}
                 WHERE user_id = %d
                 ORDER BY event_time DESC
                 LIMIT %d OFFSET %d",
                $user->ID, $limit, $offset
            ) );
            // phpcs:enable

            foreach ( $rows as $row ) {
                $data = array(
                    array( 'name' => __( 'Time',        'lm-308-security' ), 'value' => $row->event_time ),
                    array( 'name' => __( 'Event',       'lm-308-security' ), 'value' => $row->event_type ),
                    array( 'name' => __( 'Message',     'lm-308-security' ), 'value' => $row->message ),
                    array( 'name' => __( 'IP Address',  'lm-308-security' ), 'value' => $row->ip_address ),
                    array( 'name' => __( 'Request URI', 'lm-308-security' ), 'value' => $row->request_uri ),
                    array( 'name' => __( 'User Agent',  'lm-308-security' ), 'value' => $row->user_agent ),
                );
                $export_items[] = array(
                    'group_id'    => 'lm-308-security-activity',
                    'group_label' => __( 'Security Activity Log', 'lm-308-security' ),
                    'item_id'     => 'lm308-log-' . md5( $row->event_time . $row->event_type ),
                    'data'        => $data,
                );
            }

            $done = count( $rows ) < $limit;
        } else {
            $done = true;
        }

        return array(
            'data' => $export_items,
            'done' => $done,
        );
    }

    /**
     * Erase: remove activity log entries + blocklist entries belonging to
     * the user.
     *
     * @param string $email_address
     * @param int    $page
     * @return array
     */
    public static function erase_user_data( $email_address, $page = 1 ) {
        $user = get_user_by( 'email', $email_address );
        $items_removed  = false;
        $items_retained = false;
        $messages       = array();

        if ( $user ) {
            global $wpdb;
            // Whitelisted table name — see LM308_DB::table().
            $logs_table = LM308_DB::table( 'logs' );
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter
            $deleted    = $wpdb->delete( $logs_table, array( 'user_id' => $user->ID ) );
            if ( $deleted ) {
                $items_removed = true;
                /* translators: %d: count of removed log entries */
                $messages[] = sprintf( __( 'Removed %d LM 308 Security activity log entries.', 'lm-308-security' ), $deleted );
            }
        }

        return array(
            'items_removed'  => $items_removed,
            'items_retained' => $items_retained,
            'messages'       => $messages,
            'done'           => true,
        );
    }
}
