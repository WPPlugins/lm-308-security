<?php
/**
 * Email alerts.
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Alerts {

    const RATE_LIMIT_SECONDS = 900;

    /** @var LM308_Logger */
    private $logger;

    public function __construct( LM308_Logger $logger ) {
        $this->logger = $logger;
    }

    public function send( $subject, $body, $dedupe_key = '' ) {
        $to = trim( (string) LM308_Settings::get( 'alert_email', get_option( 'admin_email' ) ) );
        if ( ! is_email( $to ) ) return false;

        if ( $dedupe_key ) {
            $transient = 'lm308_alert_' . md5( $dedupe_key );
            if ( get_transient( $transient ) ) return false;
            set_transient( $transient, 1, self::RATE_LIMIT_SECONDS );
        }

        $site = wp_parse_url( home_url(), PHP_URL_HOST );
        $full_subject = '[LM 308 Security ' . $site . '] ' . $subject;

        $message  = "LM 308 Security Alert\n";
        $message .= "Site: " . home_url() . "\n";
        $message .= "Time: " . current_time( 'mysql' ) . "\n\n";
        $message .= $body . "\n\n";
        $message .= "View activity: " . admin_url( 'admin.php?page=lm-308-security-logs' ) . "\n";

        return wp_mail( $to, $full_subject, $message );
    }

    public function notify_lockout( $ip, $username ) {
        if ( ! LM308_Settings::get( 'alert_on_lockout' ) ) return;
        $body = sprintf( "An IP has been locked out after repeated failed logins.\n\nIP: %s\nLast username tried: %s",
            $ip, $username ?: '(unknown)' );
        $this->send( 'Login lockout triggered', $body, 'lockout_' . $ip );
    }

    public function notify_file_changes( array $changes ) {
        if ( ! LM308_Settings::get( 'alert_on_file_change' ) ) return;
        $lines = array();
        foreach ( $changes as $type => $files ) {
            if ( empty( $files ) ) continue;
            $lines[] = strtoupper( $type ) . ' (' . count( $files ) . ')';
            foreach ( array_slice( $files, 0, 20 ) as $f ) {
                $lines[] = '  - ' . $f;
            }
            if ( count( $files ) > 20 ) {
                $lines[] = '  ... and ' . ( count( $files ) - 20 ) . ' more';
            }
        }
        if ( ! $lines ) return;
        $body = "File integrity scan detected changes:\n\n" . implode( "\n", $lines );
        $this->send( 'File integrity changes detected', $body, 'filescan_' . gmdate( 'YmdH' ) );
    }

    public function notify_admin_login( $user ) {
        if ( ! LM308_Settings::get( 'alert_on_admin_login' ) || ! $user ) return;
        $body = sprintf( "An administrator just signed in.\n\nUser: %s\nEmail: %s\nIP: %s",
            $user->user_login, $user->user_email, LM308_Logger::client_ip() );
        $this->send( 'Administrator login', $body, 'admin_login_' . $user->ID . '_' . gmdate( 'YmdH' ) );
    }
}
