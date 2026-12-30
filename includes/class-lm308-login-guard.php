<?php
/**
 * Login guard.
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Login_Guard {

    /** @var LM308_Logger */
    private $logger;
    /** @var LM308_Alerts */
    private $alerts;
    /** @var LM308_Firewall */
    private $firewall;

    public function __construct( LM308_Logger $logger, LM308_Alerts $alerts, LM308_Firewall $firewall ) {
        $this->logger   = $logger;
        $this->alerts   = $alerts;
        $this->firewall = $firewall;

        add_filter( 'authenticate', array( $this, 'check_lockout' ), 1, 3 );
        add_action( 'wp_login_failed', array( $this, 'on_failed_login' ), 10, 2 );
        add_action( 'wp_login', array( $this, 'on_successful_login' ), 10, 2 );
        add_action( 'after_password_reset', array( $this, 'on_password_reset' ), 10, 1 );
        add_action( 'profile_update', array( $this, 'on_profile_update' ), 10, 2 );
        add_filter( 'login_errors', array( $this, 'generic_error' ) );
    }

    private function attempts_key( $ip ) {
        return 'lm308_login_attempts_' . md5( $ip );
    }

    private function get_attempts( $ip ) {
        $attempts = get_transient( $this->attempts_key( $ip ) );
        if ( ! is_array( $attempts ) ) return array();
        $window = (int) LM308_Settings::get( 'login_window_minutes', 15 ) * MINUTE_IN_SECONDS;
        $cutoff = time() - $window;
        return array_values( array_filter( $attempts, function ( $t ) use ( $cutoff ) {
            return $t >= $cutoff;
        } ) );
    }

    private function record_attempt( $ip ) {
        $attempts   = $this->get_attempts( $ip );
        $attempts[] = time();
        $window     = (int) LM308_Settings::get( 'login_window_minutes', 15 ) * MINUTE_IN_SECONDS;
        set_transient( $this->attempts_key( $ip ), $attempts, $window );
        return count( $attempts );
    }

    private function reset_attempts( $ip ) {
        delete_transient( $this->attempts_key( $ip ) );
    }

    public function check_lockout( $user, $username, $password ) {
        if ( empty( $username ) && empty( $password ) ) return $user;
        $ip = LM308_Logger::client_ip();
        if ( $this->firewall->is_blocked( $ip ) ) {
            return new WP_Error(
                'lm308_locked',
                __( '<strong>Access denied.</strong> This address is temporarily blocked due to too many failed sign-in attempts.', 'lm-308-security' )
            );
        }
        return $user;
    }

    public function on_failed_login( $username, $error = null ) {
        $ip      = LM308_Logger::client_ip();
        $count   = $this->record_attempt( $ip );
        $max     = (int) LM308_Settings::get( 'login_max_attempts', 5 );
        $lockout = (int) LM308_Settings::get( 'login_lockout_minutes', 30 );

        $this->logger->log(
            'login_failed',
            sprintf( 'Failed login for "%s" (attempt %d of %d)', $username, $count, $max ),
            LM308_Logger::SEVERITY_NOTICE,
            array( 'ip' => $ip, 'username' => $username )
        );

        if ( $count >= $max ) {
            $this->firewall->block_ip( $ip, $lockout, 'Login lockout' );
            $this->logger->log(
                'login_lockout',
                sprintf( 'IP %s locked out for %d minutes after %d attempts', $ip, $lockout, $count ),
                LM308_Logger::SEVERITY_WARNING,
                array( 'ip' => $ip, 'username' => $username )
            );
            $this->alerts->notify_lockout( $ip, $username );
            $this->reset_attempts( $ip );
        }
    }

    public function on_successful_login( $user_login, $user ) {
        $ip = LM308_Logger::client_ip();
        $this->reset_attempts( $ip );

        // Record last-login timestamp for site health checks (admin hygiene).
        if ( $user && $user->ID ) {
            update_user_meta( $user->ID, 'lm308_last_login_ts', time() );
        }

        $is_admin = $user && user_can( $user, 'manage_options' );

        $this->logger->log(
            $is_admin ? 'admin_login' : 'login_success',
            sprintf( '%s "%s" signed in', $is_admin ? 'Administrator' : 'User', $user_login ),
            LM308_Logger::SEVERITY_INFO,
            array( 'ip' => $ip, 'user_id' => $user ? $user->ID : 0, 'username' => $user_login )
        );

        if ( $is_admin ) {
            $this->alerts->notify_admin_login( $user );
        }
    }

    public function on_password_reset( $user ) {
        if ( $user && $user->ID ) {
            update_user_meta( $user->ID, 'lm308_password_reset_ts', time() );
        }
    }

    public function on_profile_update( $user_id, $old_user_data ) {
        // If the password hash changed, treat that as a password reset.
        $new_user = get_userdata( $user_id );
        if ( $new_user && $old_user_data && $new_user->user_pass !== $old_user_data->user_pass ) {
            update_user_meta( $user_id, 'lm308_password_reset_ts', time() );
        }
    }

    public function generic_error( $error ) {
        if ( empty( $error ) ) return $error;
        return __( '<strong>Sign-in failed.</strong> Please check your credentials and try again.', 'lm-308-security' );
    }
}
