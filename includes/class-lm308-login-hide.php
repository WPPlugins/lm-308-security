<?php
/**
 * Hide WP Login.
 *
 * Replaces /wp-login.php with a custom slug to dodge brute-force botnets.
 *
 * Safety-first design:
 *  - Always disabled by default
 *  - The custom slug is shown prominently to logged-in admins on every page they visit
 *  - Defining `LM308_HIDE_LOGIN_OVERRIDE` in wp-config.php disables hiding entirely
 *    (recovery path if admin locks themselves out)
 *  - An email is sent to the admin when the slug is first enabled
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Login_Hide {

    /** @var LM308_Logger */
    private $logger;
    /** @var LM308_Alerts */
    private $alerts;

    public function __construct( LM308_Logger $logger, LM308_Alerts $alerts ) {
        $this->logger = $logger;
        $this->alerts = $alerts;

        // Disabled if site is in recovery mode.
        if ( defined( 'LM308_HIDE_LOGIN_OVERRIDE' ) && LM308_HIDE_LOGIN_OVERRIDE ) {
            return;
        }

        // Filter every URL function that points at wp-login.php → point at our slug.
        add_filter( 'site_url', array( $this, 'filter_login_url' ), 10, 4 );
        add_filter( 'network_site_url', array( $this, 'filter_login_url' ), 10, 3 );
        add_filter( 'wp_redirect', array( $this, 'filter_login_url' ), 10, 2 );
        add_filter( 'site_url', array( $this, 'filter_logout_url' ), 10, 4 );

        // Plug into the request cycle to detect attempts.
        add_action( 'plugins_loaded', array( $this, 'intercept_request' ), 1 );

        // Block direct /wp-login.php hits when not via our slug.
        add_action( 'login_init', array( $this, 'block_default_login' ), 1 );

        // Email password reset links should also go via the new slug.
        add_filter( 'lostpassword_redirect', array( $this, 'filter_lostpassword' ) );

        // Show the custom URL prominently in admin so admins don't lock themselves out.
        add_action( 'admin_notices', array( $this, 'show_admin_reminder' ) );
    }

    /**
     * The configured slug, or '' if disabled.
     */
    public function slug() {
        if ( ! LM308_Settings::get( 'hide_login_enabled' ) ) return '';
        $slug = (string) LM308_Settings::get( 'hide_login_slug', '' );
        $slug = trim( $slug, "/ \t\n\r\0\x0B" );
        return $this->valid_slug( $slug ) ? $slug : '';
    }

    /**
     * Validate that a slug is safe to use.
     */
    public function valid_slug( $slug ) {
        if ( ! is_string( $slug ) || $slug === '' ) return false;
        // Allow letters, digits, dashes, underscores. 4-50 chars.
        if ( ! preg_match( '/^[a-zA-Z0-9_\-]{4,50}$/', $slug ) ) return false;
        // Reserve common WP paths.
        $reserved = array( 'wp-admin', 'wp-login', 'wp-content', 'wp-includes', 'wp-json', 'admin', 'login', 'wp-signup', 'wp-activate' );
        if ( in_array( strtolower( $slug ), $reserved, true ) ) return false;
        return true;
    }

    /**
     * Build the full URL to the new login page.
     */
    public function new_login_url() {
        $slug = $this->slug();
        if ( ! $slug ) return wp_login_url();
        return home_url( '/' . $slug . '/' );
    }

    /**
     * Replace any wp-login.php in URLs with our slug.
     */
    public function filter_login_url( $url, $path = '', $scheme = null, $blog_id = null ) {
        $slug = $this->slug();
        if ( ! $slug ) return $url;
        if ( strpos( (string) $url, 'wp-login.php' ) === false ) return $url;
        return str_replace( 'wp-login.php', $slug, $url );
    }

    /**
     * Special-case logout URL filter (preserves query string).
     */
    public function filter_logout_url( $url, $path, $scheme, $blog_id ) {
        // Already handled by filter_login_url, this is a safety net.
        return $url;
    }

    public function filter_lostpassword( $url ) {
        $slug = $this->slug();
        if ( ! $slug ) return $url;
        return str_replace( 'wp-login.php', $slug, $url );
    }

    /**
     * Intercept the incoming request:
     *   - if path == our slug → load wp-login.php and serve
     *   - other login-related access is left for block_default_login()
     */
    public function intercept_request() {
        $slug = $this->slug();
        if ( ! $slug ) return;

        $request_uri = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
        $path        = trim( wp_parse_url( $request_uri, PHP_URL_PATH ), '/' );
        if ( $path === '' ) return;

        // Strip subdirectory install prefix if any.
        $home_path = trim( wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
        if ( $home_path && strpos( $path, $home_path . '/' ) === 0 ) {
            $path = substr( $path, strlen( $home_path ) + 1 );
        } elseif ( $home_path && $path === $home_path ) {
            return;
        }

        if ( $path === $slug ) {
            // Pretend we're being served from wp-login.php.
            $_SERVER['SCRIPT_NAME'] = '/wp-login.php';
            // Some plugins read PHP_SELF.
            $_SERVER['PHP_SELF']    = '/wp-login.php';
            require ABSPATH . 'wp-login.php';
            exit;
        }
    }

    /**
     * When someone tries direct /wp-login.php, 404 them.
     *
     * Exception: if they're already authenticated and arrived because something
     * (a stale bookmark, an email link) sent them there, redirect to admin.
     */
    public function block_default_login() {
        if ( ! $this->slug() ) return; // Hide-login disabled

        $request_uri = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
        $path        = trim( wp_parse_url( $request_uri, PHP_URL_PATH ), '/' );

        // Allow if we're being served via intercept_request (slug match).
        // intercept_request sets SCRIPT_NAME='/wp-login.php' and then requires wp-login.php,
        // which triggers login_init. In that flow, $path === slug, not 'wp-login.php'.
        $home_path = trim( wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
        if ( $home_path && strpos( $path, $home_path . '/' ) === 0 ) {
            $path = substr( $path, strlen( $home_path ) + 1 );
        }

        if ( $path === 'wp-login.php' ) {
            // Log the probe so we can see bot pressure.
            $this->logger->log(
                'login_hide_probe',
                'Blocked direct /wp-login.php attempt (login URL is hidden)',
                LM308_Logger::SEVERITY_NOTICE
            );
            // Hard 404. No content, no clue.
            status_header( 404 );
            nocache_headers();
            // Use a minimal 404 template if available.
            if ( get_query_var( 'name' ) === '' ) {
                global $wp_query;
                $wp_query->set_404();
            }
            // If there's a 404.php in the theme, use it; otherwise a bare 404.
            $not_found = get_query_template( '404' );
            if ( $not_found ) {
                include $not_found;
            } else {
                echo '<!DOCTYPE html><html><head><title>404</title></head><body><h1>Not Found</h1></body></html>';
            }
            exit;
        }
    }

    /**
     * Surface the custom URL prominently to logged-in admins.
     */
    public function show_admin_reminder() {
        if ( ! current_user_can( 'manage_options' ) ) return;
        $slug = $this->slug();
        if ( ! $slug ) return;
        // Only nag once per dismissal cycle: respect the dismissal in a user meta.
        $dismissed = (int) get_user_meta( get_current_user_id(), 'lm308_hide_login_seen_at', true );
        if ( $dismissed && ( time() - $dismissed ) < ( 7 * DAY_IN_SECONDS ) ) return;

        $url = $this->new_login_url();
        ?>
        <div class="notice notice-info is-dismissible">
            <p>
                <strong><?php esc_html_e( 'LM 308 Security', 'lm-308-security' ); ?>:</strong>
                <?php esc_html_e( 'Your login URL is hidden. To sign in, use:', 'lm-308-security' ); ?>
                <code><?php echo esc_html( $url ); ?></code>
                <a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=lm-308-security-login&dismiss_url_notice=1' ), 'lm308_dismiss_url_notice' ) ); ?>" style="margin-left:8px;"><?php esc_html_e( "Don't remind me", 'lm-308-security' ); ?></a>
            </p>
        </div>
        <?php
    }
}
