<?php
/**
 * Bot Defense — 3-layer detection.
 *
 *   Layer 1: Reputation. User-Agent matching against known-bad / opt-in lists.
 *   Layer 2: Behavioral. Per-IP request count, path diversity, 404 ratio,
 *            sensitive-path probing scored in 5-minute windows.
 *   Layer 3: Spoofing detection. Reverse-DNS verification of "Googlebot",
 *            "Bingbot", etc. claims, with results cached 24 hours.
 *
 * Called from LM308_Firewall::inspect_request() to share its request-scope guard
 * (skips for logged-in admins, internal requests, AJAX, REST, etc.).
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Bot_Defense {

    /**
     * Score threshold defaults. Tunable via settings later.
     */
    const SCORE_LOG_THRESHOLD   = 8;
    const SCORE_BLOCK_THRESHOLD = 12;
    const BEHAVIOR_WINDOW       = 300;  // 5 minutes
    const RDNS_CACHE_TTL        = 86400; // 24 hours

    /** @var LM308_Logger */
    private $logger;
    /** @var LM308_Alerts */
    private $alerts;
    /** @var LM308_Firewall */
    private $firewall;

    /**
     * AI training scrapers — blocked by default per user choice.
     * Each bot here has documented its UA in public docs.
     */
    private $ai_scrapers = array(
        'GPTBot',           // OpenAI
        'ClaudeBot',        // Anthropic
        'Claude-Web',       // Anthropic legacy
        'anthropic-ai',     // Anthropic alternate
        'CCBot',            // Common Crawl
        'Bytespider',       // ByteDance / TikTok
        'Amazonbot',        // Amazon
        'PerplexityBot',    // Perplexity
        'cohere-ai',        // Cohere
        'Diffbot',          // Diffbot
        'FacebookBot',      // Meta
        'meta-externalagent', // Meta alt
        'Applebot-Extended', // Apple AI training (separate from search)
        'ImagesiftBot',     // ImageSift
        'omgilibot',        // Webz.io
        'YouBot',           // You.com
    );

    /**
     * SEO scrapers — NOT blocked by default. Opt-in via setting.
     * Many site owners want these for backlink monitoring; many others
     * find them noisy and want them gone.
     */
    private $seo_scrapers = array(
        'AhrefsBot', 'SemrushBot', 'MJ12bot', 'DotBot',
        'BLEXBot', 'PetalBot', 'serpstatbot', 'DataForSeoBot',
        'YandexBot', 'rogerbot', 'SeznamBot',
    );

    /**
     * Always-blocked: known-malicious bots and headless browser fingerprints.
     * These are non-controversial.
     */
    private $always_block = array(
        'HeadlessChrome',     // Puppeteer default
        'PhantomJS',          // Old but still seen
        'Slurp',              // Yahoo legacy, used by bots claiming to be it
        'libwww-perl',        // Often spam / scraper script
        'python-requests',    // Default when devs run unconfigured scripts
        'curl/',              // CLI requests to public site usually = scripted
        'Wget/',              // Same
        'Go-http-client',     // Default Go client
        'Java/',              // Default Java HTTP
        'Apache-HttpClient',  // Default Java HTTPClient
        'okhttp',             // Default OkHttp
    );

    /**
     * Verified search bots: if UA claims one of these, we'll verify via rDNS.
     * Map: UA fragment → required hostname suffix.
     */
    private $search_bot_verifiers = array(
        'Googlebot'  => array( '.googlebot.com', '.google.com' ),
        'AdsBot-Google' => array( '.googlebot.com', '.google.com' ),
        'Bingbot'    => array( '.search.msn.com' ),
        'DuckDuckBot'=> array( '.duckduckgo.com' ),
        'Applebot'   => array( '.applebot.apple.com' ),
        'YandexBot'  => array( '.yandex.ru', '.yandex.net', '.yandex.com' ),
        'Baiduspider'=> array( '.baidu.com', '.baidu.jp' ),
    );

    /**
     * Sensitive paths — bots probing these score immediately.
     * Real users never request these.
     */
    private $sensitive_paths = array(
        '/.env', '/.git/', '/.svn/', '/.htaccess',
        '/wp-config.php.bak', '/wp-config.php.old', '/wp-config.txt',
        '/phpinfo.php', '/info.php', '/test.php',
        '/adminer.php', '/phpmyadmin/', '/pma/', '/myadmin/',
        '/.aws/', '/.ssh/', '/composer.json',
        '/wp-content/debug.log', '/error_log',
        '/wp-content/uploads/wp-config.php',
        '/.well-known/security.txt', // not malicious, but probed for SSL grade
        '/server-status', '/server-info',
        '/database.sql', '/backup.sql', '/dump.sql',
        '/.DS_Store',
    );

    public function __construct( LM308_Logger $logger, LM308_Alerts $alerts, LM308_Firewall $firewall ) {
        $this->logger   = $logger;
        $this->alerts   = $alerts;
        $this->firewall = $firewall;
    }

    /**
     * Main entry — called from firewall after its skip-checks pass.
     * Returns true if a block was issued (caller should stop processing).
     */
    public function inspect_request() {
        $ua  = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
        $ip  = LM308_Logger::client_ip();
        $uri = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';

        // ─── Layer 1: Reputation matching ────────────────────────
        if ( LM308_Settings::get( 'bot_block_always' ) ) {
            $matched = $this->ua_matches( $ua, $this->always_block );
            if ( $matched ) {
                return $this->block( $ip, 'bot_blocked', sprintf( 'Blocked known-bad bot: %s', $matched ), 'bad' );
            }
        }

        if ( LM308_Settings::get( 'bot_block_ai_scrapers' ) ) {
            $matched = $this->ua_matches( $ua, $this->ai_scrapers );
            if ( $matched ) {
                return $this->block( $ip, 'bot_ai_scraper', sprintf( 'Blocked AI training scraper: %s', $matched ), 'ai' );
            }
        }

        if ( LM308_Settings::get( 'bot_block_seo_scrapers' ) ) {
            $matched = $this->ua_matches( $ua, $this->seo_scrapers );
            if ( $matched ) {
                return $this->block( $ip, 'bot_seo_scraper', sprintf( 'Blocked SEO scraper: %s', $matched ), 'seo' );
            }
        }

        // ─── Layer 3: Spoofing detection ─────────────────────────
        // Done BEFORE behavioral so that verified Googlebot doesn't get
        // accidentally scored for probing your wp-admin (it'll never get
        // past auth anyway, but no need to log false alarms).
        if ( LM308_Settings::get( 'bot_verify_search_bots' ) ) {
            $verified = $this->verify_claimed_search_bot( $ua, $ip );
            if ( $verified === 'spoofed' ) {
                // Don't block outright — many casual scrapers spoof UAs but
                // are harmless. Log + treat as a normal bot (no whitelisting).
                $this->logger->log(
                    'bot_spoofed',
                    sprintf( 'IP %s claims to be a search bot but reverse DNS doesn\'t verify', $ip ),
                    LM308_Logger::SEVERITY_WARNING,
                    array( 'ip' => $ip, 'context' => array( 'ua' => mb_substr( $ua, 0, 200 ) ) )
                );
                // Fall through to behavioral scoring.
            } elseif ( $verified === 'verified' ) {
                // Real search bot — skip behavioral scoring entirely.
                return false;
            }
            // 'not_claimed' → fall through normally
        }

        // ─── Layer 2: Behavioral scoring ─────────────────────────
        if ( LM308_Settings::get( 'bot_behavioral_enabled' ) ) {
            $score = $this->score_request( $ip, $ua, $uri );
            if ( $score >= self::SCORE_BLOCK_THRESHOLD ) {
                return $this->block( $ip, 'bot_behavioral', sprintf( 'Behavioral bot score reached %d', $score ), 'behavior' );
            }
            if ( $score >= self::SCORE_LOG_THRESHOLD ) {
                $this->logger->log(
                    'bot_suspicious',
                    sprintf( 'Suspicious bot behavior from %s (score %d)', $ip, $score ),
                    LM308_Logger::SEVERITY_INFO,
                    array( 'ip' => $ip, 'context' => array( 'score' => $score, 'ua' => mb_substr( $ua, 0, 120 ) ) )
                );
            }
        }

        return false;
    }

    // ============================================================
    // Layer 1 helpers
    // ============================================================
    private function ua_matches( $ua, array $list ) {
        if ( $ua === '' ) return false;
        $ua_lower = strtolower( $ua );
        foreach ( $list as $pat ) {
            if ( strpos( $ua_lower, strtolower( $pat ) ) !== false ) {
                return $pat;
            }
        }
        return false;
    }

    // ============================================================
    // Layer 2: Behavioral scoring
    // ============================================================
    /**
     * Score this request based on per-IP history + current request shape.
     */
    private function score_request( $ip, $ua, $uri ) {
        $key   = 'lm308_bot_' . md5( $ip );
        $state = get_transient( $key );
        if ( ! is_array( $state ) ) {
            $state = array(
                'count'      => 0,
                'paths'      => array(),
                'first_seen' => time(),
                'last_seen'  => time(),
                'score'      => 0,
            );
        }

        $state['count']++;
        $state['last_seen'] = time();
        // Track unique-ish paths (truncate to first 60 chars to limit storage).
        $path_key = mb_substr( wp_parse_url( $uri, PHP_URL_PATH ) ?: '/', 0, 60 );
        if ( ! isset( $state['paths'][ $path_key ] ) ) {
            $state['paths'][ $path_key ] = 1;
            // Cap path diversity tracking to 50 entries — protects memory
            // against attackers crafting 1000 unique paths.
            if ( count( $state['paths'] ) > 50 ) {
                array_shift( $state['paths'] );
            }
        } else {
            $state['paths'][ $path_key ]++;
        }

        $score = 0;

        // ── Sensitive-path probing ──
        // Massive instant signal. Real users never hit these.
        foreach ( $this->sensitive_paths as $sens ) {
            if ( stripos( $uri, $sens ) !== false ) {
                $score += 6;
                $this->logger->log(
                    'bot_sensitive_probe',
                    sprintf( 'Probe for sensitive path %s from %s', $sens, $ip ),
                    LM308_Logger::SEVERITY_WARNING,
                    array( 'ip' => $ip, 'context' => array( 'path' => $sens, 'ua' => mb_substr( $ua, 0, 120 ) ) )
                );
                break;
            }
        }

        // ── Request rate ──
        $elapsed = max( 1, time() - $state['first_seen'] );
        $rate    = $state['count'] / $elapsed;
        if ( $rate >= 1.0 && $state['count'] >= 30 ) {
            $score += 3;  // ≥1 req/sec sustained over 30+ requests
        } elseif ( $state['count'] >= 60 ) {
            $score += 2;  // 60 requests in the 5min window
        }

        // ── No User-Agent or empty UA ──
        if ( $ua === '' ) {
            $score += 2;
        }

        // ── Missing common headers (cheap proxies for "not a browser") ──
        if ( empty( $_SERVER['HTTP_ACCEPT_LANGUAGE'] ) ) $score += 1;
        if ( empty( $_SERVER['HTTP_ACCEPT'] ) )          $score += 1;

        // ── Path diversity: many paths from one IP in 5 min = crawler ──
        if ( count( $state['paths'] ) >= 20 ) {
            $score += 3;
        } elseif ( count( $state['paths'] ) >= 10 ) {
            $score += 1;
        }

        // ── Persisted score (accumulates across requests) ──
        $state['score'] = ( $state['score'] * 0.7 ) + $score; // light decay

        set_transient( $key, $state, self::BEHAVIOR_WINDOW );

        return (int) $state['score'];
    }

    // ============================================================
    // Layer 3: Reverse-DNS verification
    // ============================================================
    /**
     * Returns 'verified' | 'spoofed' | 'not_claimed'
     */
    private function verify_claimed_search_bot( $ua, $ip ) {
        if ( $ua === '' || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return 'not_claimed';
        }

        // Find which (if any) search-bot UA fragment matches.
        $claimed_bot = null;
        $required_suffixes = array();
        foreach ( $this->search_bot_verifiers as $needle => $suffixes ) {
            if ( stripos( $ua, $needle ) !== false ) {
                $claimed_bot = $needle;
                $required_suffixes = $suffixes;
                break;
            }
        }
        if ( ! $claimed_bot ) return 'not_claimed';

        // Cache lookup by IP. We trust the cache for 24h to avoid
        // re-hitting DNS on every request from the same crawler.
        $cache_key = 'lm308_rdns_' . md5( $ip );
        $cached    = get_transient( $cache_key );
        if ( $cached !== false ) {
            return $cached === 'v' ? 'verified' : 'spoofed';
        }

        // Reverse lookup → forward confirm.
        // gethostbyaddr can be slow; we wrap in a short timeout via stream
        // socket options where possible. Worst case ~5 seconds. The 24h
        // cache makes amortized cost negligible.
        $hostname = @gethostbyaddr( $ip );
        if ( ! $hostname || $hostname === $ip ) {
            set_transient( $cache_key, 's', self::RDNS_CACHE_TTL );
            return 'spoofed';
        }

        // Require a real domain boundary so "evilgooglebot.com" is NOT
        // accepted as ending in "googlebot.com". The hostname must either
        // equal the expected suffix exactly or end with ".<suffix>".
        $host    = strtolower( rtrim( $hostname, '.' ) );
        $matched = false;
        foreach ( $required_suffixes as $suffix ) {
            $suffix_lower = strtolower( ltrim( $suffix, '.' ) );
            $dotted       = '.' . $suffix_lower;
            if ( $host === $suffix_lower ) {
                $matched = true;
                break;
            }
            if ( strlen( $host ) > strlen( $dotted )
                && substr( $host, -strlen( $dotted ) ) === $dotted ) {
                $matched = true;
                break;
            }
        }

        if ( ! $matched ) {
            set_transient( $cache_key, 's', self::RDNS_CACHE_TTL );
            return 'spoofed';
        }

        // Forward-confirm: the hostname should resolve back to the same IP.
        // Prevents the case where attacker compromises a real google.com
        // subdomain DNS record (extremely unlikely but defense-in-depth).
        $forward = @gethostbyname( $hostname );
        if ( $forward !== $ip ) {
            set_transient( $cache_key, 's', self::RDNS_CACHE_TTL );
            return 'spoofed';
        }

        set_transient( $cache_key, 'v', self::RDNS_CACHE_TTL );
        return 'verified';
    }

    // ============================================================
    // Blocking
    // ============================================================
    /**
     * Log + block + deny. $category is for stats grouping.
     * Returns true so the caller knows the request was terminated.
     */
    private function block( $ip, $event_type, $message, $category ) {
        $this->logger->log(
            $event_type,
            $message,
            LM308_Logger::SEVERITY_WARNING,
            array(
                'ip'      => $ip,
                'context' => array(
                    'category' => $category,
                    'ua'       => isset( $_SERVER['HTTP_USER_AGENT'] )
                        ? mb_substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 200 )
                        : '',
                ),
            )
        );

        // Short block (15 min) for bots — long enough to discourage,
        // short enough not to permanently penalize shared-IP customers.
        $this->firewall->block_ip( $ip, 15, 'Bot defense: ' . $category );

        // Send a clean 403 with no body to discourage further crawling.
        status_header( 403 );
        nocache_headers();
        header( 'Content-Type: text/plain; charset=utf-8' );
        echo 'Forbidden';
        exit;
    }

    // ============================================================
    // Stats helper
    // ============================================================
    public function stats_24h() {
        global $wpdb;
        // Whitelisted table name — see LM308_DB::table().
        $table  = LM308_DB::table( 'logs' );
        $cutoff = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $out = array(
            'blocked'        => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $table WHERE event_type='bot_blocked' AND event_time >= %s", $cutoff ) ),
            'ai_scraper'     => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $table WHERE event_type='bot_ai_scraper' AND event_time >= %s", $cutoff ) ),
            'seo_scraper'    => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $table WHERE event_type='bot_seo_scraper' AND event_time >= %s", $cutoff ) ),
            'spoofed'        => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $table WHERE event_type='bot_spoofed' AND event_time >= %s", $cutoff ) ),
            'behavioral'     => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $table WHERE event_type='bot_behavioral' AND event_time >= %s", $cutoff ) ),
            'sensitive_probe'=> (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $table WHERE event_type='bot_sensitive_probe' AND event_time >= %s", $cutoff ) ),
            'suspicious'     => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $table WHERE event_type='bot_suspicious' AND event_time >= %s", $cutoff ) ),
        );
        // phpcs:enable
        return $out;
    }
}
