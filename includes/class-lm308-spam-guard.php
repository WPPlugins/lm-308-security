<?php
/**
 * Anti-spam guard.
 *
 * Rule-based spam filter for comments (and WooCommerce signups via the
 * existing Woo Guard). Scores incoming submissions against a set of
 * heuristics; if the score exceeds a threshold, the comment is marked
 * as spam (sent to WP's spam queue, fully recoverable).
 *
 * Doesn't call any external service. No data leaves your site.
 *
 * @package LM308
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class LM308_Spam_Guard {

    const SPAM_THRESHOLD = 6;

    /** @var LM308_Logger */
    private $logger;

    /**
     * Disposable email domains. Curated, not exhaustive — focuses on
     * the highest-volume offenders. List can be extended without code
     * changes once we expose a settings UI.
     */
    private $disposable_domains = array(
        'mailinator.com', 'tempmail.com', '10minutemail.com', 'guerrillamail.com',
        'guerrillamailblock.com', 'sharklasers.com', 'yopmail.com', 'trashmail.com',
        'throwawaymail.com', 'fakeinbox.com', 'mintemail.com', 'tempinbox.com',
        'maildrop.cc', 'getairmail.com', 'getnada.com', 'mohmal.com',
        'spam4.me', 'tmail.ws', 'mt2015.com', 'mvrht.net',
        'jetable.org', 'mailcatch.com', 'incognitomail.org', 'spambox.us',
        'spamgourmet.com', 'mytrashmail.com', 'mailnesia.com', 'deadaddress.com',
        'spamfree24.org', 'fastmaze.com', 'gufum.com', 'temp-mail.org',
        'tempr.email', 'wegwerfmail.de', 'discard.email', 'emaildrop.io',
        'mailtemp.info', 'inboxbear.com', 'tempemail.net', 'fakemail.net',
        'dispostable.com', 'mailnator.com', 'mailnull.com', 'meltmail.com',
        'mailexpire.com', 'thismail.net', 'tmpeml.info', 'mvrht.com',
        'minuteinbox.com', 'mailpoof.com',
    );

    /**
     * Phrases that frequently appear in template comment spam.
     * Case-insensitive substring match.
     */
    private $spam_phrases = array(
        'nice post check my site', 'thanks for sharing visit my', 'great article visit',
        'cheap viagra', 'buy cialis', 'best casino', 'free spins',
        'payday loan', 'replica watches', 'replica handbags',
        'i love your blog please visit', 'thanks for the great', 'check out my profile',
        'i make $', 'earn $', 'work from home and earn',
    );

    /**
     * URL keywords that are common in spam links.
     */
    private $bad_url_keywords = array(
        'viagra', 'cialis', 'levitra', 'casino', 'poker', 'replica',
        'payday-loan', 'cash-advance',
    );

    public function __construct( LM308_Logger $logger ) {
        $this->logger = $logger;

        // Score every incoming comment before WP decides its approval status.
        add_filter( 'pre_comment_approved', array( $this, 'filter_comment' ), 10, 2 );

        // Honeypot field injection.
        add_action( 'comment_form_after_fields', array( $this, 'render_honeypot' ) );
        add_action( 'comment_form_logged_in_after', array( $this, 'render_honeypot' ) );
    }

    /**
     * Main entry: WP gives us the approval status it computed and the
     * comment data. We can return 'spam' to override.
     */
    public function filter_comment( $approved, $commentdata ) {
        // If WP or another plugin already marked it spam/trash, leave it.
        if ( in_array( $approved, array( 'spam', 'trash' ), true ) ) {
            return $approved;
        }

        // Logged-in users skip the filter — they passed auth.
        if ( ! empty( $commentdata['user_id'] ) ) {
            return $approved;
        }

        $score   = 0;
        $reasons = array();

        // ──────────────── Honeypot ────────────────
        // If the hidden 'lm308_url' field is filled, it's a bot. Massive score.
        // No nonce check: this is anti-spam inspection of unauthenticated form posts.
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if ( ! empty( $_POST['lm308_url'] ) ) {
            $score += 10;
            $reasons[] = 'honeypot_triggered';
        }

        // ──────────────── Email domain ────────────────
        $email = strtolower( (string) ( $commentdata['comment_author_email'] ?? '' ) );
        if ( $email && strpos( $email, '@' ) !== false ) {
            $domain = trim( substr( $email, strpos( $email, '@' ) + 1 ) );
            if ( in_array( $domain, $this->disposable_domains, true ) ) {
                $score += 5;
                $reasons[] = 'disposable_email';
            }
        }

        // ──────────────── Author URL ────────────────
        $author_url = strtolower( (string) ( $commentdata['comment_author_url'] ?? '' ) );
        if ( $author_url ) {
            foreach ( $this->bad_url_keywords as $kw ) {
                if ( strpos( $author_url, $kw ) !== false ) {
                    $score += 4;
                    $reasons[] = 'spam_url:' . $kw;
                    break;
                }
            }
        }

        // ──────────────── Content analysis ────────────────
        $content     = (string) ( $commentdata['comment_content'] ?? '' );
        $content_low = strtolower( $content );
        $len         = strlen( trim( $content ) );

        // Empty / too short.
        if ( $len < 5 ) {
            $score += 3;
            $reasons[] = 'too_short';
        }

        // URL density: more than 2 URLs is suspicious; more than 4 is almost always spam.
        $url_count = preg_match_all( '/https?:\/\//i', $content );
        if ( $url_count >= 5 ) {
            $score += 5;
            $reasons[] = 'url_count:' . $url_count;
        } elseif ( $url_count >= 3 ) {
            $score += 3;
            $reasons[] = 'url_count:' . $url_count;
        }

        // Short comment with a URL is the classic "nice post, visit my site" pattern.
        if ( $len < 60 && $url_count >= 1 ) {
            $score += 3;
            $reasons[] = 'short_with_url';
        }

        // Known spam phrases.
        foreach ( $this->spam_phrases as $phrase ) {
            if ( strpos( $content_low, $phrase ) !== false ) {
                $score += 4;
                $reasons[] = 'spam_phrase';
                break; // one is enough — don't stack
            }
        }

        // Spam URL keywords in body text.
        foreach ( $this->bad_url_keywords as $kw ) {
            if ( strpos( $content_low, $kw ) !== false ) {
                $score += 3;
                $reasons[] = 'spam_kw_body:' . $kw;
                break;
            }
        }

        // BBcode link spam (forum bots).
        if ( strpos( $content_low, '[url=' ) !== false || strpos( $content_low, '[link=' ) !== false ) {
            $score += 3;
            $reasons[] = 'bbcode_links';
        }

        // Excessive capitalization (>50% caps in long comments).
        if ( $len >= 30 ) {
            $upper = preg_match_all( '/[A-Z]/', $content );
            $alpha = preg_match_all( '/[a-zA-Z]/', $content );
            if ( $alpha > 0 && ( $upper / $alpha ) > 0.5 ) {
                $score += 2;
                $reasons[] = 'all_caps';
            }
        }

        // Cyrillic/asian char run in an English-locale blog (rough heuristic; only fires if site is English).
        $locale = get_locale();
        if ( strpos( $locale, 'en_' ) === 0 ) {
            if ( preg_match( '/[\p{Cyrillic}]{3,}/u', $content ) ) {
                $score += 2;
                $reasons[] = 'unexpected_script';
            }
        }

        // Below threshold → leave WP's decision alone.
        if ( $score < self::SPAM_THRESHOLD ) {
            return $approved;
        }

        // Mark as spam.
        //
        // Deliberately NOT included in the logged context: the author's email
        // or any excerpt of the comment body. Both are PII that would travel
        // to the (optional) cloud forwarder as part of the event context, and
        // the readme promises not to forward comment content. The admin can
        // still see the full comment in the WP Comments → Spam queue.
        $this->logger->log(
            'spam_blocked',
            sprintf( 'Comment marked as spam (score %d): %s',
                $score,
                implode( ', ', array_slice( $reasons, 0, 4 ) )
            ),
            LM308_Logger::SEVERITY_INFO,
            array(
                'ip'      => LM308_Logger::client_ip(),
                'context' => array(
                    'score'   => $score,
                    'reasons' => $reasons,
                ),
            )
        );

        return 'spam';
    }

    /**
     * Render a hidden honeypot input. Real users won't see or fill it;
     * bots that auto-fill every input will.
     */
    public function render_honeypot() {
        ?>
        <p style="position:absolute;left:-9999px;" aria-hidden="true">
            <label for="lm308_url"><?php esc_html_e( 'Website (leave blank)', 'lm-308-security' ); ?></label>
            <input type="text" name="lm308_url" id="lm308_url" tabindex="-1" autocomplete="off" />
        </p>
        <?php
    }

    /**
     * Stats for dashboard / settings page.
     */
    public function stats_24h() {
        global $wpdb;
        // Whitelisted table name — see LM308_DB::table().
        $table  = LM308_DB::table( 'logs' );
        $cutoff = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
        $out = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM $table WHERE event_type='spam_blocked' AND event_time >= %s",
            $cutoff
        ) );
        // phpcs:enable
        return $out;
    }
}
