=== LM 308 Security ===
Contributors: fifthavesupport
Tags: security, firewall, login security, malware scanner, bot defense
Requires at least: 5.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Firewall, login limits, malware scanner, bot defense, commerce fraud protection, and activity logging in one plugin.

== Description ==

LM 308 Security is a comprehensive WordPress security plugin that bundles everything you need to harden your site into a single install. No external API dependencies are required for any of the local protections — the plugin works offline, on any WordPress host, with no API keys to manage. An optional, opt-in Cloud connection is available for people who want to monitor several sites from one dashboard.

**Core protections (all free, all local):**

* **Firewall** — inspects every request for SQL injection, XSS, path traversal, and file inclusion patterns. Includes advanced CVE-bypass regex patterns for stricter inspection.
* **Login security** — brute-force protection, custom hide-login URL, failed-attempt tracking, and a full security guide covering 2FA, admin hygiene, and password policies.
* **Malware scanner** — scans PHP and JavaScript files twice daily against conservative malware signatures. Flagged files appear on the Malware page for review; the admin decides whether to delete or mark a false positive. The plugin never moves, renames, or copies files into the uploads directory.
* **Bot defense** — three-layer bot detection. Reputation lists (AI scrapers, SEO crawlers, scripted clients), behavioral scoring (request rate, path diversity, sensitive-path probing), and reverse-DNS verification of Googlebot/Bingbot/etc.
* **Spam guard** — rule-based comment spam filter with disposable email detection, honeypot field injection, and spam phrase scoring. No external API calls.
* **Commerce protection** — fraud detection for WooCommerce, Easy Digital Downloads, MemberPress, and WP Simple Pay. Checkout rate limits, price tampering blocks, IP velocity alerts, refund abuse monitoring, coupon brute-force protection.
* **Site Health** — daily checks for plugin update status, admin hygiene, login spikes, response anomalies, SSL expiry, and SEO spam injection. All checks run against local WordPress state — no third-party API calls.
* **Activity log** — timestamped record of every security event with severity levels, IP addresses, user agents, and context. Searchable and filterable.
* **File integrity monitoring** — tracks SHA-256 hashes of core WordPress files and alerts on unexpected changes.

**Developer-friendly:**

* Seven action/filter hooks for integration: `lm308_loaded`, `lm308_event_logged`, `lm308_ip_blocked`, `lm308_ip_unblocked`, `lm308_pre_log_event`, `lm308_is_blocked`, `lm308_pre_block_ip`.
* GDPR/CCPA compliant — registers exporters and erasers with WordPress's Personal Data tools.
* Multisite compatible — activate per-site or network-wide.
* Full uninstall cleanup — removes all tables, options, user meta, transients, and scheduled events on delete.

**Commerce platforms supported:**

* WooCommerce (all 9 protections)
* Easy Digital Downloads (6 protections)
* MemberPress (4 protections)
* WP Simple Pay (3 protections)

== Installation ==

1. Upload the plugin files to `/wp-content/plugins/lm-308-security/`, or install the plugin through the WordPress plugins screen directly.
2. Activate the plugin through the 'Plugins' screen in WordPress.
3. Visit **LM 308 Security** in the admin sidebar to review settings. Default settings are safe and enabled.
4. Optional: Visit **LM 308 Security → Site Health** to run initial scans and establish your file integrity baseline.

For multisite networks: network-activate from the Network Admin → Plugins screen. LM 308 Security installs its tables and defaults on every site in the network automatically.

== External Services ==

LM 308 Security uses no external services by default. All protections run locally on your server, and no data is sent to LM 308 Security or to any third party unless you explicitly enable the optional Cloud connection described below.

**Reverse-DNS lookups (local DNS resolver, Bot Defense feature)**

When Bot Defense is enabled and a visitor's User-Agent claims to be a search engine crawler (for example "Googlebot" or "bingbot"), the plugin asks the hosting server's own DNS resolver to verify that the IP address really belongs to that crawler. These queries do not go to LM 308 Security — they go to whichever DNS resolver your hosting provider has configured. No lookup is performed for ordinary visitors. Results are cached locally for 24 hours.

**Optional: LM 308 Security Cloud (opt-in only, disabled by default)**

If you enable the Cloud connection in LM 308 Security → Connect, the plugin sends data to the LM 308 Security Cloud service at https://app.wpgridsecure.com.

* What data is sent: Your site URL, plugin version, WordPress version, PHP version, counts of security events in the last 24 hours, blocked IP counts, file integrity scan stats, and the security score. Individual security events (firewall blocks, login failures, etc.) are also forwarded when the "Send events" setting is enabled. Security event payloads can contain personal data regarded as such under privacy laws such as GDPR, specifically: the IP address of the attacker/visitor that triggered the event, the User-Agent string, the requested URI, and (for authentication events) the attempted username.
* What is NOT sent: Your WordPress users' passwords, post content, page content, comments, comment author emails, email bodies, uploaded file contents, visitor cookies, payment information, customer billing emails, or raw order/payment/transaction identifiers. For commerce events where identifying the same customer across events on the central dashboard matters (repeat-refund patterns, etc.), a one-way 10-character hash of the email is sent in place of the email itself. The admin's local Activity Log still shows the real identifiers.
* How often: Hourly heartbeat for site stats. Events are forwarded in batches as they occur.
* Why: To provide a central dashboard across multiple sites you own, and to allow you to push blocking commands back from the dashboard to your sites.
* When: Only after the admin explicitly enables the connection and provides an API key. The plugin makes no outbound call before that happens.

This service is provided by LM 308 Security.
- Terms of Use: https://wpgridsecure.com/terms-of-use/
- Privacy Policy: https://wpgridsecure.com/privacy-policy/

To disable: LM 308 Security → Connect → Disconnect. The plugin's local-only protections continue to work normally after disconnecting.

== Frequently Asked Questions ==

= Does LM 308 Security require an external API or cloud service? =

No. All protections run locally. The only outbound network calls the plugin can make are: (1) reverse-DNS lookups through your server's own DNS resolver when Bot Defense is verifying search engine crawlers, and (2) heartbeats and event batches to the LM 308 Security Cloud service — only when you have explicitly enabled the Cloud connection and provided an API key. See the External Services section above for full details.

= Will it slow down my site? =

LM 308 Security is designed to be lightweight. The firewall uses compiled regex patterns, settings are cached in-process per request, and modules are conditionally instantiated — bot defense isn't loaded on admin pages, commerce adapters only load when the matching plugin is active, and so on. Most sites see no measurable impact.

= Is it compatible with caching plugins? =

Yes. LM 308 Security skips cached requests and admin-only requests where appropriate, and uses WordPress transients (which cache plugins respect) for its own state.

= What happens to a file flagged as malware? =

The file stays where it is. LM 308 Security records the finding and shows it on **LM 308 Security → Site Health** under "Malware scanner". You then choose: Delete (calls `wp_delete_file()` on the original path) or Mark as false positive (dismisses the finding so it won't be re-flagged next scan). The plugin never moves, copies, or renames the file itself, and it never writes files into your uploads directory.

= What happens if I uninstall the plugin? =

Deleting the plugin removes everything: all three custom tables (logs, blocklist, file hashes), all plugin options, all plugin user meta, all transients, and all scheduled events. Your site is left as it was before installation.

= Does it support WooCommerce / EDD / MemberPress? =

Yes, all three plus WP Simple Pay. The plugin auto-detects which commerce platforms are active and enables matching fraud protections.

= How do I report a security vulnerability? =

Please email security concerns privately rather than filing public GitHub issues or forum posts. We follow responsible disclosure practices.

= Can other plugins extend LM 308 Security? =

Yes. LM 308 Security exposes seven action/filter hooks so third-party code can integrate cleanly. See the README on our website for examples.

== Screenshots ==

1. Dashboard — at-a-glance security overview with event counts, blocked IPs, and risk score
2. Activity log — filterable, searchable event history
3. Site Health — daily checks with drill-down detail
4. Bot Defense — three-layer bot detection configuration
5. Commerce protection — fraud detection across WooCommerce, EDD, MemberPress, and WP Simple Pay
6. Login Security — hide-login configuration and security best practices

== Changelog ==

= 1.0.1 =
* Commerce events no longer forward customer billing emails or raw order/payment/transaction identifiers to the optional Cloud. A one-way hash goes in place of the email; the admin's local Activity Log still shows the real values.
* Added a defense-in-depth Cloud forwarder sanitizer that strips every known PII key from the forwarded event context before send, regardless of which module put it there.
* Fixed the malware-delete ABSPATH prefix check to require a directory separator boundary, so sibling paths sharing the WordPress root prefix can no longer be deleted.
* The client-IP resolver now defaults to REMOTE_ADDR and ignores X-Forwarded-For / CF-Connecting-IP / X-Real-IP unless the admin explicitly opts in via the new "Trust proxy header" setting. Prevents attackers on non-proxied sites from forging IPs to evade rate limits, lockouts, and behavioral scoring, or to cause blocks against other IPs.
* Fixed the Bot Defense reverse-DNS hostname verification to require a real domain boundary ("evilgooglebot.com" is no longer accepted as ending in "googlebot.com").

= 1.0.0 =
* Initial release.

== Upgrade Notice ==

= 1.0.1 =
Security fixes: strips customer PII from forwarded Cloud events, ignores spoofable proxy headers by default, tightens the malware-delete path check and rDNS domain boundary. Safe to upgrade.

= 1.0.0 =
Initial release.
