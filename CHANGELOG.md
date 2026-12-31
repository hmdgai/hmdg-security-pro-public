# Changelog

## [1.11.8] - 2026-12-30

### Added

- Add an optional upload guard for local plugin packages and supported WordPress uploads. It reports activity by default. Explicit enforcement rejects exact matches to operator-confirmed SHA-256 entries.
- Add bounded checks of selected upload folders, must-use plugins and approved login entry files. Administrators can review login-page indicators and missed or incomplete scans without moving files or changing login access.
- Allow separate, rate-limited notifications for verified digest matches. Mail failures are visible to administrators. Heuristic findings remain email-silent.

### Fixed

- Retry failed guard alerts with increasing delays. An hour of duplicate suppression starts only when WordPress accepts a message for that match. An uncertain handoff prompts administrator review.
- Show failed, interrupted, partial or overdue guard scans separately from the last successful inventory time.

## [1.11.7] - 2026-12-28

### Fixed

- Prevent PHP type errors in Elementor Pro form validation when fields contain numbers, numeric IDs or multiple selections. Empty fields remain optional.
- Check all selections against the field's URL and spam limits and check each email address separately. Malformed values and multi-valued hidden controls now return a validation error.

## [1.11.6] - 2026-12-21

### Fixed

- Preserve existing SHA-256 references for `wp-config.php` across full integrity scans, activation and core updates. A change between scan batches remains detectable on a later comparison.
- Check a configuration file stored one level above WordPress at its actual location, including older absolute baseline entries.
- Keep configuration changes visible for review during trusted updates. The scanner leaves files in place and sends no detection email.

### Operations

- Sites running versions before 1.11.0 need an external upgrade to receive the signed updater. Keep the existing activation state. Review configuration changes independently before approving a new reference hash.

## [1.11.5] - 2026-11-13

### Fixed

- Add dedicated User Enumeration Protection for actual REST user requests, including mixed-case paths, items, search and embedded dispatch. Preserve existing errors, authorised editorial and own-profile access, and core permission checks.
- Remove unauthenticated builder-parameter exceptions and the incorrectly typed authentication filter, preserving unrelated REST APIs such as HMDG Cookie Consent.
- Handle public author probes before WordPress canonical redirects can expose an author slug, with scoped no-cache responses.
- Check user-route access after ordinary precomputed/cache response filters as well as before dispatch.
- Keep schedule repair and environment diagnostics off ordinary visitor requests; preserve operational scheduling contexts.

### Changed

- Flag heuristic HighRisk findings for review instead of automatically quarantining files. Existing root/core/config protections and quarantine restore/delete operations remain in place.
- Correct the dashboard's response-policy wording. Existing flagged-row deduplication remains unchanged, so an older row can retain prior evidence while current logs record new findings.

### Scope

- The protection covers the specified account-enumeration routes and author archives, not every author identifier intentionally published in content.
- No verified-malware classifier is added; detection emails remain disabled under the 1.11.4 policy.
- Activation still applies the configured conflicting-security-plugin cleanup. Review that policy before combining protection products on a staging site.

## [1.11.4] - 2026-11-13

### Changed

- Disable email for unverified detection events, including high-risk tampering, suspicious changes, modified files, suspicious uploads and the legacy malware-labelled uploads finding. Severity and caller-supplied context cannot bypass the central email policy.
- Preserve scanning, local logs, dashboard findings and existing file protections. This patch changes detection email delivery only.

### Operator note

- The current scanner produces heuristic findings, not independently confirmed malware verdicts. All current detection events therefore remain silent by email. A separate evidence-verification mechanism is required before confirmed-malware emails can be enabled; a high score, filename, PHP extension or changed checksum is insufficient.
- Activation cleanup confirmations and WordPress update-failure notifications are separate operational messages and retain their existing behaviour.

## [1.11.3] - 2026-11-09

### Fixed

- Extend protected WordPress root/core/config paths to every plugin file-writing destination, including uploads protection files, SVG sanitisation, integrity baselines, log writes/rotation, quarantine destinations and updater temporary files.
- Refuse protected root/core/config restoration or creation through the plugin, and reject symlink or hardlink aliases that could write into a protected file.
- Resolve upload paths without implicitly creating directories before the protection checks. Ordinary plugin-data and upload operations retain their existing behaviour outside protected paths.

- Replace blocking file-lock writes with guarded atomic replacement, preserving the prior file on failure; append bounded log entries without file-lock waits.
- Add repeated host-rewrite/high-risk regressions so a stale baseline cannot move or rewrite protected WordPress files.

### Operator note

- This patch supersedes the 1.11.2 prerelease for deployment. Recover protected WordPress files through the hosting backup or a separate authorised recovery operation.
- These guards apply to this plugin's filesystem operations. They do not control other plugins, WordPress core updates, hosting changes or external file access.

## [1.11.2] - 2026-11-09

### Fixed

- Delete orphaned postmeta with a MySQL-compatible single-table `DELETE` and correlated `NOT EXISTS` query, retaining the configured 500-row batch, custom table prefixes and existing Elementor/Divi exclusions.
- Protect WordPress root files, `wp-admin`, `wp-includes`/`WPINC`, and both supported `wp-config.php` locations from quarantine or permanent removal. Logical paths, resolved aliases and legacy quarantine records receive the same protection. Findings remain visible for manual review.
- Preserve a restored protected file if cleaning its quarantine copy fails; never roll back restoration by deleting the protected file.
- Reject symlinked or escaping conflicting-plugin trees before removal. Use guarded direct WordPress filesystem removal without running third-party uninstall scripts or hooks.

### Operator note

- Conflicting-plugin database settings and translations may remain because third-party uninstall code is intentionally bypassed. This patch constrains this plugin's destructive operations; it does not establish the cause of an earlier site incident or control unrelated software.
- Added cleanup and real-filesystem regressions. The orphan query was additionally tested against disposable MySQL 8.0.35 and 8.4.0 databases, with 55 checks passing on each.

## [1.11.1] - 2026-11-09

### Fixed

- Register the file-integrity update monitor in cron and CLI before their early returns.
- Recognise WordPress single-plugin completion metadata as well as bulk upgrades, preserving the scoped baseline and expected-update marker after legitimate background updates.

### Operator note

- This patch supersedes the initial 1.11.0 prerelease. Keep 1.11.0 unpromoted; use 1.11.1 for the migration canary and one-time bootstrap.

## [1.11.0] - 2026-11-09

### Added

- Public signed releases following HMDG's existing prerelease, canary and manual-promotion workflow.
- A native WordPress updater scoped to HMDG Security Pro, with no updater network, database or cookie work on ordinary visitor requests.
- Independent Ed25519 signing and fail-closed verification of the exact release bytes, plugin folder and declared version.
- Reproducible runtime-only packaging, version checks and behavioural regression tests.

### Changed

- Promoted newer releases can install through WordPress background updates once an existing site has received the one-time updater bootstrap.
- A dedicated Update URI prevents WordPress.org slug matching. Native installer rollback and activation handling are preserved, and failed-update emails remain enabled.

### Requirements

- WordPress 6.4+, PHP 8.2+, sodium and ZIP support. Prereleases do not install automatically; hosting restrictions, cron and API availability still apply.
