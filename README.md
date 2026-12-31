# HMDG Security Pro

WordPress security hardening maintained by [HMDG](https://hmdg.co.uk) for its managed sites.

- Version: `1.11.8` - see [CHANGELOG.md](CHANGELOG.md)
- WordPress: 6.4 or later
- PHP: 8.2 or later, with sodium and ZIP support for signed updates
- Plugin directory and entry point: `hmdg-security-pro/hmdg-security-pro.php`
- Licence: Proprietary; publication does not grant additional usage rights

This is the public runtime source and signed-release repository. Fleet inventories, hosting credentials and internal operational records stay in HMDG's private operations repository. No hosting or private-source access key is needed by this repository or installed sites.

## Optional upload guard

The guard is off unless an authorised operator supplies a site policy before plugin boot. An empty policy enables observation only. Leave enforcement off until a controlled staging trial has established the source and scope of each digest. Keep policy values outside public source and outside the dashboard. The operator can disable this feature by setting the policy to false through the same trusted channel.

The `HMDG_SECURITY_UPLOAD_GUARD` constant accepts an array with these optional fields.

| Field | Meaning |
| --- | --- |
| `mode` | Defaults to `report`. Only `enforce` with a nonempty `deny` list may refuse matching bytes. |
| `deny` | Up to 512 independently verified lowercase SHA-256 digests. Exact matches override asset approval. |
| `packages`, `operators` | Audit up to 64 approved package digests and 32 positive installer user IDs. These lists never grant access or override WordPress permissions. |
| `approved_files` | Up to 512 reviewed digests to suppress ordinary static-page or executable-extension warnings. |
| `watch`, `watch_mu` | Up to eight relative upload directories and an optional check of the must-use plugin directory. Only immediate children are checked. |
| `login_baseline` | Map either or both of `index.php` and `wp-login.php` to independently trusted clean SHA-256 values. The guard never modifies them. |
| `login_titles` | Up to eight short labels for title and password-form review in static HTML submitted through the WordPress bytes hook. Requires PHP DOM. |
| `recent_login` | Optional ten-minute account correlation for privileged logins and plugin installs where a persistent cache is available. It cannot identify a person. |
| `alerts` | Optional operator mail for exact confirmed matches. This is independent of the block decision. |

Only local plugin installs in the supported uploads tree are checked before unpacking. Routine updates, theme operations and remote downloads keep their existing controls. Ordinary media, names, page titles, unfamiliar packages and changed digests alone never trigger rejection. External writes, archives with changed bytes, unobserved routes and compromised administrators can bypass these checks. Keep independent host monitoring.

Checks are bounded to 64 MiB for a local package, 2 MiB per media or inventory file and 16 MiB of media checks per request. Scheduled inventories use the existing daily action, a 32 MiB budget, a two-second processing deadline and 512 entries per directory. Oversized scopes may remain partially unseen. Review partial, missing or stale inventory warnings. An invalid policy leaves existing WordPress behaviour intact and issues an administrative warning.

## Configuration integrity

From 1.11.6, automatic refreshes retain the existing SHA-256 reference for `wp-config.php` in the WordPress root or one directory above it. A completed scan, a core update or reactivation cannot approve a change to a tracked configuration. The scanner logs differences and flags readable changed files for review. It leaves the configuration in place. Configuration changes remain email-silent. An existing dashboard row may describe an earlier change, so use the journal for the latest comparison.

The first baseline records the file available at that time. This does not authenticate a new or previously accepted file. Protect the baseline, compare changes against a trusted copy and hosting change record, and approve a new reference only after independent review. When updating older installations, preserve plugin activation state. An inactive copy does not run the updater or scheduled checks.

## User enumeration and compatibility

User Enumeration Protection blocks unauthorised access to core REST user collections and profiles, including search, case variants and embedded requests. Authenticated users with editorial or user-listing capabilities retain access subject to WordPress's own permissions; other signed-in users retain their own profile. Public author probes and archives redirect to the homepage before canonical author-slug redirects. Other REST namespaces, including HMDG Cookie Consent, retain their existing permission checks.

Heuristic findings are flagged for review instead of automatically moving files. Existing quarantine restore/delete controls and protected WordPress file guards remain. Previously flagged rows can retain older evidence because their existing deduplication behaviour is unchanged; logs record the latest finding.

Schedule repair and environment logging run in activation/admin/cron/CLI contexts, not ordinary visitor requests. Scans still consume hosting resources in their existing background batches. No additional service or dependency is introduced. This does not hide author information intentionally published in content, replace host cache configuration, or guarantee compatibility with every third-party plugin.

## Detection email policy

Tampering, checksum changes, suspicious uploads and other heuristic findings do not send email, including findings rated HighRisk or carrying the legacy MalwareDetected event name. Scanning, logs, dashboard findings and file protections continue.

The optional upload guard has a separate exact-match channel. It requires an operator-maintained digest list and explicit notification opt-in. Each site tracks blocked attempts, report-only attempts and on-disk detections separately. WordPress acceptance starts a one-hour duplicate window for that digest and action. Each action allows up to two attempts per minute and one accepted submission every ten minutes.

Failed submissions wait 1, 5, 15 and 30 minutes between retries. WP-Cron timing depends on traffic and the site scheduler. The daily task also checks for pending work. Each action retains up to eight pending matches and eight temporary entries for overlapping requests. Work expires after 24 hours. The queue stores digests, fixed event categories, timestamps, counters and a hashed site and recipient identifier. It contains no uploaded content or filenames. Retries recheck the current policy and destination.

Check administrator notices and the protected log for failed sends, uncertain handoffs, full queues and scheduling failures. Verify uncertain submissions in the inbox before intervening. WordPress acceptance alone cannot confirm inbox delivery. Check the work inbox and independent monitor during canary verification.

The inventory warning shows the latest incomplete or failed attempt separately from the last completed scan time in UTC. A missing heartbeat or a scan at least 36 hours old requires attention. Keep independent hosting monitoring in place if WordPress, scheduling or storage becomes unavailable.

## Release lifecycle

A version bump pushed to `main` runs PHP 8.2 syntax and behavioural checks, verifies all version declarations, and builds `hmdg-security-pro.zip`. The ZIP contains only the plugin bootstrap and PHP include files beneath the exact plugin directory. Ed25519 signing must match the public key embedded in the updater; a missing or incorrect signing key stops publication.

The workflow publishes a **prerelease** with its detached `.zip.sig` signature. Prereleases are excluded from `/releases/latest`, so publication alone does not update client sites. A separately authorised operator may promote the unchanged assets after protected approval, signature verification and successful staging and canary checks.

Existing sites need a one-time signed bootstrap to install the updater. Later promoted versions use native WordPress background updates. Checks run in admin, cron and CLI contexts, with object-cache backoff; ordinary visitor requests do no updater work. No GitHub token is stored on sites. Cron availability, hosting policy, filesystem access and GitHub rate limits can delay or prevent updates.

The updater verifies the signature before inspecting the archive, then checks the fixed plugin folder and internal version against the requested release. Failed verification keeps the installed version. It does not delete the plugin directory or reactivate the plugin; native WordPress upgrade handling owns those operations. Failed-update notifications remain enabled.

## Checks

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
php tests/signed-release-updater.php
php -n tests/missing-release-primitives.php
php tests/upload-guard.php
python3 scripts/build_release.py --source . --output dist/hmdg-security-pro.zip
```

The first PHP test requires sodium and ZIP. The missing-primitives test deliberately runs without them. CI also lints every runtime, signing and test PHP file against the minimum supported PHP version.

## Signing and recovery

`HMDG_RELEASE_SIGNING_KEY` is a separate Security Pro Ed25519 seed stored only in the `release` environment, which accepts the public `main` branch. Fork and pull-request checks receive no signing key. Never commit the seed, reuse another plugin's key or replace an existing version's signed assets.

Promote only verified releases. If a promoted release needs reversing, publish the last known good code at a higher patch version, or use the private signed-bootstrap recovery procedure. Automatic updates reject version downgrades. Rotate the trust key in two stages: first deliver the replacement public key in a build signed by the existing key, then change the signing seed after the fleet has migrated.

This project is not listed on WordPress.org and is not offered with general public support. Report security concerns privately to HMDG.
