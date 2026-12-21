# HMDG Security Pro

WordPress security hardening maintained by [HMDG](https://hmdg.co.uk) for its managed sites.

- Version: `1.11.6` - see [CHANGELOG.md](CHANGELOG.md)
- WordPress: 6.4 or later
- PHP: 8.2 or later, with sodium and ZIP support for signed updates
- Plugin directory and entry point: `hmdg-security-pro/hmdg-security-pro.php`
- Licence: Proprietary; publication does not grant additional usage rights

This is the public runtime source and signed-release repository. Fleet inventories, hosting credentials and internal operational records stay in HMDG's private operations repository. No hosting or private-source access key is needed by this repository or installed sites.

## Configuration integrity

From 1.11.6, automatic refreshes retain the existing SHA-256 reference for `wp-config.php` in the WordPress root or one directory above it. A completed scan, a core update or reactivation cannot approve a change to a tracked configuration. The scanner logs differences and flags readable changed files for review. It leaves the configuration in place. Detection emails remain disabled. An existing dashboard row may describe an earlier change, so use the journal for the latest comparison.

The first baseline records the file available at that time. This does not authenticate a new or previously accepted file. Protect the baseline, compare changes against a trusted copy and hosting change record, and approve a new reference only after independent review. When updating older installations, preserve plugin activation state. An inactive copy does not run the updater or scheduled checks.

## User enumeration and compatibility

User Enumeration Protection blocks unauthorised access to core REST user collections and profiles, including search, case variants and embedded requests. Authenticated users with editorial or user-listing capabilities retain access subject to WordPress's own permissions; other signed-in users retain their own profile. Public author probes and archives redirect to the homepage before canonical author-slug redirects. Other REST namespaces, including HMDG Cookie Consent, retain their existing permission checks.

Heuristic findings are flagged for review instead of automatically moving files. Existing quarantine restore/delete controls and protected WordPress file guards remain. Previously flagged rows can retain older evidence because their existing deduplication behaviour is unchanged; logs record the latest finding.

Schedule repair and environment logging run in activation/admin/cron/CLI contexts, not ordinary visitor requests. Scans still consume hosting resources in their existing background batches. No additional service or dependency is introduced. This does not hide author information intentionally published in content, replace host cache configuration, or guarantee compatibility with every third-party plugin.

## Detection email policy

Tampering, checksum changes, suspicious uploads and other heuristic findings do not send email, including findings rated HighRisk or carrying the legacy MalwareDetected event name. Scanning, logs, dashboard findings and file protections continue.

The current scanner has no independently verified malware verdict. Consequently, all current detection emails are disabled. Confirmed-malware email reporting requires a separate evidence-verification mechanism; a severity score or caller-provided confirmation flag is insufficient. Activation cleanup confirmations and WordPress update-failure notifications remain separate operational messages.

## Release lifecycle

A version bump pushed to `main` runs PHP 8.2 syntax and behavioural checks, verifies all version declarations, and builds `hmdg-security-pro.zip`. The ZIP contains only the plugin bootstrap and PHP include files beneath the exact plugin directory. Ed25519 signing must match the public key embedded in the updater; a missing or incorrect signing key stops publication.

The workflow publishes a **prerelease** with its detached `.zip.sig` signature. Prereleases are excluded from `/releases/latest`, so publication alone does not update client sites. After a signed canary passes, an authorised operator promotes the release:

```sh
gh release edit v1.11.6 --repo hmdgai/hmdg-security-pro-public --latest --prerelease=false
```

Existing sites need a one-time signed bootstrap to install the updater. Later promoted versions use native WordPress background updates. Checks run in admin, cron and CLI contexts, with object-cache backoff; ordinary visitor requests do no updater work. No GitHub token is stored on sites. Cron availability, hosting policy, filesystem access and GitHub rate limits can delay or prevent updates.

The updater verifies the signature before inspecting the archive, then checks the fixed plugin folder and internal version against the requested release. Failed verification keeps the installed version. It does not delete the plugin directory or reactivate the plugin; native WordPress upgrade handling owns those operations. Failed-update notifications remain enabled.

## Checks

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
php tests/signed-release-updater.php
php -n tests/missing-release-primitives.php
python3 scripts/build_release.py --source . --output dist/hmdg-security-pro.zip
```

The first PHP test requires sodium and ZIP. The missing-primitives test deliberately runs without them. CI also lints every runtime, signing and test PHP file against the minimum supported PHP version.

## Signing and recovery

`HMDG_RELEASE_SIGNING_KEY` is a separate Security Pro Ed25519 seed stored only in the `release` environment, which accepts the public `main` branch. Fork and pull-request checks receive no signing key. Never commit the seed, reuse another plugin's key or replace an existing version's signed assets.

Promote only verified releases. If a promoted release needs reversing, publish the last known good code at a higher patch version, or use the private signed-bootstrap recovery procedure. Automatic updates reject version downgrades. Rotate the trust key in two stages: first deliver the replacement public key in a build signed by the existing key, then change the signing seed after the fleet has migrated.

This project is not listed on WordPress.org and is not offered with general public support. Report security concerns privately to HMDG.
