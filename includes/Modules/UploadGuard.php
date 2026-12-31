<?php

declare(strict_types=1);

namespace HMDG\Security\Modules;

use HMDG\Security\Services\AlertService;
use HMDG\Security\Services\CronService;
use HMDG\Security\Services\LogService;
use HMDG\Security\Services\ProtectedRootPaths;

/**
 * Opt-in. Site policy is provided by an operator-controlled bootstrap, never a request.
 * This class neither moves files nor authorises an install. It can only add a refusal.
 */
final class UploadGuard
{
    private const MODULE = 'UploadGuard';
    private const LOCK = 'upload_guard_inventory';
    private const REVIEW = 'hmdg_guard_login_review';
    private const SCAN_HEALTH = 'hmdg_guard_inventory_v2';
    private const SCAN_HISTORY = 'hmdg_guard_inventory_history_v2';
    private const MAIL_FAILURE = 'hmdg_guard_mail_failure_v1';
    private const FILE_LIMIT = 2 * 1024 * 1024;
    private const PACKAGE_LIMIT = 64 * 1024 * 1024;
    private const SCAN_BYTES = 32 * 1024 * 1024;
    private const MAX_ENTRIES = 512;
    private const REFUSAL = 'This upload could not be approved. Contact your site administrator.';

    private bool $valid;
    private bool $enforce;
    private array $sent = [];
    /** @var null|array{string,string,bool} Only populated during a verified match callback. */
    private ?array $pendingNotice = null;
    private int $uploadBudget = 16 * 1024 * 1024;

    public function __construct(
        private readonly LogService $log,
        private readonly CronService $cron,
        private readonly mixed $policy,
        private readonly ?AlertService $alerts = null,
    ) {
        $this->valid = $this->validPolicy($policy);
        $this->enforce = $this->valid && ($policy['mode'] ?? 'report') === 'enforce';
    }

    public function register(): void
    {
        // Preserve earlier decisions from the signed updater and builder guards.
        add_filter('upgrader_pre_download', [$this, 'package'], PHP_INT_MAX, 4);
        add_filter('wp_handle_upload_prefilter', [$this, 'upload'], PHP_INT_MAX, 1);
        add_filter('wp_handle_sideload_prefilter', [$this, 'sideload'], PHP_INT_MAX, 1);
        add_filter('wp_upload_bits', [$this, 'bits'], PHP_INT_MAX, 1);
        add_filter('wp_handle_upload', [$this, 'afterWrite'], PHP_INT_MAX, 2);
        add_action(CronService::HOOK_DAILY_REPORT, [$this, 'inventory'], 20, 0);
        if ($this->valid && ($this->policy['alerts'] ?? false) && $this->alerts !== null) {
            add_action(AlertService::UPLOAD_RETRY_HOOK, [$this, 'retryAlerts'], 10, 0);
            add_action(CronService::HOOK_DAILY_REPORT, [$this, 'retryAlerts'], 30, 0);
        }
        if ($this->valid && ($this->policy['recent_login'] ?? false)) {
            add_action('wp_login', [$this, 'privilegedLogin'], 20, 2);
        }
        add_action('admin_notices', [$this, 'reviewNotice'], 20, 0);
    }

    private function validPolicy(mixed $policy): bool
    {
        if (!is_array($policy) || array_diff(array_keys($policy), [
            'mode', 'operators', 'packages', 'deny', 'approved_files', 'watch', 'watch_mu', 'alerts',
            'login_baseline', 'login_titles', 'recent_login',
        ]) || !in_array($policy['mode'] ?? 'report', ['report', 'enforce'], true)
            || !is_bool($policy['watch_mu'] ?? false) || !is_bool($policy['alerts'] ?? false)
            || !is_bool($policy['recent_login'] ?? false) || in_array(null, $policy, true)) {
            return false;
        }
        $baseline = $policy['login_baseline'] ?? [];
        if (!is_array($baseline) || array_diff(array_keys($baseline), ['index.php', 'wp-login.php'])) {
            return false;
        }
        foreach ($baseline as $digest) {
            if (!is_string($digest) || !preg_match('/\A[a-f0-9]{64}\z/', $digest)) {
                return false;
            }
        }
        $titles = $policy['login_titles'] ?? [];
        if (!is_array($titles) || !array_is_list($titles) || count($titles) > 8) {
            return false;
        }
        foreach ($titles as $title) {
            if (!is_string($title) || !preg_match('/\A[ -~]{3,96}\z/', $title) || trim($title) === '') {
                return false;
            }
        }
        foreach (['operators' => 32, 'packages' => 64, 'deny' => 512, 'approved_files' => 512, 'watch' => 8] as $key => $max) {
            $list = $policy[$key] ?? [];
            if (!is_array($list) || !array_is_list($list) || count($list) > $max) {
                return false;
            }
            foreach ($list as $value) {
                if ($key === 'operators') {
                    if (!is_int($value) || $value < 1) {
                        return false;
                    }
                } elseif ($key === 'watch') {
                    if (!is_string($value) || strlen($value) > 160
                        || !preg_match('~\A[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+){0,5}\z~', $value)) {
                        return false;
                    }
                } elseif (!is_string($value) || !preg_match('/\A[a-f0-9]{64}\z/', $value)) {
                    return false;
                }
            }
        }
        return ($policy['mode'] ?? 'report') !== 'enforce' || !empty($policy['deny']);
    }

    /**
     * Plugin_Upgrader::install includes dashboard overwrite and attachment retries.
     * Updates, themes, core and existing WP_Error results are outside this policy.
     */
    public function package(mixed $reply, mixed $package = null, mixed $upgrader = null, mixed $extra = []): mixed
    {
        if (!is_array($extra) || ($extra['type'] ?? null) !== 'plugin'
            || ($extra['action'] ?? null) !== 'install' || is_wp_error($reply)) {
            return $reply;
        }
        if (!$this->valid) {
            $this->event('policy', 'invalid_policy');
            return $reply;
        }
        $this->correlate();
        // Do not fetch, parse as a filesystem path, or claim to authenticate remote packages.
        if ($reply === false && is_string($package) && preg_match('~\A(?:https?|ftp)://~i', $package)) {
            $this->event('install', 'remote_install');
            return $reply;
        }

        try {
            $root = $this->uploadRoot();
            // A short-circuiting filter may replace the original package with a local path.
            $file = $reply === false ? $package : $reply;
            $digest = $root !== null && is_string($file) && $this->inside($file, $root)
                ? $this->fingerprint($file, self::PACKAGE_LIMIT) : null;
            $reason = match (true) {
                $digest === null => 'unverified_package',
                $this->denied($digest) => 'known_digest',
                !in_array($digest, $this->policy['packages'] ?? [], true) => 'unapproved_package',
                !in_array(get_current_user_id(), $this->policy['operators'] ?? [], true)
                    || !current_user_can('install_plugins') || !current_user_can('upload_plugins') => 'unapproved_operator',
                default => 'approved_package',
            };
        } catch (\Throwable) {
            $reason = 'unverified_package';
        }
        // Unknown package, actor or source is review evidence only. Core still decides.
        $refuse = $this->enforce && $reason === 'known_digest';
        $this->event('install', $reason, $refuse);
        if ($reason === 'known_digest') {
            $this->notify($digest, 'install', $refuse);
        }
        return $refuse ? new \WP_Error('hmdg_upload_guard', self::REFUSAL) : $reply;
    }

    /** Only PHP-verified incoming HTTP temporary files may be read before core moves them. */
    public function upload(mixed $file): mixed
    {
        if (!is_array($file) || !empty($file['error']) || !is_string($file['tmp_name'] ?? null)) {
            return $file;
        }
        if (!$this->valid) {
            $this->event('policy', 'invalid_policy');
            return $file;
        }
        if (empty($this->policy['deny'])) {
            return $file;
        }
        try {
            if (!is_uploaded_file($file['tmp_name'])) {
                return $file;
            }
            $digest = $this->readUpload($file['tmp_name']);
            if ($this->rejectDigest('http_upload', $digest)) {
                $file['error'] = self::REFUSAL;
            }
        } catch (\Throwable) {
            $this->event('http_upload', 'incomplete');
        }
        return $file;
    }

    /** A sideload filename may point anywhere. Only inspect a regular site-local upload. */
    public function sideload(mixed $file): mixed
    {
        if (!is_array($file) || !empty($file['error']) || !is_string($file['tmp_name'] ?? null)
            || !$this->valid || empty($this->policy['deny'])) {
            return $file;
        }
        try {
            $root = $this->uploadRoot();
            $digest = $root !== null && $this->inside($file['tmp_name'], $root)
                ? $this->readUpload($file['tmp_name']) : null;
            if ($this->rejectDigest('sideload_request', $digest)) {
                $file['error'] = self::REFUSAL;
            }
        } catch (\Throwable) {
            $this->event('sideload_request', 'incomplete');
        }
        return $file;
    }

    /** Core interprets a non-array response from wp_upload_bits as an error. */
    public function bits(mixed $upload): mixed
    {
        if (!is_array($upload) || !is_string($upload['bits'] ?? null)) {
            return $upload;
        }
        if (!$this->valid) {
            $this->event('policy', 'invalid_policy');
            return $upload;
        }
        $size = strlen($upload['bits']);
        if ($size > min($this->uploadBudget, self::FILE_LIMIT)) {
            $this->event('upload_bits', 'incomplete');
            return $upload;
        }
        $this->uploadBudget -= $size;
        if (!empty($this->policy['deny']) && $this->rejectDigest('upload_bits', hash('sha256', $upload['bits']))) {
            return self::REFUSAL;
        }
        if (!empty($this->policy['login_titles']) && is_string($upload['name'] ?? null)
            && $this->kind($upload['name']) === 'static_page') {
            $reason = LoginPageWatch::classify($upload['bits'], $this->policy['login_titles']);
            if ($reason !== 'no_match') {
                $this->event('upload_bits', $reason);
            }
        }
        return $upload;
    }

    /** Sideloads and direct writes observed here have already happened. Never undo them. */
    public function afterWrite(mixed $result, mixed $context = 'upload'): mixed
    {
        if (!is_array($result) || !empty($result['error']) || !is_string($result['file'] ?? null)) {
            return $result;
        }
        if (!$this->valid) {
            $this->event('policy', 'invalid_policy');
            return $result;
        }
        $surface = $context === 'sideload' ? 'sideload' : 'upload';
        try {
            $file = $result['file'];
            $kind = $this->kind(basename($file));
            if ($kind === null && empty($this->policy['deny'])) {
                return $result;
            }
            $root = $this->uploadRoot();
            if ($root === null || !$this->inside($file, $root)) {
                $this->event($surface, 'incomplete');
                return $result;
            }
            $digest = $this->readUpload($file);
            if ($digest === null) {
                $this->event($surface, 'incomplete');
            }
            $finding = $this->finding($digest, $kind);
            if ($finding !== null) {
                $this->event($surface, $finding);
                if ($finding === 'known_digest') {
                    $this->notify($digest, $surface, false);
                }
            }
        } catch (\Throwable) {
            $this->event($surface, 'incomplete');
        }
        return $result;
    }

    private function readUpload(string $path): ?string
    {
        return $this->fingerprint($path, self::FILE_LIMIT, $this->uploadBudget);
    }

    private function denied(string $digest): bool
    {
        return in_array($digest, $this->policy['deny'] ?? [], true);
    }

    private function rejectDigest(string $surface, ?string $digest): bool
    {
        if ($digest === null) {
            $this->event($surface, 'incomplete');
            return false;
        }
        if (!$this->denied($digest)) {
            return false;
        }
        $this->event($surface, 'known_digest', $this->enforce);
        $this->notify($digest, $surface, $this->enforce);
        return $this->enforce;
    }

    private function kind(string $name): ?string
    {
        if (preg_match('/\.(?:php[0-9]*|phtml|pht|phar|cgi|pl|shtml)(?:\.|\z)/i', $name)) {
            return 'executable';
        }
        return preg_match('/\.(?:html?|xhtml)\z/i', $name) ? 'static_page' : null;
    }

    private function finding(?string $digest, ?string $kind): ?string
    {
        if ($digest !== null && $this->denied($digest)) {
            return 'known_digest';
        }
        if ($digest !== null && in_array($digest, $this->policy['approved_files'] ?? [], true)) {
            return null;
        }
        return $kind;
    }

    /** Ten-minute marker scoped to the site and account. No usernames, authentication data or IPs. */
    public function privilegedLogin(mixed $unused, mixed $user = null): void
    {
        try {
            $id = $user->ID ?? null;
            if (is_int($id) && $id > 0 && user_can($user, 'install_plugins') && user_can($user, 'upload_plugins')
                && wp_using_ext_object_cache()) {
                wp_cache_set($this->marker($id), 'recent', 'hmdg_security', 600);
            }
        } catch (\Throwable) {
            // Login always continues unchanged.
        }
    }

    private function marker(int $id): string
    {
        return 'guard_recent_' . get_current_blog_id() . '_' . $id;
    }

    private function correlate(): void
    {
        if (!($this->policy['recent_login'] ?? false)) {
            return;
        }
        try {
            $id = get_current_user_id();
            if ($id > 0 && wp_using_ext_object_cache() && wp_cache_get($this->marker($id), 'hmdg_security') === 'recent') {
                $this->event('install', 'recent_privileged_login');
            }
        } catch (\Throwable) {
            $this->event('install', 'correlation_unavailable');
        }
    }

    /** No caller-controlled paths. Stream hashes only, never include or render these files. */
    private function loginFiles(int &$budget): bool
    {
        $complete = true;
        foreach (['index.php' => 'front_controller', 'wp-login.php' => 'login_controller'] as $name => $scope) {
            $baseline = $this->policy['login_baseline'][$name] ?? null;
            if ($baseline === null) {
                continue;
            }
            $file = rtrim(ABSPATH, '/\\') . '/' . $name;
            $digest = $this->fingerprint($file, self::FILE_LIMIT, $budget);
            if ($digest === null) {
                $complete = false;
                $this->event($scope, 'incomplete');
            } elseif ($this->denied($digest)) {
                $this->event($scope, 'known_digest');
                $this->notify($digest, $scope, false);
            } elseif (!hash_equals($baseline, $digest)) {
                $this->event($scope, 'login_drift');
            }
        }
        return $complete;
    }

    private function hasInventory(): bool
    {
        return !empty($this->policy['watch']) || !empty($this->policy['watch_mu'])
            || !empty($this->policy['login_baseline']);
    }

    /** WordPress may be unavailable during a takeover. Keep the independent monitor. */
    public function reviewNotice(): void
    {
        try {
            if (!current_user_can('manage_options')) {
                return;
            }
            if (!$this->valid) {
                echo '<div class="notice notice-error"><p>HMDG Security upload policy is invalid. Guard enforcement and mail are inactive.</p></div>';
                return;
            }
            if ($this->hasInventory()) {
                $this->inventoryNotice();
            }
            $mailFailure = get_transient(self::MAIL_FAILURE);
            if ($mailFailure === 'uncertain') {
                echo '<div class="notice notice-error"><p>HMDG Security could not confirm the outcome of an alert. Check the work inbox and protected log before resending.</p></div>';
            } elseif ($mailFailure === 'failed') {
                echo '<div class="notice notice-error"><p>HMDG Security could not submit an alert in the last 24 hours. Check the protected log, outgoing mail and independent hosting monitor.</p></div>';
            }
            if (get_transient(self::REVIEW) === 'review') {
                echo '<div class="notice notice-warning"><p>HMDG Security found a login-page indicator or a changed entry file. Review the security log and hosting records. Do not enter credentials on an unfamiliar page.</p></div>';
            }
        } catch (\Throwable) {
            // An unavailable notice store must not affect administration.
        }
    }

    /** Coverage changes invalidate an old success. Never store paths or policy values. */
    private function inventoryScope(): string
    {
        return hash('sha256', serialize([
            $this->policy['watch'] ?? [], $this->policy['watch_mu'] ?? false,
            $this->policy['login_baseline'] ?? [], $this->policy['deny'] ?? [],
            $this->policy['approved_files'] ?? [],
        ]));
    }

    private function lastComplete(mixed $history): int
    {
        $last = is_array($history) ? ($history['last'] ?? null) : null;
        return is_int($last) && $last > 0 && $last <= time() ? $last : 0;
    }

    /**
     * A request-local option cache can still hold our start after another worker
     * has recorded a newer failure. Compare the exact non-autoloaded row at write
     * time. WordPress stores option arrays using PHP serialization.
     */
    private function replaceInventory(array $expected, array $record): bool
    {
        global $wpdb;
        $updated = $wpdb->query($wpdb->prepare(
            "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND BINARY option_value = %s",
            serialize($record), self::SCAN_HISTORY, serialize($expected)
        ));
        if ($updated === false) {
            throw new \RuntimeException('Inventory status unavailable.');
        }
        wp_cache_delete(self::SCAN_HISTORY, 'options');
        return $updated === 1;
    }

    /** Retain the last completed run across cache expiry, failed attempts and missed cron. */
    private function recordInventory(string $state, ?array $expected = null, ?int $priorLast = null): ?array
    {
        try {
            $history = get_option(self::SCAN_HISTORY, []);
            // Never overwrite a different attempt, including one in the same second.
            if ($expected !== null && $history !== $expected) {
                return null;
            }
            $last = $priorLast ?? $this->lastComplete($history);
            $now = time();
            $record = [
                'state' => $state, 'at' => $now, 'scope' => $this->inventoryScope(),
                'attempt' => $expected['attempt'] ?? bin2hex(random_bytes(16)),
                'last' => $state === 'complete' ? $now : $last,
            ];
            if ($expected === null) {
                if (!update_option(self::SCAN_HISTORY, $record, false)) {
                    throw new \RuntimeException('Inventory status unavailable.');
                }
            } elseif (!$this->replaceInventory($expected, $record)) {
                // A newer attempt owns both the durable state and its heartbeat.
                return null;
            }
            // A matching heartbeat and durable record are both required.
            try {
                set_transient(self::SCAN_HEALTH, $record, 36 * HOUR_IN_SECONDS);
                $stored = get_transient(self::SCAN_HEALTH) === $record;
            } catch (\Throwable) {
                $stored = false;
            }
            if ($stored) {
                return $record;
            }
            $error = $record;
            $error['state'] = 'storage_error';
            $error['last'] = $last;
            if (!$this->replaceInventory($record, $error)) {
                return null;
            }
        } catch (\Throwable) {
            // A failed option read must not overwrite the last completed timestamp.
        }
        $this->event('inventory', 'health_unavailable');
        try {
            set_transient(self::SCAN_HEALTH, 'storage_error', 36 * HOUR_IN_SECONDS);
        } catch (\Throwable) {
            // If both stores are unavailable the log is the remaining signal.
        }
        return null;
    }

    private function inventoryNotice(): void
    {
        $last = 0;
        $message = 'Scan status could not be confirmed.';
        try {
            $history = get_option(self::SCAN_HISTORY, []);
            $last = $this->lastComplete($history);
            $heartbeat = get_transient(self::SCAN_HEALTH);
            $state = is_array($history) ? ($history['state'] ?? null) : null;
            $at = is_array($history) ? ($history['at'] ?? null) : null;
            if ($state === 'storage_error' || $heartbeat === 'storage_error') {
                $message = 'Scan status could not be saved.';
            } elseif (!is_int($at) || $at < 1 || $at > time()) {
                $message = 'No valid scan time is available.';
            } elseif (time() - $at >= 36 * HOUR_IN_SECONDS) {
                $message = 'Scan status is stale. Check for a missed daily run.';
            } elseif (($history['scope'] ?? null) !== $this->inventoryScope()) {
                $message = 'The inventory policy has changed since the last scan.';
            } elseif ($state === 'complete' && $last === $at && $heartbeat === $history) {
                return;
            } else {
                $message = match ($state) {
                    'busy' => 'The scan could not acquire its lock.',
                    'started' => 'A scan started without a recorded finish.',
                    'partial' => 'The scan was partial. Check selected folders and scan limits.',
                    'failed' => 'The latest scan failed. Check the protected log.',
                    default => $message,
                };
                if ($heartbeat !== $history) {
                    $message .= ' Scan status is missing or inconsistent.';
                }
            }
        } catch (\Throwable) {
            // Show the warning even when a storage read throws.
        }
        $stamp = $last ? gmdate('Y-m-d H:i:s', $last) . ' UTC' : 'unavailable';
        echo '<div class="notice notice-warning"><p>HMDG Security has no recent complete guard inventory. '
            . $message . ' Last complete inventory time is ' . $stamp . '.</p></div>';
    }

    /** Only selected immediate children. No recursive walk, user-controlled paths or automatic baselines. */
    public function inventory(): void
    {
        if (!wp_doing_cron() && !(defined('WP_CLI') && WP_CLI)) {
            return;
        }
        if (!$this->valid) {
            $this->event('policy', 'invalid_policy');
            return;
        }
        if (!$this->hasInventory()) {
            return;
        }
        $locked = false;
        $started = null;
        $state = 'failed';
        try {
            $locked = $this->cron->acquireLock(self::LOCK);
            if (!$locked) {
                $state = 'busy';
                $this->event('inventory', 'lock_busy');
                return;
            }
            $started = $this->recordInventory('started');
            $budget = self::SCAN_BYTES;
            $end = hrtime(true) + 2_000_000_000;
            $complete = $this->loginFiles($budget);
            $root = !empty($this->policy['watch']) ? $this->uploadRoot() : null;
            $targets = [];
            if ($this->policy['watch_mu'] ?? false) {
                $targets['mu'] = defined('WPMU_PLUGIN_DIR') ? WPMU_PLUGIN_DIR : null;
            }
            foreach ($this->policy['watch'] ?? [] as $i => $relative) {
                $targets['watch_' . $i] = $root === null ? null : $root . '/' . $relative;
            }
            foreach ($targets as $surface => $directory) {
                if (!$this->scan($surface, $directory, $budget, $end)) {
                    $complete = false;
                }
            }
            $state = $complete ? 'complete' : 'partial';
        } catch (\Throwable) {
            $this->event('inventory', 'incomplete');
        } finally {
            if (!$locked) {
                $this->recordInventory($state);
            } else {
                // Publish while still holding the lock. Another scan may start
                // immediately after unlock, even before releaseLock returns.
                $finished = $started === null ? null : $this->recordInventory($state, $started);
                try {
                    $this->cron->releaseLock(self::LOCK);
                } catch (\Throwable) {
                    if ($finished !== null) {
                        $this->recordInventory('failed', $finished, $started['last']);
                    }
                    $this->event('inventory', 'lock_release_failed');
                }
            }
        }
    }

    private function scan(string $surface, ?string $directory, int &$budget, int|float $end): bool
    {
        $counts = ['checked' => 0, 'known_digest' => 0, 'executable' => 0, 'static_page' => 0, 'skipped' => 0];
        $example = null;
        try {
            if ($directory === null || !$this->contentDirectory($directory) || hrtime(true) >= $end) {
                $this->event($surface, 'incomplete');
                return false;
            }
            $seen = 0;
            foreach (new \DirectoryIterator($directory) as $entry) {
                if ($entry->isDot()) {
                    continue;
                }
                if (++$seen > self::MAX_ENTRIES || hrtime(true) >= $end || $budget <= 0) {
                    ++$counts['skipped'];
                    break;
                }
                if ($entry->isLink()) {
                    ++$counts['skipped'];
                    continue;
                }
                if ($entry->isDir()) {
                    continue;
                }
                $kind = $this->kind($entry->getFilename());
                if ($kind === null && empty($this->policy['deny'])) {
                    continue;
                }
                $file = $entry->getPathname();
                $digest = $this->inside($file, $directory)
                    ? $this->fingerprint($file, self::FILE_LIMIT, $budget) : null;
                ++$counts[$digest === null ? 'skipped' : 'checked'];
                $reason = $this->finding($digest, $kind);
                if ($reason !== null) {
                    ++$counts[$reason];
                    if ($reason === 'known_digest') {
                        $example ??= $digest;
                    }
                }
            }
        } catch (\Throwable) {
            ++$counts['skipped'];
        }
        $reason = match (true) {
            $counts['known_digest'] > 0 => 'known_digest',
            $counts['skipped'] > 0 => 'incomplete',
            $counts['executable'] + $counts['static_page'] > 0 => 'review',
            default => 'inventory_complete',
        };
        $this->event($surface, $reason, false, $counts);
        if ($example !== null) {
            $this->notify($example, $surface, false);
        }
        return $counts['skipped'] === 0;
    }

    private function uploadRoot(): ?string
    {
        $meta = wp_get_upload_dir();
        $path = $meta['basedir'] ?? null;
        return empty($meta['error']) && is_string($path) && $this->contentDirectory($path) ? $path : null;
    }

    private function contentDirectory(string $path): bool
    {
        return defined('WP_CONTENT_DIR') && $this->inside($path, WP_CONTENT_DIR)
            && is_dir($path) && !ProtectedRootPaths::isProtected($path);
    }

    private function inside(string $file, string $root): bool
    {
        if (!$this->localPath($root) || !$this->localPath($file)) {
            return false;
        }
        $base = ProtectedRootPaths::normalise($root);
        $path = ProtectedRootPaths::normalise($file);
        return $base !== null && $path !== null && str_starts_with($path, rtrim($base, '/') . '/');
    }

    /** Reject wrappers, UNC, traversal and aliased paths before reading any bytes. */
    private function localPath(string $path): bool
    {
        if (PHP_OS_FAMILY !== 'Windows' && (str_contains($path, '\\') || !str_starts_with($path, '/'))) {
            return false;
        }
        $path = str_replace('\\', '/', $path);
        if (strlen($path) > 4096 || str_contains($path, "\0") || str_contains($path, '//')
            || !preg_match('~\A(?:[A-Za-z]:)?/[^:]+\\z~', $path)
            || preg_match('~(?:^|/)\.{1,2}(?:/|$)~', $path)) {
            return false;
        }
        clearstatcache(true, $path);
        $resolved = realpath($path);
        return $resolved !== false && !is_link($path)
            && ProtectedRootPaths::normalise($resolved) === ProtectedRootPaths::normalise($path);
    }

    private function fingerprint(string $path, int $limit, ?int &$budget = null): ?string
    {
        if (!$this->localPath($path)) {
            return null;
        }
        $before = @lstat($path);
        if (!$before || ($before['mode'] & 0170000) !== 0100000 || $before['nlink'] !== 1
            || $before['size'] < 1 || $before['size'] > min($limit, $budget ?? $limit)) {
            return null;
        }
        if ($budget !== null) {
            $budget -= $before['size'];
        }
        $stream = @fopen($path, 'rb');
        if (!$stream) {
            return null;
        }
        try {
            if (!$this->sameFile($before, fstat($stream))) {
                return null;
            }
            $hash = hash_init('sha256');
            $size = hash_update_stream($hash, $stream, $before['size'] + 1);
            if ($size !== $before['size'] || !$this->sameFile($before, fstat($stream))
                || !$this->localPath($path) || !$this->sameFile($before, @lstat($path))) {
                return null;
            }
            return hash_final($hash);
        } finally {
            fclose($stream);
        }
    }

    private function sameFile(array $before, array|false $now): bool
    {
        if (!$now) {
            return false;
        }
        foreach (['dev', 'ino', 'size', 'mtime', 'ctime', 'nlink', 'mode'] as $key) {
            if ($before[$key] !== $now[$key]) {
                return false;
            }
        }
        return true;
    }

    /** Consume a single observation, never a caller-supplied assertion of malware. */
    public function takeMailEvidence(): ?array
    {
        $notice = $this->pendingNotice;
        $this->pendingNotice = null;
        return $notice;
    }

    /** Keep alert delivery separate from the admission decision, including mail failures. */
    private function notify(string $digest, string $surface, bool $refused): void
    {
        if (!($this->policy['alerts'] ?? false) || !$this->denied($digest)) {
            return;
        }
        $this->pendingNotice = [$digest, $surface, $refused];
        try {
            $status = $this->alerts?->sendUploadMatch($this) ?? 'mail_unavailable';
        } catch (\Throwable) {
            $status = 'mail_failed';
        } finally {
            $this->pendingNotice = null;
        }
        $this->mailResult($surface, $status, $refused);
    }

    /** Scheduled callback has no recipient, hash or message parameters. */
    public function retryAlerts(): void
    {
        if (!$this->valid || empty($this->policy['alerts']) || $this->alerts === null
            || (!wp_doing_cron() && !(defined('WP_CLI') && WP_CLI))) {
            return;
        }
        foreach (['detected', 'blocked', 'attempt'] as $lane) {
            try {
                $status = $this->alerts->retryUploadMatch($lane);
            } catch (\Throwable) {
                $status = 'mail_unavailable';
            }
            if ($status !== 'mail_idle') {
                $this->mailResult('retry_' . $lane, $status, $lane === 'blocked');
            }
        }
    }

    private function mailResult(string $surface, string $status, bool $refused): void
    {
        $this->event($surface, $status, $refused);
        if (in_array($status, [
            'mail_failed', 'mail_denied', 'mail_unavailable', 'mail_queue_full', 'mail_schedule_failed', 'mail_uncertain',
        ], true)) {
            try {
                set_transient(self::MAIL_FAILURE, $status === 'mail_uncertain' ? 'uncertain' : 'failed', DAY_IN_SECONDS);
            } catch (\Throwable) {
                // The mail failure was already recorded independently of this notice.
            }
        }
    }

    /** No paths, identifiers, user input or digests go to log context. */
    private function event(string $surface, string $reason, bool $refused = false, array $counts = []): void
    {
        $key = $surface . '/' . $reason;
        if (isset($this->sent[$key])) {
            return;
        }
        $this->sent[$key] = true;
        if (in_array($reason, ['login_form', 'login_title', 'login_drift'], true)
            || ($reason === 'known_digest' && in_array($surface, ['front_controller', 'login_controller'], true))) {
            try {
                if (get_transient(self::REVIEW) === false) {
                    set_transient(self::REVIEW, 'review', DAY_IN_SECONDS);
                }
            } catch (\Throwable) {
                // The log still receives the observation.
            }
        }
        $method = match ($reason) {
            'known_digest' => 'critical',
            'approved_package', 'inventory_complete', 'mail_accepted', 'mail_limited', 'mail_deferred' => 'info',
            default => 'warning',
        };
        try {
            $this->log->$method(self::MODULE, 'Upload policy observation.', [
                'surface' => $surface, 'reason' => $reason, 'refused' => $refused,
                'mode' => $this->enforce ? 'enforce' : 'report',
            ] + $counts);
        } catch (\Throwable) {
            // A log sink failure must not reverse a denial or take the site down.
        }
    }
}
