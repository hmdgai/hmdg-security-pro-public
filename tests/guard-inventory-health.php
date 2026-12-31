<?php

declare(strict_types=1);

// Standalone, synthetic health-status regression. No WordPress boot, writes, mail or remote calls.
namespace HMDG\Security\Services {
    final class CronService
    {
        public bool $busy = false;
        public bool $throwOnAcquire = false;
        public bool $throwOnRelease = false;
        public int $releases = 0;
        public ?\Closure $afterUnlock = null;

        public function acquireLock(string $name): bool
        {
            if ($this->throwOnAcquire) {
                throw new \RuntimeException('synthetic lock failure');
            }
            return !$this->busy;
        }

        public function releaseLock(string $name): void
        {
            ++$this->releases;
            $after = $this->afterUnlock;
            $this->afterUnlock = null;
            if ($after !== null) {
                $after();
            }
            if ($this->throwOnRelease) {
                throw new \RuntimeException('synthetic unlock failure');
            }
        }
    }

    final class LogService
    {
        public array $events = [];

        public function __call(string $name, array $args): void
        {
            $this->events[] = $args[2]['reason'];
        }
    }

    final class ProtectedRootPaths
    {
        public static function normalise(string $path): string
        {
            return str_replace('\\', '/', $path);
        }

        public static function isProtected(string $path): bool
        {
            return false;
        }
    }
}

namespace HMDG\Security\Modules {
    function time(): int
    {
        return $GLOBALS['clock'];
    }
}

namespace {
    use HMDG\Security\Modules\UploadGuard;
    use HMDG\Security\Services\CronService;
    use HMDG\Security\Services\LogService;

    if (PHP_SAPI !== 'cli' || defined('ABSPATH')) {
        exit(1);
    }
    require_once __DIR__ . '/../includes/Modules/UploadGuard.php';
    const HOUR_IN_SECONDS = 3600;
    const HEALTH = 'hmdg_guard_inventory_v2';
    const HISTORY = 'hmdg_guard_inventory_history_v2';
    define('WP_CONTENT_DIR', dirname(__DIR__));
    // Hash existing CLI tests as review-only PHP fixtures. Never create a fixture tree.
    define('WPMU_PLUGIN_DIR', __DIR__);
    $clock = 1800000000;
    $options = $transients = [];
    $cachedHistory = null;
    $wpdb = new class {
        public string $options = 'wp_options';
        public ?Closure $beforeCompare = null;
        private ?array $args = null;

        public function prepare(string $sql, mixed ...$args): string
        {
            if ($sql !== 'UPDATE wp_options SET option_value = %s WHERE option_name = %s AND BINARY option_value = %s'
                || count($args) !== 3 || $args[1] !== HISTORY) {
                throw new RuntimeException('Unexpected synthetic inventory statement');
            }
            $this->args = $args;
            return $sql;
        }

        public function query(string $sql): int|false
        {
            [$encoded, $key, $expected] = $this->args;
            $this->args = null;
            $race = $this->beforeCompare;
            $this->beforeCompare = null;
            if ($race !== null) {
                $race();
            }
            if ($GLOBALS['fault'] === 'sql') {
                return false;
            }
            if (serialize($GLOBALS['options'][$key] ?? null) !== $expected) {
                return 0;
            }
            $record = unserialize($encoded, ['allowed_classes' => false]);
            if (!is_array($record)) {
                throw new RuntimeException('Invalid synthetic inventory array');
            }
            $GLOBALS['options'][$key] = $record;
            return 1;
        }
    };
    $admin = $inCron = true;
    $fault = '';
    $checked = 0;
    $log = new LogService();
    $lock = new CronService();
    $guard = new UploadGuard($log, $lock, ['watch_mu' => true]);
    $other = new UploadGuard($log, $lock, ['watch' => ['synthetic']]);

    function wp_doing_cron(): bool { return $GLOBALS['inCron']; }
    function current_user_can(string $cap): bool { return $GLOBALS['admin']; }
    function wp_get_upload_dir(): array
    {
        if ($GLOBALS['fault'] === 'scan') {
            throw new RuntimeException('synthetic failure');
        }
        return ['error' => 'missing synthetic directory'];
    }

    function get_option(string $name, mixed $default = false): mixed
    {
        if ($GLOBALS['fault'] === 'read') {
            throw new RuntimeException('synthetic store failure');
        }
        if ($name === HISTORY && $GLOBALS['cachedHistory'] !== null) {
            return $GLOBALS['cachedHistory'];
        }
        return $GLOBALS['options'][$name] ?? $default;
    }

    function wp_cache_delete(string $key, string $group): bool
    {
        if ($key !== HISTORY || $group !== 'options') {
            throw new RuntimeException('Unexpected option cache invalidation');
        }
        $GLOBALS['cachedHistory'] = null;
        return true;
    }

    function update_option(string $name, mixed $value, bool $autoload): bool
    {
        if ($autoload || $name !== HISTORY || $GLOBALS['fault'] === 'option') {
            return false;
        }
        $GLOBALS['options'][$name] = $value;
        return true;
    }

    function get_transient(string $name): mixed
    {
        [$value, $expiry] = $GLOBALS['transients'][$name] ?? [false, 0];
        return $expiry > $GLOBALS['clock'] ? $value : false;
    }

    function set_transient(string $name, mixed $value, int $ttl): bool
    {
        if ($GLOBALS['fault'] === 'cache'
            || ($GLOBALS['fault'] === 'complete_cache' && ($value['state'] ?? '') === 'complete')) {
            return false;
        }
        if ($GLOBALS['fault'] === 'cache_throw') {
            throw new RuntimeException('synthetic cache failure');
        }
        $GLOBALS['transients'][$name] = [$value, $GLOBALS['clock'] + $ttl];
        return true;
    }

    function notice(UploadGuard $guard): string
    {
        ob_start();
        $guard->reviewNotice();
        return (string) ob_get_clean();
    }

    function check(bool $ok, string $label): void
    {
        if (!$ok) {
            throw new RuntimeException('FAIL ' . $label);
        }
        ++$GLOBALS['checked'];
    }

    check(str_contains(notice($guard), 'No valid scan time'), 'missing record');
    $inCron = false;
    $guard->inventory();
    check(!$options && !$transients, 'frontend ignored');
    $inCron = true;
    $guard->inventory();
    check(notice($guard) === '' && $options[HISTORY]['last'] === $clock, 'complete inventory');
    check(str_contains(notice($other), 'policy has changed'), 'new coverage requires a fresh scan');
    $success = $clock;
    $stamp = gmdate('Y-m-d H:i:s', $success) . ' UTC';
    $clock += HOUR_IN_SECONDS;
    $lock->busy = true;
    $guard->inventory();
    check(str_contains(notice($guard), 'acquire its lock') && $lock->releases === 1, 'lock busy');
    check(str_contains(notice($guard), $stamp), 'busy retains prior timestamp');
    $lock->busy = false;
    $lock->throwOnAcquire = true;
    $guard->inventory();
    check(str_contains(notice($guard), 'latest scan failed') && $lock->releases === 1, 'lock exception');
    $lock->throwOnAcquire = false;
    $lock->throwOnRelease = true;
    $guard->inventory();
    check(str_contains(notice($guard), 'latest scan failed') && str_contains(notice($guard), $stamp),
          'unlock failure cannot refresh health');
    $lock->throwOnRelease = false;
    $other->inventory();
    check(str_contains(notice($other), 'partial') && str_contains(notice($other), $stamp), 'partial scan');
    $fault = 'scan';
    $other->inventory();
    check(str_contains(notice($other), 'latest scan failed') && str_contains(notice($other), $stamp),
          'scan exception retains prior success');
    $fault = '';
    $admin = false;
    check(notice($other) === '', 'non-admin cannot see history');
    $admin = true;
    $guard->inventory();
    check(notice($guard) === '' && $options[HISTORY]['last'] === $clock, 'recovered');
    $stamp = gmdate('Y-m-d H:i:s', $clock) . ' UTC';
    $clock += 36 * HOUR_IN_SECONDS;
    check(get_transient(HEALTH) === false && str_contains(notice($guard), 'stale')
          && str_contains(notice($guard), $stamp), 'missed cron with historical success');
    foreach (['option', 'cache', 'cache_throw', 'read', 'sql', 'complete_cache'] as $mode) {
        $guard->inventory();
        check(notice($guard) === '', 'fresh before store failure');
        $prior = $clock++;
        $fault = $mode;
        $guard->inventory();
        check(notice($guard) !== '', 'visible despite store failure');
        $fault = '';
        check(str_contains(notice($guard), 'could not be saved')
              && $options[HISTORY]['last'] === $prior, 'no false success after store failure');
    }
    check(in_array('health_unavailable', $log->events, true), 'durability failure logged');
    // A worker reads its cached start. A second worker records a failed scan
    // in the same second, immediately before the first worker's SQL update.
    $guard->inventory();
    $prior = $clock++;
    $wpdb->beforeCompare = static function () use ($guard, $lock, &$cachedHistory, &$options): void {
        $stale = $options[HISTORY];
        $lock->throwOnAcquire = true;
        $guard->inventory();
        $lock->throwOnAcquire = false;
        $cachedHistory = $stale;
    };
    $guard->inventory();
    check($cachedHistory === null && $options[HISTORY]['state'] === 'failed'
          && $options[HISTORY]['last'] === $prior, 'stale completion loses the atomic update');
    check(get_transient(HEALTH) === $options[HISTORY] && str_contains(notice($guard), 'latest scan failed'),
          'loser cannot publish its heartbeat');
    unset($transients[HEALTH]);
    check(str_contains(notice($guard), 'latest scan failed') && str_contains(notice($guard), 'missing or inconsistent'),
          'failure remains explicit after heartbeat loss');
    // A second worker can finish after the first releases its lock but before
    // releaseLock returns. The first worker must never overwrite that outcome.
    $previous = $clock;
    $lock->afterUnlock = static function () use ($guard, $lock, &$clock): void {
        ++$clock;
        $lock->throwOnAcquire = true;
        $guard->inventory();
        $lock->throwOnAcquire = false;
    };
    $guard->inventory();
    check(str_contains(notice($guard), 'latest scan failed') && $options[HISTORY]['last'] === $previous,
          'newer attempt failure remains visible');
    // Both runs in the same second. Release error handling belongs to its own attempt.
    $lock->afterUnlock = static function () use ($guard): void {
        $guard->inventory();
        throw new RuntimeException('synthetic late release error');
    };
    $guard->inventory();
    check(notice($guard) === '' && $options[HISTORY]['last'] === $clock,
          'late release exception cannot invalidate a newer success');
    $guard->inventory();
    $options[HISTORY]['state'] = 'started';
    $transients[HEALTH][0] = $options[HISTORY];
    check(str_contains(notice($guard), 'without a recorded finish'), 'interrupted scan');
    $guard->inventory();
    unset($transients[HEALTH]);
    check(str_contains(notice($guard), 'missing or inconsistent'), 'cache eviction');
    $options[HISTORY]['last'] = '<unsafe>';
    $options[HISTORY]['state'] = '<unsafe>';
    check(!str_contains(notice($guard), '<unsafe>') && notice($guard) !== '', 'invalid history');
    printf("PASS: %d guard inventory health checks\n", $checked);
}
