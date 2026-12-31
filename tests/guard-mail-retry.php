<?php
declare(strict_types=1);

// CLI-only deterministic WordPress doubles. No connection, mail, files or real credentials.
namespace HMDG\Security {
    final class SecurityConfig
    {
        public string $alertEmail = 'safety@example.invalid';
    }
}
namespace HMDG\Security\Services {
    function time(): int { return $GLOBALS['now']; }
    final class CronService { public const HOOK_DAILY_REPORT = 'synthetic_daily'; }
    final class BuilderDetectionService {}
    final class LogService
    {
        public function __call(string $name, array $args): void
        {
            $GLOBALS['events'][] = $args[2]['reason'];
        }
    }
}
namespace {
    use HMDG\Security\Modules\UploadGuard;
    use HMDG\Security\SecurityConfig;
    use HMDG\Security\Services\AlertService;
    use HMDG\Security\Services\BuilderDetectionService;
    use HMDG\Security\Services\CronService;
    use HMDG\Security\Services\LogService;
    use HMDG\Security\Services\ObjectCacheService;

    if (PHP_SAPI !== 'cli' || defined('ABSPATH')) {
        exit(1);
    }
    const DAY_IN_SECONDS = 86400;
    const HOUR_IN_SECONDS = 3600;
    const WEEK_IN_SECONDS = 604800;
    const STATE = 'hmdg_guard_mail_v2_17_blocked';

    require_once __DIR__ . '/../includes/Services/ObjectCacheService.php';
    require_once __DIR__ . '/../includes/Services/AlertService.php';
    require_once __DIR__ . '/../includes/Modules/UploadGuard.php';
    $policy = ['mode' => 'enforce', 'alerts' => true, 'deny' => []];
    for ($i = 0; $i < 20; ++$i) {
        $policy['deny'][] = hash('sha256', 'harmless-' . $i);
    }
    define('HMDG_SECURITY_UPLOAD_GUARD', $policy);
    $checked = 0;
    function check(bool $ok, string $name): void
    {
        if (!$ok) { throw new RuntimeException('Failed ' . $name); }
        ++$GLOBALS['checked'];
    }
    function add_filter(string $name, callable $callback, int $priority, int $args): void
    {
        $GLOBALS['hooks'][$name][] = $callback;
    }
    function add_action(string $name, callable $callback, int $priority, int $args): void
    {
        add_filter($name, $callback, $priority, $args);
    }
    function remove_action(string $name, callable $callback, int $priority): bool
    {
        $id = array_search($callback, $GLOBALS['hooks'][$name] ?? [], true);
        if ($id === false) { return false; }
        unset($GLOBALS['hooks'][$name][$id]);
        return true;
    }
    function wp_doing_cron(): bool { return $GLOBALS['cron']; }
    function get_current_blog_id(): int { return $GLOBALS['blog']; }
    function wp_using_ext_object_cache(): bool { return $GLOBALS['external']; }
    function wp_cache_get($key, $group): mixed { return $GLOBALS['cache'][$key] ?? false; }
    function wp_cache_set($key, $value, $group): bool { $GLOBALS['cache'][$key] = $value; return true; }
    function wp_cache_add($key, $value, $group, $ttl): bool
    {
        if (isset($GLOBALS['cache'][$key])) { return false; }
        $GLOBALS['cache'][$key] = $value;
        return true;
    }
    function wp_cache_delete($key, $group): bool { unset($GLOBALS['cache'][$key]); return true; }
    function get_option($key, $default = false): mixed
    {
        if (isset($GLOBALS['cache']['notoptions'][$key])) { return $default; }
        if (isset($GLOBALS['cache'][$key]) && $key === STATE) { return $GLOBALS['cache'][$key]; }
        return $key === 'home' ? $GLOBALS['home'] : ($GLOBALS['store'][$key] ?? $default);
    }
    function delete_option($key): bool
    {
        if (!preg_match('/\Ahmdg_guard_mail_v2_17_blocked_inbox_[0-7]\z/', $key)) {
            throw new RuntimeException('Unexpected option deletion');
        }
        unset($GLOBALS['store'][$key]);
        return true;
    }
    function update_option($key, $value, $autoload): bool
    {
        if ($autoload !== false || !str_starts_with($key, 'hmdg_guard_mail_v2_')) {
            throw new RuntimeException('Invalid writes');
        }
        if ($GLOBALS['storeFailure'] || ($GLOBALS['store'][$key] ?? null) === $value) {
            return false;
        }
        $GLOBALS['store'][$key] = $value;
        return true;
    }
    function get_transient($key): mixed { return $GLOBALS['temporary'][$key] ?? false; }
    function set_transient($key, $value, $ttl): bool
    {
        $GLOBALS['temporary'][$key] = $value;
        return true;
    }
    function wp_next_scheduled($hook): int|false { return $GLOBALS['timers'][$hook] ?? false; }
    function wp_schedule_single_event($at, $hook, $args = []): bool
    {
        if ($args || $hook !== AlertService::UPLOAD_RETRY_HOOK || $GLOBALS['timerFailure']
            || isset($GLOBALS['timers'][$hook])) {
            return false;
        }
        $GLOBALS['timers'][$hook] = $at;
        return true;
    }
    function wp_mail(string $to, string $subject, string $body, array $headers): bool
    {
        $GLOBALS['attempts'][] = [$to, $subject, $body];
        if ($GLOBALS['reenter']) {
            $GLOBALS['reenter'] = false;
            upload(0);
        }
        if ($GLOBALS['postFailure']) { $GLOBALS['storeFailure'] = true; }
        $GLOBALS['now'] += $GLOBALS['duration'];
        if (in_array($GLOBALS['outcome'], ['accepted-throw', 'unrelated-throw'], true)) {
            foreach ($GLOBALS['hooks']['wp_mail_succeeded'] ?? [] as $callback) {
                $callback(['to' => [$to], 'subject' => $subject,
                    'message' => $GLOBALS['outcome'] === 'accepted-throw' ? $body : 'different message']);
            }
            throw new RuntimeException('late listener fault');
        }
        if ($GLOBALS['outcome'] === 'exception') { throw new RuntimeException('transport fault'); }
        return $GLOBALS['outcome'];
    }
    final class LeaseStore
    {
        public string $options = 'wp_options';
        public array $held = [];
        private array $args;
        public function prepare(string $query, ...$args): string
        {
            $this->args = $args;
            return $query;
        }
        public function query(string $query): int
        {
            if (str_starts_with($query, 'INSERT IGNORE')) {
                [$key, $token] = $this->args;
                if (str_contains($key, '_inbox_')) {
                    if (isset($GLOBALS['store'][$key])) { return 0; }
                    $GLOBALS['store'][$key] = $token;
                    return 1;
                }
                if (isset($this->held[$key])) { return 0; }
                $this->held[$key] = $token;
                return 1;
            }
            if (str_contains($query, 'CAST(option_value')) {
                [$token, $key, $now] = $this->args;
                if ((int)$this->held[$key] > $now) { return 0; }
                $this->held[$key] = $token;
                return 1;
            }
            [$key, $token] = $this->args;
            if (($this->held[$key] ?? '') !== $token) { return 0; }
            $this->held[$key] = '0';
            return 1;
        }
    }
    function boot(array $policy): void
    {
        $GLOBALS['hooks'] = [];
        $log = new LogService();
        $config = new SecurityConfig();
        $alerts = new AlertService($config, $log, new BuilderDetectionService(), new ObjectCacheService());
        (new UploadGuard($log, new CronService(), $policy, $alerts))->register();
    }
    function fixture(bool $persistent = true): void
    {
        global $wpdb, $store, $timers, $temporary, $cache, $attempts, $events, $now,
            $external, $blog, $home, $outcome, $cron, $storeFailure, $timerFailure, $reenter;
        $wpdb = new LeaseStore();
        $store = $timers = $temporary = $cache = $attempts = $events = [];
        $now = 1800000000;
        $external = $persistent;
        $blog = 17;
        $home = 'https://unit.example.invalid/';
        $GLOBALS['postFailure'] = false;
        $GLOBALS['duration'] = 0;
        $outcome = $cron = $storeFailure = $timerFailure = $reenter = false;
        boot(HMDG_SECURITY_UPLOAD_GUARD);
    }
    function upload(int $item): void
    {
        $packet = ['name' => 'no-private-name', 'bits' => 'harmless-' . $item];
        $result = $GLOBALS['hooks']['wp_upload_bits'][0]($packet);
        check($item < 20 ? is_string($result) : $result === $packet, 'admission decision');
    }
    function tick(int $seconds, bool $cron = true): void
    {
        $GLOBALS['now'] += $seconds;
        $GLOBALS['cron'] = $cron;
        if ($cron) {
            unset($GLOBALS['timers'][AlertService::UPLOAD_RETRY_HOOK]);
        }
        foreach ($GLOBALS['hooks'][AlertService::UPLOAD_RETRY_HOOK] ?? [] as $run) {
            $run();
        }
        $GLOBALS['cron'] = false;
    }

    $a = $policy['deny'][0];
    $b = $policy['deny'][1];
    function runScheduled(): void
    {
        $due = $GLOBALS['timers'][AlertService::UPLOAD_RETRY_HOOK] ?? null;
        check(is_int($due) && $due > $GLOBALS['now'], 'timer present');
        tick($due - $GLOBALS['now']);
    }
    fixture();
    upload(0);
    upload(1);
    check($timers[AlertService::UPLOAD_RETRY_HOOK] === $now + 60, 'both failures eligible in one minute');
    runScheduled();
    check(count($attempts) === 3 && $timers[AlertService::UPLOAD_RETRY_HOOK] <= $now + 60,
        'earliest pending match is not stranded behind success pacing');
    runScheduled();
    check(count($attempts) === 4 && $store[STATE]['pending'][$b]['tries'] === 2,
        'second match retried by actual scheduler deadline');

    foreach (['accepted-throw', 'unrelated-throw'] as $transport) {
        fixture();
        $outcome = $transport;
        upload(0);
        check(empty($hooks['wp_mail_succeeded']), 'temporary success listener removed');
        check(isset($store[STATE]['sent'][$a]) === ($transport === 'accepted-throw'),
            'late exception attributed only to matching message');
        $outcome = true;
        runScheduled();
        check(count($attempts) === ($transport === 'accepted-throw' ? 1 : 2), 'accepted mail never replayed');
    }

    fixture();
    $reenter = $postFailure = $outcome = true;
    upload(0);
    $postFailure = $storeFailure = false;
    $now += 3601;
    upload(0);
    tick(60);
    check(count($attempts) === 2 && isset($store[STATE]['sent'][$a]),
        'late fresh observation survives when first to discover an abandoned send');
    tick(601);
    check(count($attempts) === 2, 'earlier overlap stays suppressed');
    foreach ([true, false] as $persistent) {
        fixture($persistent);
        upload(99);
        check(!$attempts && !$store, 'clean submission');
        upload(0);
        check(count($attempts) === 1 && !$store[STATE]['sent'], 'refusal never reserves an hour');
        check(isset($store[STATE]['pending'][$a]) && count($timers) === 1, 'durable pending after failure');
        upload(0);
        check(count($attempts) === 1, 'immediate duplicate backoff');
        $outcome = true;
        upload(1);
        check(count($attempts) === 2 && isset($store[STATE]['sent'][$b]), 'other digest eligible immediately');
        check(isset($store[STATE]['pending'][$a]), 'first failure retained');
        $cache = $temporary = [];
        boot($policy);
        tick(60, false);
        check(count($attempts) === 2, 'no visitor replay');
        tick(540);
        check(count($attempts) === 3 && isset($store[STATE]['sent'][$a])
            && !$store[STATE]['pending'], 'retry survives cache loss and process restart');
        check(str_contains($attempts[2][2], gmdate('Y-m-d H:i:s', 1800000000)), 'original detection time');
        check(!str_contains(serialize($store), 'example.invalid')
            && !str_contains(serialize($store), 'no-private-name'), 'minimal state');
        upload(0);
        tick(600);
        check(count($attempts) === 3, 'accepted match stays deduplicated');
        tick(3000);
        upload(0);
        check(count($attempts) === 4, 'hour expires from success');
    }

    fixture();
    $outcome = 'exception';
    upload(0);
    check(in_array('mail_failed', $events, true), 'exception visible');
    tick(59);
    check(count($attempts) === 1, 'not due');
    tick(1);
    check(count($attempts) === 2, 'first retry after one minute');
    check($timers[AlertService::UPLOAD_RETRY_HOOK] === $now + 300, 'wake at second deadline');
    tick(299);
    check(count($attempts) === 2, 'increasing delay');
    tick(1);
    tick(900);
    tick(1800);
    tick(1800);
    check(count($attempts) === 5 && !$store[STATE]['pending'], 'automatic attempts are bounded');

    fixture();
    $outcome = true;
    $reenter = true;
    upload(0);
    check(count($attempts) === 1, 'recursive transport callback cannot resend');
    tick(60);
    check(count($attempts) === 1 && !isset($store[STATE . '_inbox_0']), 'recursive observation merged');
    fixture(false);
    $wpdb->held[STATE . '_lease'] = (string)($now + 120);
    $cache['notoptions'] = [STATE . '_inbox_0' => true, 'other_option' => true];
    upload(0);
    upload(1);
    check(!$attempts && isset($store[STATE . '_inbox_0'], $store[STATE . '_inbox_1'])
        && isset($cache['notoptions']['other_option']), 'lease contention persists separate observations');
    tick(60);
    check(!$attempts && count($timers) === 1, 'retry worker contention reschedules');
    $outcome = true;
    tick(61);
    check(count($attempts) === 1 && isset($store[STATE]['sent'][$a], $store[STATE]['pending'][$b]),
        'expired lease recovers both observations');
    tick(600);
    check(count($attempts) === 2 && isset($store[STATE]['sent'][$b]), 'paced second observation');
    $cache[STATE] = ['scope' => 'stale'];
    $now += 600;
    upload(0);
    check(count($attempts) === 2, 'discard worker-local stale state while holding lease');

    foreach (['storage', 'lease'] as $problem) {
        fixture(false);
        $postFailure = $problem === 'storage';
        $duration = $problem === 'lease' ? 121 : 0;
        $reenter = true;
        $outcome = true;
        upload(0);
        check(in_array('mail_uncertain', $events, true) && isset($store[STATE]['flight'])
            && !$store[STATE]['sent'], 'ambiguous completion requires review');
        check(get_transient('hmdg_guard_mail_failure_v1') === 'uncertain', 'uncertain submission surfaced');
        $postFailure = $storeFailure = false;
        $duration = 0;
        tick(600);
        tick(600);
        check(count($attempts) === 1 && !$store[STATE]['pending'], 'no automatic replay after lost acknowledgement');
        check(!isset($store[STATE . '_inbox_0']), 'overlapping observation of uncertain send consumed safely');
        upload(0);
        check(count($attempts) === 2, 'fresh alert remains eligible after uncertain handoff');
    }

    fixture();
    $duration = 30;
    $outcome = true;
    upload(0);
    check($store[STATE]['sent'][$a] === $now + HOUR_IN_SECONDS, 'dedup starts at acceptance');

    fixture();
    $storeFailure = true;
    upload(0);
    check(!$attempts && in_array('mail_unavailable', $events, true), 'cannot claim before sending');
    fixture();
    $timerFailure = true;
    upload(0);
    check(in_array('mail_schedule_failed', $events, true) && isset($store[STATE]['pending'][$a]),
        'scheduler failure retained');
    $outcome = true;
    $timerFailure = false;
    $now += 100;
    $cron = true;
    foreach ($hooks[CronService::HOOK_DAILY_REPORT] as $run) { $run(); }
    check(count($attempts) === 2, 'daily fallback');

    fixture();
    upload(0);
    $home = 'https://other.example.invalid';
    tick(61);
    check(count($attempts) === 1, 'no cross-domain replay');
    fixture();
    upload(0);
    $blog = 18;
    tick(61);
    check(count($attempts) === 1, 'no cross-blog replay');
    fixture();
    upload(0);
    boot(['alerts' => false, 'deny' => [$a]]);
    tick(61);
    check(count($attempts) === 1, 'opt-out');
    fixture();
    upload(0);
    $store[STATE]['pending'][$a]['surface'] = 'unknown';
    tick(61);
    check(count($attempts) === 1, 'invalid stored surface cannot send');
    fixture();
    upload(0);
    tick(DAY_IN_SECONDS);
    check(count($attempts) === 1, 'expired work');
    fixture();
    for ($i = 0; $i < 15; ++$i) { upload($i); }
    check(count($attempts) === 2 && count($store[STATE]['pending']) === 8 && count($timers) === 1,
        'bounded queue and burst protection');
    check(in_array('mail_queue_full', $events, true), 'overflow surfaced');
    echo "Guard mail retry: {$checked} passed\n";
}
