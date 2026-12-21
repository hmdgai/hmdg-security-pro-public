<?php

declare(strict_types=1);

/** Offline integrity and core-updater regression using real files, a fake WP cache and in-memory findings. */
namespace HMDG\Security\Admin {
    final class FindingsRepository
    {
        public const STATUS_FLAGGED = 'flagged';
        public array $rows = [];

        public function findByPathAndStatus(string $originalPath, string $status): ?array
        {
            foreach ($this->rows as $row) {
                if ($row['original_path'] === $originalPath && $row['status'] === $status) {
                    return $row;
                }
            }
            return null;
        }

        public function insert(array $data): int
        {
            $id = count($this->rows) + 1;
            $this->rows[$id] = $data + ['id' => $id];
            return $id;
        }
    }
}

namespace {
    use HMDG\Security\Admin\{FindingsRepository, QuarantineService};
    use HMDG\Security\Detection\{AlertDispatcher, CoreChecksumClient, PathClassifier, RiskScorer, UpdateCorrelator};
    use HMDG\Security\Detection\SignalDetectors\{Baseline, CodeContext, Obfuscation, PathAnomaly, Persistence, RemoteExec};
    use HMDG\Security\Modules\{FileIntegrity, UpdateMonitor};
    use HMDG\Security\SecurityConfig;
    use HMDG\Security\Services\{AlertService, BuilderDetectionService, CronService, LogService, ObjectCacheService};

    spl_autoload_register(static function (string $class): void {
        $prefix = 'HMDG\\Security\\';
        if (str_starts_with($class, $prefix)) {
            require_once __DIR__ . '/../includes/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
        }
    });

    const MINUTE_IN_SECONDS = 60, HOUR_IN_SECONDS = 3600, DAY_IN_SECONDS = 86400, WPINC = 'wp-includes';
    class WP_Upgrader {}
    function wp_doing_cron(): bool { return true; }
    function is_admin(): bool { return false; }
    function get_option(string $key, mixed $fallback = false): mixed { return $fallback; }
    function get_bloginfo(string $show = ''): string { return '6.9.8'; }
    function get_stylesheet_directory(): string { return WP_CONTENT_DIR . '/themes/sample'; }
    function get_template_directory(): string { return get_stylesheet_directory(); }
    function wp_cache_get($key, $group = '', $force = false, &$found = null): mixed
    {
        $found = isset($GLOBALS['fixtureCache'][$key]);
        return $GLOBALS['fixtureCache'][$key] ?? false;
    }
    function wp_cache_add($key, $value, $group, $ttl): bool
    {
        return !isset($GLOBALS['fixtureCache'][$key]) && wp_cache_set($key, $value, $group, $ttl);
    }
    function wp_cache_set($key, $value, $group, $ttl): bool { $GLOBALS['fixtureCache'][$key] = $value; return true; }
    function wp_cache_delete($key, $group): bool { unset($GLOBALS['fixtureCache'][$key]); return true; }
    function wp_schedule_single_event(int $timestamp, string $hook): bool { $GLOBALS['scheduled'][] = $hook; return true; }
    function wp_mail(...$args): never { throw new RuntimeException('Unexpected email on config drift'); }
    function wp_remote_get(...$args): never { throw new RuntimeException('Unexpected network request'); }

    function check(bool $condition, string $label): void
    {
        if (!$condition) {
            throw new RuntimeException($label);
        }
        $GLOBALS['checks']++;
    }

    function baseline(): array
    {
        return json_decode(file_get_contents(BASELINE_FILE), true, 512, JSON_THROW_ON_ERROR)['files'];
    }

    function assertConfig(string $path, string $content, string $trusted): void
    {
        $key = $path === ABSPATH . 'wp-config.php' ? 'wp-config.php' : '../wp-config.php';
        $entries = array_filter(baseline(), static fn ($file) => basename($file) === 'wp-config.php', ARRAY_FILTER_USE_KEY);
        check(count($entries) === 1 && ($entries[$key] ?? $entries[$path] ?? null) === $trusted,
            'Existing config digest must survive rebaseline without conflicting entries');
        check(is_file($path) && file_get_contents($path) === $content, 'Config must remain in place with identical bytes');
        check(!file_exists(WP_CONTENT_DIR . '/hmdg-security-pro/quarantine'), 'No quarantine directory expected');
    }

    function assertFlagged(FindingsRepository $findings, string $key, string $content): void
    {
        $row = $findings->findByPathAndStatus($key, FindingsRepository::STATUS_FLAGGED);
        check($row !== null && $row['quarantine_path'] === null, 'Expected review-only finding for ' . $key);
        check($row['sha256'] === hash('sha256', $content), 'Finding must identify the observed config');
    }

    function assertMissingConfig(string $path, string $key, string $trusted): void
    {
        $files = baseline();
        check(($files[$key] ?? $files[$path] ?? null) === $trusted, 'A missing config must retain its reference digest');
        check(!file_exists($path) && !is_link($path), 'A missing config must not be recreated');
    }

    $temporary = str_replace('\\', '/', realpath(sys_get_temp_dir()));
    $fixture = $temporary . '/hmdg-config-' . bin2hex(random_bytes(12));
    if (!mkdir($fixture, 0700)) {
        throw new RuntimeException('Could not create isolated config fixture');
    }
    define('ABSPATH', $fixture . '/site/');
    define('WP_CONTENT_DIR', ABSPATH . 'wp-content');
    define('WP_PLUGIN_DIR', WP_CONTENT_DIR . '/plugins');
    define('WPMU_PLUGIN_DIR', WP_CONTENT_DIR . '/mu-plugins');
    define('BASELINE_FILE', WP_CONTENT_DIR . '/hmdg-security-pro/checksums.json');
    $checks = 0;
    try {
        mkdir(dirname(BASELINE_FILE), 0700, true);
        $config = new SecurityConfig();
        $builders = new BuilderDetectionService();
        $log = new LogService($builders);
        $cache = new ObjectCacheService();
        $alerts = new AlertService($config, $log, $builders, $cache);
        $cron = new CronService($log, $cache);
        $core = new CoreChecksumClient($cache, $log);
        $dispatcher = new AlertDispatcher($alerts, $log);
        $findings = new FindingsRepository();
        $dispatcher->setQuarantineService(new QuarantineService($findings, $log));
        $integrity = new FileIntegrity(
            $config, $alerts, $log, $builders, $cache, $cron,
            new RiskScorer(new PathClassifier(), new UpdateCorrelator($cache), $core), $dispatcher,
            new Baseline(), new PathAnomaly($core), new Obfuscation($config->malwareBase64MinLength),
            new CodeContext(), new RemoteExec($config->legitimateDomains), new Persistence(),
        );
        $monitor = new UpdateMonitor($log, $cache, $config, $integrity);
        $original = "<?php\ndefine('DB_NAME', 'fixture');\n";
        $rewritten = $original . "define('WPE_OAUTH_EXT_ENVIRONMENT', 'example');\n";
        $trusted = hash('sha256', $original);
        $corePath = ABSPATH . 'wp-config-sample.php';

        foreach (['wp-config.php' => ABSPATH . 'wp-config.php', '../wp-config.php' => $fixture . '/wp-config.php'] as $key => $path) {
            $GLOBALS['fixtureCache'] = [];
            $cache->set('core_checksums_6.9.8', ['index.php' => str_repeat('0', 32)]);
            file_put_contents($corePath, '<?php // original core sample');
            file_put_contents($path, $original);
            $integrity->generateChecksums();
            assertConfig($path, $original, $trusted);
            if ($key === '../wp-config.php') {
                // Older scans recorded the config above the web root using its absolute path.
                $previous = json_decode(file_get_contents(BASELINE_FILE), true, 512, JSON_THROW_ON_ERROR);
                unset($previous['files'][$key]);
                $previous['files'][$path] = $trusted;
                file_put_contents(BASELINE_FILE, json_encode($previous, JSON_THROW_ON_ERROR));
            }
            file_put_contents($path, $rewritten);
            file_put_contents($corePath, '<?php // updated core sample');
            $monitor->handleUpgraderComplete(new WP_Upgrader(), ['type' => 'core', 'action' => 'update']);
            assertConfig($path, $rewritten, $trusted);
            check(baseline()['wp-config-sample.php'] === hash_file('sha256', $corePath), 'Core sample still rebaselines');
            $integrity->runScan();
            assertFlagged($findings, $key, $rewritten);
            assertConfig($path, $rewritten, $trusted);
            $integrity->generateChecksums();
            assertConfig($path, $rewritten, $trusted);
            unlink($path);
            // The core update marker is still present. It must not authorise a missing config.
            $integrity->runScan();
            assertMissingConfig($path, $key, $trusted);
            $monitor->handleUpgraderComplete(new WP_Upgrader(), ['type' => 'core', 'action' => 'update']);
            assertMissingConfig($path, $key, $trusted);
            unlink(BASELINE_FILE);
        }

        // Change config after its first batch, before the final whole-tree regeneration.
        $GLOBALS['fixtureCache'] = [];
        $cache->set('core_checksums_6.9.8', ['index.php' => str_repeat('0', 32)]);
        $scheduled = $findings->rows = [];
        $path = ABSPATH . 'wp-config.php';
        file_put_contents($path, $original);
        mkdir(ABSPATH . 'wp-admin', 0700);
        for ($i = 0; $i < 200; $i++) {
            file_put_contents(ABSPATH . "wp-admin/file-$i.php", '<?php // core fixture');
        }
        $integrity->generateChecksums();
        $integrity->runScan();
        check($scheduled === [CronService::HOOK_SCAN_BATCH] && $cache->get('integrity_scan_offset') === 200,
            'Fixture must require a follow-up batch');
        check($findings->rows === [], 'No findings before the rewrite');
        file_put_contents($path, $rewritten);
        $integrity->runScan();
        check($cache->get('integrity_scan_offset') === false, 'Second batch completes the scan');
        assertConfig($path, $rewritten, $trusted);
        $integrity->runScan();
        assertFlagged($findings, 'wp-config.php', $rewritten);
        assertConfig($path, $rewritten, $trusted);
        echo "PASS: $checks config baseline checks\n";
    } finally {
        if (dirname($fixture) !== $temporary || is_link($fixture) || str_replace('\\', '/', realpath($fixture)) !== $fixture) {
            throw new RuntimeException('Refusing cleanup outside the owned fixture');
        }
        $items = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($fixture, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST,
        );
        foreach ($items as $entry) {
            if ($entry->isLink() || $entry->isFile()) {
                unlink($entry->getPathname());
            } else {
                rmdir($entry->getPathname());
            }
        }
        rmdir($fixture);
    }
}
