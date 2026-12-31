<?php

declare(strict_types=1);

// Standalone CLI regression. All WordPress hooks and service sinks stay in memory.
namespace HMDG\Security\Services {
    final class CronService
    {
        public const HOOK_DAILY_REPORT = 'test_daily_report';
    }

    final class LogService
    {
        public array $events = [];

        public function __call(string $level, array $arguments): void
        {
            $this->events[] = ['level' => $level] + $arguments[2];
        }
    }

    final class AlertService
    {
        public int $calls = 0;

        public function sendUploadMatch(object $guard): string
        {
            ++$this->calls;
            return 'mail_denied';
        }
    }
}

namespace {
    use HMDG\Security\Modules\LoginPageWatch;
    use HMDG\Security\Modules\UploadGuard;
    use HMDG\Security\Services\AlertService;
    use HMDG\Security\Services\CronService;
    use HMDG\Security\Services\LogService;

    if (PHP_SAPI !== 'cli' || defined('ABSPATH')) {
        exit(1);
    }

    require_once __DIR__ . '/../includes/Modules/LoginPageWatch.php';
    require_once __DIR__ . '/../includes/Modules/UploadGuard.php';

    final class WP_Error {}

    function is_wp_error(mixed $value): bool
    {
        return $value instanceof WP_Error;
    }

    function add_filter(string $name, callable $callback, int $priority = 10, int $accepted = 1): void
    {
        $GLOBALS['guard_hooks'][$name][$priority][] = [$callback, $accepted];
    }

    function add_action(string $name, callable $callback, int $priority = 10, int $accepted = 1): void
    {
        add_filter($name, $callback, $priority, $accepted);
    }

    function apply_filters(string $name, mixed $value, mixed ...$args): mixed
    {
        $hooks = $GLOBALS['guard_hooks'][$name] ?? [];
        ksort($hooks);
        foreach ($hooks as $callbacks) {
            foreach ($callbacks as [$callback, $accepted]) {
                $value = $callback(...array_slice([$value, ...$args], 0, $accepted));
            }
        }
        return $value;
    }

    function guardCheck(bool $ok, string $label): void
    {
        if (!$ok) {
            throw new RuntimeException('FAIL: ' . $label);
        }
        ++$GLOBALS['guard_checks'];
    }

    $guard_checks = 0;
    $guard_hooks = [];
    $bytes = 'Fictional violet postcard';
    $packet = ['name' => 'postcard.txt', 'bits' => $bytes];
    $digest = hash('sha256', $bytes);
    guardCheck(apply_filters('wp_upload_bits', $packet) === $packet, 'unregistered guard leaves bytes alone');

    foreach (['report', 'enforce'] as $mode) {
        $guard_hooks = [];
        $log = new LogService();
        $alerts = new AlertService();
        $policy = ['deny' => [$digest], 'alerts' => false];
        if ($mode === 'enforce') {
            $policy['mode'] = 'enforce';
        }
        (new UploadGuard($log, new CronService(), $policy, $alerts))->register();
        guardCheck(isset($guard_hooks['wp_upload_bits'], $guard_hooks['upgrader_pre_download']), 'hooks registered');
        guardCheck(apply_filters('upgrader_pre_download', false) === false, 'short installer call has no context');
        guardCheck(apply_filters('upgrader_pre_download', false, 'local.zip', null, []) === false, 'unclassified package left alone');

        foreach (['Ordinary postcard', $bytes . '!'] as $content) {
            $clean = ['name' => $packet['name'], 'bits' => $content];
            guardCheck(apply_filters('wp_upload_bits', $clean) === $clean, 'clean or changed bytes pass');
        }
        guardCheck(apply_filters('wp_upload_bits', 'earlier refusal') === 'earlier refusal', 'byte refusal preserved');
        $failed = ['error' => 'earlier upload refusal'];
        guardCheck(apply_filters('wp_handle_upload_prefilter', $failed) === $failed, 'upload refusal preserved');
        $error = new WP_Error();
        $install = ['action' => 'install', 'type' => 'plugin'];
        $update = ['action' => 'update', 'type' => 'plugin'];
        $url = 'https://example.invalid/fictional.zip';
        guardCheck(apply_filters('upgrader_pre_download', $error, $url, null, $install) === $error, 'installer error preserved');
        foreach ([false, 'existing-verified-result'] as $prior) {
            guardCheck(apply_filters('upgrader_pre_download', $prior, $url, null, $update) === $prior, 'update preserved');
        }
        guardCheck($log->events === [], 'no findings on controls');
        $result = apply_filters('wp_upload_bits', $packet);
        $enforced = $mode === 'enforce';
        guardCheck($enforced ? is_string($result) && $result !== '' : $result === $packet, 'exact match follows mode');
        guardCheck(count($log->events) === 1 && $log->events[0]['reason'] === 'known_digest'
            && $log->events[0]['refused'] === $enforced, 'exact match records actual decision');
        guardCheck($alerts->calls === 0, 'disabled alerts never reach transport');
        guardCheck(!str_contains(serialize($log->events), $bytes) && !str_contains(serialize($log->events), $digest),
            'event omits content and full digest');
    }

    $titles = ['Fictional Violet Portal'];
    $hidden = '<title>Postcards</title><script type="application/ld+json">{"name":"Fictional Violet Portal"}</script>';
    $marker = '<title>Fictional Violet Portal</title><input type="password">';
    $dom = class_exists(DOMDocument::class);
    guardCheck(LoginPageWatch::classify($hidden, $titles) === ($dom ? 'no_match' : 'incomplete'), 'hidden schema is not a login');
    guardCheck(LoginPageWatch::classify($marker, $titles) === ($dom ? 'login_form' : 'incomplete'), 'visible login indicator');
    guardCheck(LoginPageWatch::classify('<title>Postcards</title><input type=password>', $titles)
        === ($dom ? 'no_match' : 'incomplete'), 'ordinary login is not a match');
    printf("PASS: %d upload guard checks (DOM %s)\n", $guard_checks, $dom ? 'available' : 'unavailable, fallback verified');
}
