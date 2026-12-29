<?php

declare(strict_types=1);

/** Exercise the module's registered callbacks without WordPress, a network or real form data. */
namespace HMDG\Security\Services {
    use HMDG\Security\SecurityEvent;

    final class BuilderDetectionService
    {
        public function isElementorInstalled(): bool { return true; }
    }

    final class AlertService
    {
        public array $events = [];

        public function send(SecurityEvent $event, array $context = []): void
        {
            $this->events[] = [$event, $context['reason']];
        }
    }

    final class LogService
    {
        public array $warnings = [];

        public function warning(string $module, string $message, array $context = []): void
        {
            $this->warnings[] = $context;
        }
    }
}

namespace {
    use HMDG\Security\Modules\ElementorSecurity;
    use HMDG\Security\SecurityConfig;
    use HMDG\Security\SecurityEvent;
    use HMDG\Security\Services\{AlertService, BuilderDetectionService, LogService};

    const WP_CONTENT_DIR = '/fixture/wp-content';
    const VALIDATION = 'elementor_pro/forms/validation';
    require_once __DIR__ . '/../includes/SecurityConfig.php';
    require_once __DIR__ . '/../includes/SecurityEvent.php';
    require_once __DIR__ . '/../includes/Modules/ElementorSecurity.php';

    set_error_handler(static function (int $level, string $message): never {
        throw new ErrorException($message, 0, $level);
    });

    function add_action(string $name, callable $callback, int $priority, int $accepted): void
    {
        if ($name === VALIDATION) {
            if ($priority !== 10 || $accepted !== 2) {
                throw new RuntimeException('Unexpected form hook signature');
            }
            $GLOBALS['validators'][] = $callback;
        }
    }

    function add_filter(string $name, callable $callback, int $priority, int $accepted): void {}

    final class Record
    {
        public function __construct(private readonly mixed $fields) {}

        public function get(string $key): mixed
        {
            if ($key !== 'fields') {
                throw new RuntimeException('Unexpected record access');
            }
            return $this->fields;
        }
    }

    final class Handler
    {
        public array $errors = [];

        public function add_error(string $key, string $message): void
        {
            $this->errors[$key] = $message;
        }
    }

    /**
     * Run the real registered validators, then simulate Elementor's success gate.
     * The action list is synthetic. No mail transport or database is loaded.
     */
    function submitForm(Record $record, Handler $handler, array $actions, array &$outbox): void
    {
        global $validators;
        foreach ($validators as $validator) {
            $validator($record, $handler);
        }
        if ($handler->errors !== []) {
            return;
        }

        foreach ($actions as $action) {
            $targets = match ($action) {
                'collect' => ['memory'],
                'email' => ['primary@example.invalid', 'secondary@example.invalid'],
                'email2' => [$record->get('fields')['email']['value']],
            };
            foreach ($targets as $target) {
                // Append every call. A duplicate must fail the assertion, not overwrite an entry.
                $outbox[] = [$record, $action, $target];
            }
        }
    }

    $alerts = new AlertService();
    $log = new LogService();
    $config = new SecurityConfig();
    $validators = [];
    new ElementorSecurity($config, $alerts, $log, new BuilderDetectionService());
    if (array_column($validators, 1) !== ['validateHoneypot', 'validateTimestamp', 'validatePatterns']) {
        throw new RuntimeException('Missing or reordered Elementor form validators');
    }

    $checks = 0;

    // A null outcome accepts the input. Malformed input fails validation without a spam claim.
    function checkForm(string $case, mixed $fields, ?string $outcome = null, array $context = []): void
    {
        global $alerts, $log, $checks;
        $alerts->events = $log->warnings = [];
        $record = new Record($fields);
        $handler = new Handler();
        $outbox = [];
        submitForm($record, $handler, ['collect', 'email'], $outbox);

        $errors = $outcome === null ? [] : ['hmdg_hp' => 'Submission failed.'];
        $expected = $outcome === null ? [
            [$record, 'collect', 'memory'],
            [$record, 'email', 'primary@example.invalid'],
            [$record, 'email', 'secondary@example.invalid'],
        ] : [];
        $spam = $outcome !== null && $outcome !== 'invalid';
        $events = $spam ? [[SecurityEvent::SpamDetected, $outcome]] : [];
        if ($outbox !== $expected || $handler->errors !== $errors || $alerts->events !== $events
            || count($log->warnings) !== (int) $spam || $record->get('fields') !== $fields) {
            throw new RuntimeException("Unexpected validation result for $case");
        }
        foreach ($context as $key => $expected) {
            if (($log->warnings[0][$key] ?? null) !== $expected) {
                throw new RuntimeException("Unexpected $key for $case");
            }
        }
        ++$checks;
    }

    foreach ([
        'integer' => 7, 'zero' => 0, 'decimal' => 2.5, 'numeric text' => ' 7 ', 'zero text' => '0',
        'empty' => '', 'spaces' => " \t ", 'null' => null, 'checked' => true, 'unchecked' => false,
        'empty selection' => [], 'multiple' => [7, 0, ' blue ', '', null], 'named' => ['color' => 'green'],
    ] as $case => $value) {
        checkForm($case, ['example' => ['value' => $value]]);
    }
    checkForm('no fields', []);
    checkForm('missing value', ['example' => ['type' => 'text']]);
    checkForm('integer key', [12 => ['value' => 7]]);
    checkForm('missing controls', ['hmdg_hp_field' => [], 'hmdg_ts' => ['value' => null]]);
    checkForm('zero timestamp', ['hmdg_ts' => ['value' => 0]]);
    checkForm('old timestamp', ['hmdg_ts' => ['value' => (string) (time() - 60)]]);
    checkForm('old numeric timestamp', ['hmdg_ts' => ['value' => time() - 60]]);
    checkForm('fast timestamp', ['hmdg_ts' => ['value' => time() + 1]], 'too_fast');
    checkForm('filled trap', ['hmdg_hp_field' => ['value' => 'filled']], 'honeypot');
    checkForm('zero trap', ['hmdg_hp_field' => ['value' => 0]], 'honeypot', ['honeypot_value' => '0']);
    checkForm('numeric trap', ['hmdg_hp_field' => ['value' => 7]], 'honeypot', ['honeypot_value' => '7']);

    $link = 'https://example.invalid/ ';
    $limit = str_repeat($link, $config->spamMaxUrls);
    checkForm('at URL limit', ['a' => ['value' => $limit], 'b' => ['value' => $link]]);
    checkForm('excess URLs', ['a' => ['value' => $limit . $link]], 'excessive_urls');
    checkForm('same budget across choices', ['a' => ['value' => [$limit, 'http://example.invalid/']]],
        'excessive_urls', ['url_count' => $config->spamMaxUrls + 1]);
    checkForm('blocked phrase after number', ['a' => ['value' => 7], 'b' => ['value' => '  BuY NOW  ']],
        'spam_phrase', ['field_id' => 'b']);
    checkForm('later selection', [0 => ['value' => ['green', 'next' => 'Buy Now']]], 'spam_phrase');
    checkForm('phrase across selections', ['a' => ['value' => ['buy', 'now']]], 'spam_phrase');
    checkForm('zero is not empty', ['a' => ['value' => ['buy', 0, 'now']]]);
    checkForm('allowed email', ['email' => ['value' => 'test@example.invalid']]);
    checkForm('email ID', ['work_email' => ['value' => ' test@MAILINATOR.COM ']], 'disposable_email');
    checkForm('email type', [42 => ['type' => 'email', 'value' => 'test@mailinator.com']], 'disposable_email');
    checkForm('later disposable address', ['email' => ['value' => ['test@example.invalid', 'test@mailinator.com']]],
        'disposable_email', ['domain' => 'mailinator.com']);

    $object = new class {
        public function __toString(): string { throw new RuntimeException('Object must never be coerced'); }
    };
    checkForm('invalid collection', $object, 'invalid');
    checkForm('invalid field', ['example' => $object], 'invalid');
    checkForm('object value', ['example' => ['value' => $object]], 'invalid');
    checkForm('object among choices', ['example' => ['value' => [7, $object]]], 'invalid');
    checkForm('nested structure', ['example' => ['value' => [['green']]]], 'invalid');
    checkForm('resource', ['example' => ['value' => STDIN]], 'invalid');
    checkForm('non-scalar trap', ['hmdg_hp_field' => ['value' => ['green']]], 'invalid');
    checkForm('malformed trap does not generate a spam alert', ['hmdg_hp_field' => ['value' => ['Buy Now']]], 'invalid');
    checkForm('non-scalar timer', ['hmdg_ts' => ['value' => []]], 'invalid');
    checkForm('malformed timer does not generate a spam alert', ['hmdg_ts' => ['value' => [$limit . $link]]], 'invalid');
    checkForm('object timer', ['hmdg_ts' => ['value' => $object]], 'invalid');
    // Interleave acceptances with rejections, preserving a single ordered action history.
    $form = [
        'email' => ['type' => 'email', 'value' => 'visitor@example.invalid'],
        'quantity' => ['value' => 7],
        12 => ['value' => 0],
        'topics' => ['value' => ['red', 'blue']],
        'hmdg_hp_field' => ['value' => ''],
        'hmdg_ts' => ['value' => time() - 60],
    ];
    $history = $expectedHistory = [];
    $actions = ['collect', 'email', 'email2'];
    $scenarios = [
        'first valid' => [[], true],
        'late spam' => [['last' => ['value' => 'Buy Now']], false],
        'malformed' => [['topics' => ['value' => [['red']]]], false],
        'disposable address' => [['email' => ['value' => 'test@mailinator.com']], false],
        'honeypot' => [['hmdg_hp_field' => ['value' => 7]], false],
        'timestamp' => [['hmdg_ts' => ['value' => time() + 60]], false],
        'too many links' => [['last' => ['value' => [$limit, $link]]], false],
        'prior validator error' => [[], false],
        'second valid' => [['quantity' => ['value' => ' 7 ']], true],
    ];
    foreach ($scenarios as $name => [$overrides, $accepted]) {
        $fields = array_replace($form, $overrides);
        $record = new Record($fields);
        $handler = new Handler();
        if ($name === 'prior validator error') {
            $handler->add_error('other', 'Existing error');
        }
        submitForm($record, $handler, $actions, $history);
        if ($accepted) {
            $expectedHistory[] = [$record, 'collect', 'memory'];
            $expectedHistory[] = [$record, 'email', 'primary@example.invalid'];
            $expectedHistory[] = [$record, 'email', 'secondary@example.invalid'];
            $expectedHistory[] = [$record, 'email2', 'visitor@example.invalid'];
        }
        if ($history !== $expectedHistory || ($handler->errors === []) !== $accepted
            || $record->get('fields') !== $fields
            || ($name === 'prior validator error' && $handler->errors !== ['other' => 'Existing error'])) {
            throw new RuntimeException("Unexpected synthetic action history for $name");
        }
    }
    echo "PASS: $checks validation cases and ", count($scenarios),
        " synthetic action sequences on PHP ", PHP_VERSION, PHP_EOL;
}
