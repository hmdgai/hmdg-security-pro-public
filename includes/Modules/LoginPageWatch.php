<?php

declare(strict_types=1);

namespace HMDG\Security\Modules;

/** Passive evidence only. No URLs, execution, browser, output buffering or authentication hooks. */
final class LoginPageWatch
{
    public const MAX_BYTES = 131072;

    /** An indicator is never authority to block or to send verified-malware mail. */
    public static function classify(string $markup, array $titles): string
    {
        if (strlen($markup) > self::MAX_BYTES || $markup === '' || !class_exists(\DOMDocument::class)) {
            return 'incomplete';
        }
        if (stripos($markup, '<title') === false && stripos($markup, '<h1') === false) {
            return 'no_match';
        }
        try {
            $page = new \DOMDocument();
            if (!@$page->loadHTML($markup, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_HTML_NODEFDTD)) {
                return 'incomplete';
            }
            $found = false;
            $expected = array_map(self::normal(...), $titles);
            foreach (['title', 'h1'] as $tag) {
                foreach ($page->getElementsByTagName($tag) as $heading) {
                    if (self::visibleCandidate($heading) && in_array(self::normal($heading->textContent), $expected, true)) {
                        $found = true;
                        break 2;
                    }
                }
            }
            if (!$found) {
                return 'no_match';
            }
            foreach ($page->getElementsByTagName('input') as $field) {
                if (strtolower(trim($field->getAttribute('type'))) === 'password' && self::visibleCandidate($field)) {
                    return 'login_form';
                }
            }
            return 'login_title';
        } catch (\Throwable) {
            return 'incomplete';
        }
    }

    private static function normal(string $title): string
    {
        return strtolower(trim((string) preg_replace('/\s+/', ' ', $title)));
    }

    /** Structural clues only. External CSS and JavaScript are deliberately never evaluated. */
    private static function visibleCandidate(\DOMElement $node): bool
    {
        for (; $node instanceof \DOMElement; $node = $node->parentNode) {
            if (in_array(strtolower($node->tagName), ['script', 'style', 'template', 'noscript', 'textarea', 'svg'], true)
                || $node->hasAttribute('hidden') || strtolower($node->getAttribute('aria-hidden')) === 'true'
                || preg_match('/(?:display\s*:\s*none|visibility\s*:\s*hidden)/i', $node->getAttribute('style'))) {
                return false;
            }
        }
        return true;
    }
}
