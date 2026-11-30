<?php

namespace WPMUSecurity\Policy;

use WpService\WpService;

/** Emits an additional CSP containing only Trusted Types directives. */
class TrustedTypes
{
    public function __construct(private WpService $wpService) {}

    public function addHooks(): void
    {
        $this->wpService->addAction('send_headers', [$this, 'sendHeader'], 20);
    }

    /** Returns null while disabled or when the supplied configuration is invalid. */
    public function header(): ?array
    {
        $config = $this->wpService->applyFilters('WpSecurity/TrustedTypes', []);
        if (!is_array($config) || !in_array($config['mode'] ?? '', ['report-only', 'enforce'], true)) {
            return null;
        }
        $names = $config['policies'] ?? [];
        if (!is_array($names)) { return null; }
        foreach ($names as $name) {
            if (!is_string($name) || !preg_match('~^[A-Za-z0-9#=_/@.%+\-]+$~D', $name)) { return null; }
        }
        $endpoint = $config['endpoint'] ?? '';
        if (!is_string($endpoint) || ($endpoint !== '' && (!$this->isValidEndpoint($endpoint)))) { return null; }
        $directives = ["require-trusted-types-for 'script'"];
        if ($names !== []) { $directives[] = 'trusted-types ' . implode(' ', array_unique($names)); }
        if ($endpoint !== '') { $directives[] = 'report-uri ' . $endpoint; }
        return [
            $config['mode'] === 'enforce' ? 'Content-Security-Policy' : 'Content-Security-Policy-Report-Only',
            implode('; ', $directives),
        ];
    }

    private function isValidEndpoint(string $url): bool
    {
        return !preg_match('/[\x00-\x20\x7f;]/', $url)
            && filter_var($url, FILTER_VALIDATE_URL) !== false
            && strtolower((string) parse_url($url, PHP_URL_SCHEME)) === 'https'
            && parse_url($url, PHP_URL_USER) === null
            && parse_url($url, PHP_URL_PASS) === null
            && parse_url($url, PHP_URL_FRAGMENT) === null;
    }

    public function sendHeader(): void
    {
        $header = $this->header();
        if ($header !== null && !headers_sent()) {
            // Multiple CSPs are enforced together; do not replace another policy.
            header($header[0] . ': ' . $header[1], false);
        }
    }
}
