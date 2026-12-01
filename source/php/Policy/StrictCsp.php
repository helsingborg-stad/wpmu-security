<?php

namespace WPMUSecurity\Policy;

use WpService\WpService;

/** Builds an opt-in candidate without trusting scripts found in the response. */
class StrictCsp
{
    public function __construct(private WpService $wpService) {}

    public static function validHash($hash): bool
    {
        if (!is_string($hash) || !preg_match('~^sha256-([A-Za-z0-9+/]{43}=)$~D', $hash, $matches)) {
            return false;
        }
        $decoded = base64_decode($matches[1], true);
        return $decoded !== false && strlen($decoded) === 32 && base64_encode($decoded) === $matches[1];
    }

    public static function validEndpoint($url): bool
    {
        return is_string($url) && !preg_match('/[\x00-\x20\x7f;]/', $url)
            && filter_var($url, FILTER_VALIDATE_URL) !== false
            && strtolower((string) parse_url($url, PHP_URL_SCHEME)) === 'https'
            && parse_url($url, PHP_URL_USER) === null && parse_url($url, PHP_URL_PASS) === null
            && parse_url($url, PHP_URL_FRAGMENT) === null;
    }

    public function candidate(array $policies, ?string $nonce = null): ?array
    {
        $config = $this->wpService->applyFilters('WpSecurity/StrictCsp', []);
        if (!is_array($config) || !in_array($config['mode'] ?? '', ['report-only', 'enforce'], true)) {
            return null;
        }
        $hashes = $config['hashes'] ?? [];
        $endpoint = $config['endpoint'] ?? '';
        if (!is_array($hashes) || !is_string($endpoint) || ($endpoint !== '' && !self::validEndpoint($endpoint))) {
            return null;
        }
        foreach ($hashes as $hash) {
            if (!self::validHash($hash)) { return null; }
        }
        $scripts = $policies['script-src'] ?? [];
        if (!is_array($scripts)) { return null; }
        if (!empty($config['nonce_strict'])) {
            if ($nonce === null || !preg_match('~^[A-Za-z0-9+/]{22}==$~D', $nonce)) { return null; }
            $policies['script-src'] = array_merge(["'nonce-" . $nonce . "'", "'strict-dynamic'"], array_map(static fn($hash) => "'" . $hash . "'", array_unique($hashes)));
            return ['mode' => $config['mode'], 'endpoint' => $endpoint, 'policies' => $policies];
        }
        $scripts = array_values(array_filter($scripts, static fn($source) => !in_array(trim($source), ["'unsafe-inline'", "'unsafe-eval'", "'none'"], true)));
        foreach (array_unique($hashes) as $hash) { $scripts[] = "'" . $hash . "'"; }
        $policies['script-src'] = $scripts ?: ["'none'"];
        return ['mode' => $config['mode'], 'endpoint' => $endpoint, 'policies' => $policies];
    }
}
