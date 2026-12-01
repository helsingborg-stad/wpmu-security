<?php

namespace WPMUSecurity\Admin;

use AcfExportManager\AcfExportManager;
use AcfService\AcfService;
use WPMUSecurity\HookableInterface;
use WpService\WpService;

class Settings implements HookableInterface
{
    private const ACF_DOMAIN_KEY = 'field_68679bef9922a'; // Domain field key
    private const ACF_CATEGORY_KEY = 'field_68679b1075e68'; // Category field key
    private const ACF_OPTION_NAME = 'security_csp_allowed_domains'; // ACF option name for allowed domains
    private const ACF_BYPASS_KEY = 'field_69ba7a3ae80fc'; // ACF key for bypass acceptance

    /**
     * Settings constructor.
     *
     * @param WpService $wpService The WordPress service instance.
     * @param AcfService $acfService The ACF service instance.
     */
    public function __construct(
        private WpService $wpService,
        private AcfService $acfService,
    ) {}

    /**
     * Adds hooks for the settings functionality.
     *
     * This method registers actions and filters with WordPress to handle
     * the settings page registration, field configuration, CSP domain addition,
     * and domain field sanitization on save.
     *
     * @return void
     */
    public function addHooks(): void
    {
        $this->wpService->addAction('acf/init', [$this, 'registerSettingsPage']);
        $this->wpService->addAction('init', [$this, 'fieldConfigurationHandler']);
        $this->wpService->addFilter('WPMUSecurity/Headers/CrossOriginOpenerPolicy', [$this, 'coopPolicy'], 10, 1);

        $this->wpService->addFilter('WPMUSecurity/Headers/ReferrerPolicy', [$this, 'referrerPolicy'], 10, 1);

        $this->wpService->addFilter('WpSecurity/FrameAncestors', [$this, 'frameAncestors'], 10, 1);
        $this->wpService->addFilter('acf/validate_value/key=field_security_frame_origin_url', [$this, 'validateFrameOrigin'], 10, 4);

        $this->wpService->addFilter('WPSecurity/RateLimit/Api/GET/MaxRequests', [$this, 'getApiReadLimit']);
        $this->wpService->addFilter('WPSecurity/RateLimit/Api/GET/TimeWindow', [$this, 'getApiReadWindow']);
        $this->wpService->addFilter('WPSecurity/RateLimit/Api/POST/MaxRequests', [$this, 'getApiWriteLimit']);
        $this->wpService->addFilter('WPSecurity/RateLimit/Api/POST/TimeWindow', [$this, 'getApiWriteWindow']);

        $this->wpService->addFilter('WpSecurity/TrustedTypes', [$this, 'trustedTypesConfig']);
        $this->wpService->addFilter('acf/validate_value/key=field_security_tt_name', [$this, 'validateTrustedTypesName'], 10, 4);
        $this->wpService->addFilter('acf/validate_value/key=field_security_tt_endpoint', [$this, 'validateTrustedTypesEndpoint'], 10, 4);

        $this->wpService->addFilter('WpSecurity/StrictCsp', [$this, 'strictCspConfig']);
        $this->wpService->addFilter('acf/validate_value/key=field_security_strict_hash', [$this, 'validateStrictHash'], 10, 4);
        $this->wpService->addFilter('acf/validate_value/key=field_security_strict_endpoint', [$this, 'validateStrictEndpoint'], 10, 4);
        $this->wpService->addFilter('WpSecurity/Csp', [$this, 'addCspDomains'], 10, 1);
        $this->wpService->addFilter('acf/update_value/key=' . self::ACF_DOMAIN_KEY, [$this, 'sanitizeDomainFieldOnSave'], 10, 3);
        $this->wpService->addFilter('acf/update_value/key=' . self::ACF_BYPASS_KEY, [$this, 'sanitizeDomainFieldOnSave'], 10, 3);
    }

    public function coopPolicy($current)
    {
        $value = $this->acfService->getField('security_coop_policy', 'option');
        return is_string($value) && $value !== '' ? $value : $current;
    }

    public function referrerPolicy($current)
    {
        $value = $this->acfService->getField('security_referrer_policy', 'option');
        return is_string($value) && $value !== '' ? $value : $current;
    }

    public function frameAncestors($current)
    {
        $mode = $this->acfService->getField('security_frame_ancestors_mode', 'option');
        if ($mode === 'none') { return ["'none'"]; }
        if ($mode === 'self') { return ["'self'"]; }
        if ($mode !== 'custom') { return $current; }
        $rows = $this->acfService->getField('security_frame_ancestors_entries', 'option');
        $origins = [];
        foreach (is_array($rows) ? $rows : [] as $row) {
            $origin = is_array($row) ? ($row['origin'] ?? '') : '';
            if (is_string($origin) && $this->isValidFrameOrigin($origin)) {
                $origins[] = rtrim($origin, '/');
            }
        }
        return array_merge(["'self'"], $origins);
    }

    public function validateFrameOrigin($valid, $value, $field, $input)
    {
        if ($valid !== true) { return $valid; }
        return is_string($value) && $this->isValidFrameOrigin($value)
            ? true
            : $this->wpService->__('Enter a valid HTTP(S) origin without a path, query, fragment or credentials.', 'wpmu-security');
    }

    private function isValidFrameOrigin(string $origin): bool
    {
        if (filter_var($origin, FILTER_VALIDATE_URL) === false) { return false; }
        $parts = parse_url($origin);
        if (!is_array($parts) || !in_array(strtolower($parts['scheme'] ?? ''), ['http', 'https'], true)
            || isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])
            || !in_array($parts['path'] ?? '', ['', '/'], true)) { return false; }
        // Match the CSP source-expression syntax supported by the header builder.
        return (bool) preg_match('~^https?://[a-zA-Z0-9.-]+(?::[0-9]+)?/?$~D', $origin);
    }

    public function getApiReadLimit($current) { return $this->positiveIntegerOption('security_api_read_limit', $current, 1000000); }
    public function getApiReadWindow($current) { return $this->positiveIntegerOption('security_api_read_window', $current, 604800); }
    public function getApiWriteLimit($current) { return $this->positiveIntegerOption('security_api_write_limit', $current, 1000000); }
    public function getApiWriteWindow($current) { return $this->positiveIntegerOption('security_api_write_window', $current, 604800); }

    private function positiveIntegerOption(string $field, $current, int $maximum)
    {
        $value = $this->acfService->getField($field, 'option');
        if ((!is_string($value) && !is_int($value)) || !preg_match('/^[0-9]+$/D', (string) $value)) {
            return $current;
        }
        $number = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => $maximum]]);
        return $number === false ? $current : $number;
    }

    public function trustedTypesConfig($current)
    {
        $mode = $this->acfService->getField('security_trusted_types_mode', 'option');
        if (!in_array($mode, ['report-only', 'enforce'], true)) { return $current; }
        $rows = $this->acfService->getField('security_trusted_types_policies', 'option');
        $policies = [];
        foreach (is_array($rows) ? $rows : [] as $row) {
            $policies[] = is_array($row) ? ($row['name'] ?? '') : '';
        }
        $endpoint = $this->acfService->getField('security_trusted_types_endpoint', 'option');
        return ['mode' => $mode, 'policies' => $policies, 'endpoint' => is_string($endpoint) ? $endpoint : ''];
    }

    public function validateTrustedTypesName($valid, $value, $field, $input)
    {
        if ($valid !== true) { return $valid; }
        return is_string($value) && preg_match('~^[A-Za-z0-9#=_/@.%+\-]+$~D', $value)
            ? true : $this->wpService->__('Enter a valid Trusted Types policy name.', 'wpmu-security');
    }

    public function validateTrustedTypesEndpoint($valid, $value, $field, $input)
    {
        if ($valid !== true || $value === '') { return $valid; }
        $ok = is_string($value) && !preg_match('/[\x00-\x20\x7f;]/', $value)
            && filter_var($value, FILTER_VALIDATE_URL) !== false
            && strtolower((string) parse_url($value, PHP_URL_SCHEME)) === 'https'
            && parse_url($value, PHP_URL_USER) === null && parse_url($value, PHP_URL_PASS) === null
            && parse_url($value, PHP_URL_FRAGMENT) === null;
        return $ok ? true : $this->wpService->__('Enter an HTTPS reporting URL without credentials or a fragment.', 'wpmu-security');
    }

    public function strictCspConfig($current)
    {
        $mode = $this->acfService->getField('security_strict_csp_mode', 'option');
        if (!in_array($mode, ['report-only', 'enforce'], true)) { return $current; }
        $rows = $this->acfService->getField('security_strict_csp_hashes', 'option');
        $hashes = [];
        foreach (is_array($rows) ? $rows : [] as $row) { $hashes[] = is_array($row) ? ($row['hash'] ?? '') : ''; }
        $endpoint = $this->acfService->getField('security_strict_csp_endpoint', 'option');
        return ['mode' => $mode, 'hashes' => $hashes, 'endpoint' => is_string($endpoint) ? $endpoint : '', 'nonce_strict' => (bool) $this->acfService->getField('security_strict_csp_nonce', 'option')];
    }

    public function validateStrictHash($valid, $value, $field, $input)
    {
        if ($valid !== true) { return $valid; }
        return \WPMUSecurity\Policy\StrictCsp::validHash($value) ? true : $this->wpService->__('Enter a SHA-256 CSP hash (sha256- followed by base64).', 'wpmu-security');
    }

    public function validateStrictEndpoint($valid, $value, $field, $input)
    {
        if ($valid !== true || $value === '') { return $valid; }
        return \WPMUSecurity\Policy\StrictCsp::validEndpoint($value) ? true : $this->wpService->__('Enter an HTTPS reporting URL without credentials or a fragment.', 'wpmu-security');
    }

    /**
     * Registers the settings page with ACF.
     *
     * This method creates an options page in the WordPress admin area
     * where users can manage security settings related to Content Security Policy (CSP).
     *
     * @return void
     */
    public function registerSettingsPage(): void
    {
        //Register a options page with acf
        $this->acfService->addOptionsPage([
            'page_title' => $this->wpService->__('Security Settings', 'wpmu-security'),
            'menu_title' => $this->wpService->__('Security', 'wpmu-security'),
            'menu_slug' => 'wpmu-security-settings',
            'capability' => 'manage_options',
            'redirect' => false,
            'parent_slug' => 'options-general.php',
        ]);
    }

    /**
     * This function is used to export and import ACF field groups.
     * It uses the AcfExportManager to handle the export and import process.
     */
    public function fieldConfigurationHandler()
    {
        $acfExportManager = new AcfExportManager();
        $acfExportManager->setTextdomain('wpmu-security');
        $acfExportManager->setExportFolder(
            realpath(__DIR__ . '/../../..') . '/acf-export',
            'acf-fields',
        );
        $acfExportManager->autoExport([
            'settings' => 'group_686794bedb2eb',
            'coop' => 'group_security_coop',

            'referrer-policy' => 'group_security_referrer',

            'frame-ancestors' => 'group_security_frame_ancestors',

            'api-rate-limits' => 'group_security_api_rate_limits',

            'trusted-types' => 'group_security_trusted_types',

            'strict-csp' => 'group_security_strict_csp',
        ]);
        $acfExportManager->import();
    }

    /**
     * This function sanitizes the domain field on save.
     * It ensures that the domain matches a valid pattern and clears it if invalid.
     *
     * @param mixed $value The value of the field being saved.
     * @param int $postId The ID of the post being saved.
     * @param array $field The field array containing field settings.
     * @return mixed The sanitized value.
     */
    public function sanitizeDomainFieldOnSave($value, $postId, $field)
    {
        return preg_replace('/[^a-zA-Z0-9\.\-\*]/', '', trim($value)) ?: '';
    }

    /**
     * This function adds additional domains to the Content Security Policy (CSP) configuration.
     * It retrieves domains from ACF options and categorizes them based on predefined categories.
     *
     * @param array $domains The existing CSP domains categorized by policy.
     * @return array The updated CSP domains with additional domains added.
     */
    public function addCspDomains($domains): array
    {
        $additionalDomains = $this->acfService->getField(self::ACF_OPTION_NAME, 'option', false);

        if (empty($additionalDomains) || !is_array($additionalDomains)) {
            return $domains;
        }

        foreach ($additionalDomains as $domainRecord) {
            $domain = $domainRecord[self::ACF_DOMAIN_KEY] ?? '';
            $category = $domainRecord[self::ACF_CATEGORY_KEY] ?? '';

            if (empty($domain) || empty($category)) {
                continue;
            }

            if (!isset($domains[$category])) {
                $domains[$category] = [];
            }

            $domains[$category][] = $this->addProtocolToWildcardDomain($domain);
        }

        return $domains;
    }

    /**
     * This function adds the protocol to wildcard domains.
     * If the domain contains a wildcard (e.g., "*.example.com" or "test.*.example.com"),
     *
     * @param string $domain The domain to process.
     * @return string The domain with the protocol added if it was a wildcard domain.
     */
    private function addProtocolToWildcardDomain(string $domain): string
    {
        if (strpos($domain, '*') !== false) {
            return 'https://' . $domain;
        }
        return $domain;
    }
}
