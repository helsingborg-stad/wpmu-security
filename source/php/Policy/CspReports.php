<?php

namespace WPMUSecurity\Policy;

/** Collects a small, privacy-reduced sample of browser CSP violation reports. */
class CspReports
{
    private const OPTION = 'wpmu_security_csp_reports';
    private const MAX_REPORTS = 100;
    private const RETENTION = 7 * DAY_IN_SECONDS;

    public function addHooks(): void
    {
        add_action('rest_api_init', [$this, 'registerRoute']);
        add_action('admin_menu', [$this, 'registerPage']);
        add_action('init', [$this, 'scheduleCleanup']);
        add_action('wpmu_security_csp_cleanup', [$this, 'cleanup']);
        add_action('admin_post_wpmu_clear_csp_reports', [$this, 'clear']);
        add_filter('WpSecurity/TrustedTypes', [$this, 'defaultEndpoint'], 20);
        add_filter('WpSecurity/StrictCsp', [$this, 'defaultEndpoint'], 20);
    }

    public function defaultEndpoint($config)
    {
        return self::selectEndpoint($config, get_rest_url(null, 'wpmu-security/v1/csp-reports'));
    }

    /** Enable collection only when requested, using this site's HTTPS endpoint. */
    public static function selectEndpoint($config, $url)
    {
        if (!is_array($config)) { return $config; }
        unset($config['endpoint']);
        if (!in_array($config['mode'] ?? '', ['report-only', 'enforce'], true) || empty($config['reporting'])) { return $config; }
        if (is_string($url) && strtolower((string) parse_url($url, PHP_URL_SCHEME)) === 'https') {
            $config['endpoint'] = $url;
        }
        return $config;
    }

    public function registerRoute(): void
    {
        register_rest_route('wpmu-security/v1', '/csp-reports', [
            'methods' => 'POST', 'callback' => [$this, 'receive'],
            'permission_callback' => '__return_true',
        ]);
    }

    /** Do not retain URLs, script samples, IP addresses, user agents, or request bodies. */
    public static function parse(string $body): array
    {
        if (strlen($body) > 16384) { return []; }
        $data = json_decode($body, true);
        if (!is_array($data)) { return []; }
        if (isset($data['csp-report']) && is_array($data['csp-report'])) {
            $data = [$data['csp-report']];
        } elseif (isset($data['type'])) {
            $data = [$data];
        }
        $result = [];
        foreach (array_slice($data, 0, 5) as $entry) {
            if (!is_array($entry)) { continue; }
            if (isset($entry['type'])) {
                if ($entry['type'] !== 'csp-violation' || !is_array($entry['body'] ?? null)) { continue; }
                $entry = $entry['body'];
            }
            $directive = $entry['effective-directive'] ?? $entry['effectiveDirective'] ?? $entry['violated-directive'] ?? '';
            if (!is_string($directive) || !preg_match('/^[a-z][a-z0-9-]{0,63}$/D', $directive)) { continue; }
            $blocked = $entry['blocked-uri'] ?? $entry['blockedURL'] ?? '';
            if (!is_string($blocked)) { $blocked = ''; }
            // Store only a scheme and host; paths and queries can contain private data.
            $parts = parse_url($blocked);
            if (is_array($parts) && isset($parts['scheme'], $parts['host']) && in_array(strtolower($parts['scheme']), ['http', 'https'], true)) {
                $blocked = strtolower($parts['scheme']) . '://' . strtolower($parts['host']);
                if (isset($parts['port'])) { $blocked .= ':' . (int) $parts['port']; }
            } elseif (!in_array($blocked, ['inline', 'eval', 'wasm-eval', 'trusted-types-sink', 'trusted-types-policy', 'self'], true)) {
                $blocked = '';
            }
            $result[] = ['directive' => $directive, 'blocked' => substr($blocked, 0, 255)];
        }
        return $result;
    }

    private function enabled(): bool
    {
        foreach (['WpSecurity/TrustedTypes', 'WpSecurity/StrictCsp'] as $hook) {
            $config = apply_filters($hook, []);
            if (is_array($config) && in_array($config['mode'] ?? '', ['report-only', 'enforce'], true) && !empty($config['endpoint']) && $config['endpoint'] === get_rest_url(null, 'wpmu-security/v1/csp-reports')) { return true; }
        }
        return false;
    }

    /** Atomic global limit, independent of client-supplied forwarding headers. */
    private function consumeQuota(): bool
    {
        global $wpdb;
        $minute = (int) floor(time() / 60);
        $name = 'wpmu_csp_quota_' . $minute;
        add_option($name, '0', '', false);
        $updated = $wpdb->query($wpdb->prepare(
            "UPDATE {$wpdb->options} SET option_value = CAST(option_value AS UNSIGNED) + 1 WHERE option_name = %s AND CAST(option_value AS UNSIGNED) < 100",
            $name
        ));
        // Remove the previous bucket. Old orphaned buckets are removed opportunistically.
        $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s AND option_name <> %s", $wpdb->esc_like('wpmu_csp_quota_') . '%', $name));
        return $updated === 1;
    }

    public function receive(\WP_REST_Request $request): \WP_REST_Response
    {
        if (!$this->enabled()) { return new \WP_REST_Response(null, 404); }
        $length = $request->get_header('content-length');
        if ($length && (int) $length > 16384) { return new \WP_REST_Response(null, 413); }
        $body = $request->get_body();
        if (strlen($body) > 16384) { return new \WP_REST_Response(null, 413); }
        $reports = self::parse($body);
        if (!$reports) { return new \WP_REST_Response(null, 400); }
        if (!$this->consumeQuota()) { return new \WP_REST_Response(null, 429); }
        $now = time();
        $existing = get_option(self::OPTION, []);
        $existing = is_array($existing) ? $existing : [];
        $existing = array_values(array_filter($existing, static fn($row) => is_array($row) && ($row['time'] ?? 0) >= $now - self::RETENTION));
        foreach ($reports as $report) { $report['time'] = $now; $existing[] = $report; }
        update_option(self::OPTION, array_slice($existing, -self::MAX_REPORTS), false);
        return new \WP_REST_Response(null, 204);
    }

    public function scheduleCleanup(): void
    {
        if (!wp_next_scheduled('wpmu_security_csp_cleanup')) {
            wp_schedule_event(time() + DAY_IN_SECONDS, 'daily', 'wpmu_security_csp_cleanup');
        }
    }

    public function cleanup(): void
    {
        $now = time();
        $reports = get_option(self::OPTION, []);
        if (!is_array($reports)) { return; }
        $kept = array_values(array_filter($reports, static fn($row) => is_array($row) && ($row['time'] ?? 0) >= $now - self::RETENTION));
        if ($kept !== $reports) { update_option(self::OPTION, $kept, false); }
    }

    public function registerPage(): void
    {
        add_options_page(__('Security reports', 'wpmu-security'), __('Security reports', 'wpmu-security'), 'manage_options', 'wpmu-csp-reports', [$this, 'render']);
    }

    public function render(): void
    {
        if (!current_user_can('manage_options')) { wp_die(esc_html__('Access denied.', 'wpmu-security')); }
        $reports = get_option(self::OPTION, []);
        $reports = is_array($reports) ? array_reverse($reports) : [];
        echo '<div class="wrap"><h1>' . esc_html__('Security reports', 'wpmu-security') . '</h1><p>' . esc_html__('Recent reports about blocked or potentially unsafe activity. Only the website address and type of problem are saved, not page paths, search terms or script contents. Up to 100 reports are kept for seven days.', 'wpmu-security') . '</p>';
        echo '<table class="widefat striped"><thead><tr><th>' . esc_html__('Received (UTC)', 'wpmu-security') . '</th><th>' . esc_html__('Rule', 'wpmu-security') . '</th><th>' . esc_html__('Website or activity', 'wpmu-security') . '</th></tr></thead><tbody>';
        $count = 0;
        foreach ($reports as $row) {
            if (!is_array($row) || ($row['time'] ?? 0) < time() - self::RETENTION) { continue; }
            echo '<tr><td>' . esc_html(gmdate('Y-m-d H:i:s', (int) $row['time'])) . '</td><td>' . esc_html($row['directive'] ?? '') . '</td><td>' . esc_html($row['blocked'] ?? '') . '</td></tr>'; $count++;
        }
        if (!$count) { echo '<tr><td colspan="3">' . esc_html__('No reports have been saved yet.', 'wpmu-security') . '</td></tr>'; }
        echo '</tbody></table><form method="post" action="' . esc_url(admin_url('admin-post.php')) . '"><input type="hidden" name="action" value="wpmu_clear_csp_reports">';
        wp_nonce_field('wpmu_clear_csp_reports');
        submit_button(__('Delete all reports', 'wpmu-security'), 'secondary');
        echo '</form></div>';
    }

    public function clear(): void
    {
        if (!current_user_can('manage_options')) { wp_die(esc_html__('Access denied.', 'wpmu-security')); }
        check_admin_referer('wpmu_clear_csp_reports');
        delete_option(self::OPTION);
        wp_safe_redirect(admin_url('options-general.php?page=wpmu-csp-reports'));
        exit;
    }
}
