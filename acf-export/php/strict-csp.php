<?php
if (function_exists('acf_add_local_field_group')) {
    acf_add_local_field_group([
        'key' => 'group_security_strict_csp', 'title' => __('Strict CSP rollout', 'wpmu-security'),
        'fields' => [
            ['key' => 'field_security_strict_mode', 'name' => 'security_strict_csp_mode', 'label' => __('Mode', 'wpmu-security'), 'type' => 'select',
                'instructions' => __('Start in report-only. Enforcement blocks inline scripts and eval and can break your site.', 'wpmu-security'),
                'choices' => ['' => __('Disabled (default)', 'wpmu-security'), 'report-only' => __('Report only', 'wpmu-security'), 'enforce' => __('Enforce', 'wpmu-security')], 'default_value' => '', 'return_format' => 'value'],
            ['key' => 'field_security_strict_nonce', 'name' => 'security_strict_csp_nonce', 'label' => __('Nonce-based strict CSP', 'wpmu-security'), 'type' => 'true_false', 'ui' => 1, 'default_value' => 0, 'instructions' => __('Trust WordPress-generated scripts with a fresh nonce and enable strict-dynamic. Disables page caching; test report-only and configure cache bypass at the edge.', 'wpmu-security')],
            ['key' => 'field_security_strict_endpoint', 'name' => 'security_strict_csp_endpoint', 'label' => __('Reporting endpoint', 'wpmu-security'), 'type' => 'url', 'instructions' => __('Optional HTTPS URL for CSP violation reports.', 'wpmu-security')],
            ['key' => 'field_security_strict_hashes', 'name' => 'security_strict_csp_hashes', 'label' => __('Approved inline script hashes', 'wpmu-security'), 'type' => 'repeater', 'layout' => 'table',
                'instructions' => __('Add only reviewed, stable inline scripts. Enter SHA-256 hashes without quotes. Inline event handlers require code changes.', 'wpmu-security'), 'button_label' => __('Add script hash', 'wpmu-security'),
                'sub_fields' => [['key' => 'field_security_strict_hash', 'name' => 'hash', 'label' => __('SHA-256 hash', 'wpmu-security'), 'type' => 'text', 'required' => 1]]],
        ],
        'location' => [[['param' => 'options_page', 'operator' => '==', 'value' => 'wpmu-security-settings']]], 'position' => 'normal', 'active' => true,
    ]);
}
