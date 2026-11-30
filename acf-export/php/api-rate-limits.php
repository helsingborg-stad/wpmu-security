<?php
if (function_exists('acf_add_local_field_group')) {
    acf_add_local_field_group([
        'key' => 'group_security_api_rate_limits',
        'title' => __('REST API rate limits', 'wpmu-security'),
        'fields' => [
            [
                'key' => 'field_security_api_limits_info', 'type' => 'message', 'label' => '', 'name' => '',
                'message' => __('Limits apply per route and client identifier. Users who can edit posts are exempt. OPTIONS requests are checked by both limits. A persistent object cache is required. Leave a field blank to keep the existing default or PHP filter value.', 'wpmu-security'),
            ],
            [
                'key' => 'field_security_api_read_limit', 'label' => __('GET: maximum requests', 'wpmu-security'),
                'name' => 'security_api_read_limit', 'type' => 'number', 'min' => 1, 'max' => 1000000, 'step' => 1,
                'placeholder' => '600', 'instructions' => __('Default: 600 requests per route.', 'wpmu-security'),
            ],
            [
                'key' => 'field_security_api_read_window', 'label' => __('GET: time window in seconds', 'wpmu-security'),
                'name' => 'security_api_read_window', 'type' => 'number', 'min' => 1, 'max' => 604800, 'step' => 1,
                'placeholder' => '300', 'instructions' => __('Default: 300 seconds.', 'wpmu-security'),
            ],
            [
                'key' => 'field_security_api_write_limit', 'label' => __('POST/PUT: maximum requests', 'wpmu-security'),
                'name' => 'security_api_write_limit', 'type' => 'number', 'min' => 1, 'max' => 1000000, 'step' => 1,
                'placeholder' => '50', 'instructions' => __('Default: 50 requests per route.', 'wpmu-security'),
            ],
            [
                'key' => 'field_security_api_write_window', 'label' => __('POST/PUT: time window in seconds', 'wpmu-security'),
                'name' => 'security_api_write_window', 'type' => 'number', 'min' => 1, 'max' => 604800, 'step' => 1,
                'placeholder' => '300', 'instructions' => __('Default: 300 seconds.', 'wpmu-security'),
            ],
        ],
        'location' => [[['param' => 'options_page', 'operator' => '==', 'value' => 'wpmu-security-settings']]],
        'position' => 'normal', 'active' => true,
    ]);
}
