<?php
if (function_exists('acf_add_local_field_group')) {
    acf_add_local_field_group([
        'key' => 'group_security_api_rate_limits',
        'title' => __('Limit automated requests', 'wpmu-security'),
        'fields' => [
            [
                'key' => 'field_security_api_limits_info', 'type' => 'message', 'label' => '', 'name' => '',
                'message' => __('Limit how often a visitor or service can request information or send changes through the site’s API. Limits apply separately to each API address and visitor. Editors are exempt. These limits require a persistent object cache; ask a site administrator to check it. Leave a field empty to keep its current default. OPTIONS requests count against both limits.', 'wpmu-security'),
            ],
            [
                'key' => 'field_security_api_read_limit', 'label' => __('Reading information: maximum requests', 'wpmu-security'),
                'name' => 'security_api_read_limit', 'type' => 'number', 'min' => 1, 'max' => 1000000, 'step' => 1,
                'placeholder' => '600', 'instructions' => __('Default: 600 requests to each API address.', 'wpmu-security'),
            ],
            [
                'key' => 'field_security_api_read_window', 'label' => __('Reading information: time period (seconds)', 'wpmu-security'),
                'name' => 'security_api_read_window', 'type' => 'number', 'min' => 1, 'max' => 604800, 'step' => 1,
                'placeholder' => '300', 'instructions' => __('Default: 300 seconds (5 minutes).', 'wpmu-security'),
            ],
            [
                'key' => 'field_security_api_write_limit', 'label' => __('Sending changes: maximum requests', 'wpmu-security'),
                'name' => 'security_api_write_limit', 'type' => 'number', 'min' => 1, 'max' => 1000000, 'step' => 1,
                'placeholder' => '50', 'instructions' => __('Default: 50 requests to each API address.', 'wpmu-security'),
            ],
            [
                'key' => 'field_security_api_write_window', 'label' => __('Sending changes: time period (seconds)', 'wpmu-security'),
                'name' => 'security_api_write_window', 'type' => 'number', 'min' => 1, 'max' => 604800, 'step' => 1,
                'placeholder' => '300', 'instructions' => __('Default: 300 seconds (5 minutes).', 'wpmu-security'),
            ],
        ],
        'location' => [[['param' => 'options_page', 'operator' => '==', 'value' => 'wpmu-security-settings']]],
        'position' => 'normal', 'active' => true,
    ]);
}
