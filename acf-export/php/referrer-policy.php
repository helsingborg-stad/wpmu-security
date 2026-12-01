<?php
if (function_exists('acf_add_local_field_group')) {
    acf_add_local_field_group([
        'key' => 'group_security_referrer',
        'title' => __('Referrer Policy', 'wpmu-security'),
        'fields' => [[
            'key' => 'field_security_referrer_policy', 'label' => __('Referrer information', 'wpmu-security'),
            'name' => 'security_referrer_policy', 'type' => 'select',
            'instructions' => __('The default sends the origin only. A server, proxy or CDN may override this setting; check actual responses after changing it.', 'wpmu-security'),
            'choices' => [
                '' => __('Existing default (origin)', 'wpmu-security'),
                'no-referrer' => __('Never send a referrer', 'wpmu-security'),
                'same-origin' => __('Same origin only', 'wpmu-security'),
                'origin' => __('Origin only', 'wpmu-security'),
                'strict-origin' => __('Origin, except HTTPS to HTTP', 'wpmu-security'),
                'strict-origin-when-cross-origin' => __('Full URL on same origin; origin across origins, except HTTPS to HTTP', 'wpmu-security'),
                'origin-when-cross-origin' => __('Full URL on same origin; origin across origins', 'wpmu-security'),
                'no-referrer-when-downgrade' => __('Full URL, except HTTPS to HTTP', 'wpmu-security'),
                'unsafe-url' => __('Always send the full URL (less private)', 'wpmu-security'),
            ],
            'default_value' => '', 'return_format' => 'value',
        ]],
        'location' => [[['param' => 'options_page', 'operator' => '==', 'value' => 'wpmu-security-settings']]], 'position' => 'normal', 'active' => true,
    ]);
}
