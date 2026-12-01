<?php
if (function_exists('acf_add_local_field_group')) {
    acf_add_local_field_group([
        'key' => 'group_security_coop',
        'title' => __('Cross-Origin Opener Policy', 'wpmu-security'),
        'fields' => [[
            'key' => 'field_security_coop_policy',
            'label' => __('Window isolation', 'wpmu-security'),
            'name' => 'security_coop_policy',
            'type' => 'select',
            'instructions' => __('Same origin can break sign-in and payment popups. Allow popups is not limited to selected domains. A server or CDN may override this setting.', 'wpmu-security'),
            'choices' => [
                '' => __('Disabled (default)', 'wpmu-security'),
                'same-origin' => __('Same origin', 'wpmu-security'),
                'same-origin-allow-popups' => __('Same origin, allow popups', 'wpmu-security'),
                'unsafe-none' => __('No isolation (unsafe-none)', 'wpmu-security'),
            ],
            'default_value' => '',
            'return_format' => 'value',
        ]],
        'location' => [[['param' => 'options_page', 'operator' => '==', 'value' => 'wpmu-security-settings']]],
        'position' => 'normal',
        'active' => true,
    ]);
}
