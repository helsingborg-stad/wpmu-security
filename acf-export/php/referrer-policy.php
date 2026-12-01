<?php
if (function_exists('acf_add_local_field_group')) {
    acf_add_local_field_group([
        'key' => 'group_security_referrer',
        'title' => __('Information shared when visitors follow links', 'wpmu-security'),
        'fields' => [[
            'key' => 'field_security_referrer_policy', 'label' => __('Information shared with the next site', 'wpmu-security'),
            'name' => 'security_referrer_policy', 'type' => 'select',
            'instructions' => __('Choose how much of the current page address is shared when a visitor follows a link. The default shares only this site’s address. Other server settings may change the result.', 'wpmu-security'),
            'choices' => [
                '' => __('Default: share this site’s address', 'wpmu-security'),
                'no-referrer' => __('Do not share an address', 'wpmu-security'),
                'same-origin' => __('Only with this site', 'wpmu-security'),
                'origin' => __('Share only this site’s address', 'wpmu-security'),
                'strict-origin' => __('Share this site’s address, except with less secure sites', 'wpmu-security'),
                'strict-origin-when-cross-origin' => __('Full page address within this site; site address with other secure sites', 'wpmu-security'),
                'origin-when-cross-origin' => __('Full page address within this site; site address with other sites', 'wpmu-security'),
                'no-referrer-when-downgrade' => __('Full page address, except with less secure sites', 'wpmu-security'),
                'unsafe-url' => __('Always share the full page address (less private)', 'wpmu-security'),
            ],
            'default_value' => '', 'return_format' => 'value',
        ]],
        'location' => [[['param' => 'options_page', 'operator' => '==', 'value' => 'wpmu-security-settings']]], 'position' => 'normal', 'active' => true,
    ]);
}
