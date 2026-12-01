<?php
if (function_exists('acf_add_local_field_group')) {
    acf_add_local_field_group([
        'key' => 'group_security_coop',
        'title' => __('Separate browser windows', 'wpmu-security'),
        'fields' => [[
            'key' => 'field_security_coop_policy',
            'label' => __('Protection for other browser windows', 'wpmu-security'),
            'name' => 'security_coop_policy',
            'type' => 'select',
            'instructions' => __('Choose whether pages opened by this site can communicate with it. Stronger protection can stop sign-in or payment popups from working. Test those flows after changing this setting.', 'wpmu-security'),
            'choices' => [
                '' => __('Off (default)', 'wpmu-security'),
                'same-origin' => __('Only this site', 'wpmu-security'),
                'same-origin-allow-popups' => __('Only this site; allow popups', 'wpmu-security'),
                'unsafe-none' => __('Allow communication with other sites', 'wpmu-security'),
            ],
            'default_value' => '',
            'return_format' => 'value',
        ]],
        'location' => [[['param' => 'options_page', 'operator' => '==', 'value' => 'wpmu-security-settings']]],
        'position' => 'normal',
        'active' => true,
    ]);
}
