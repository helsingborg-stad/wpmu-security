<?php
if (function_exists('acf_add_local_field_group')) {
    acf_add_local_field_group([
        'key' => 'group_security_frame_ancestors',
        'title' => __('Embedding protection', 'wpmu-security'),
        'fields' => [
            [
                'key' => 'field_security_frame_mode', 'label' => __('Who can embed this site?', 'wpmu-security'),
                'name' => 'security_frame_ancestors_mode', 'type' => 'select',
                'instructions' => __('The policy applies when the theme generates a CSP. Other CSP or X-Frame-Options headers can restrict embedding further.', 'wpmu-security'),
                'choices' => ['' => __('Unchanged (default)', 'wpmu-security'), 'none' => __('Nobody', 'wpmu-security'), 'self' => __('Same origin only', 'wpmu-security'), 'custom' => __('Same origin and selected external origins', 'wpmu-security')],
                'default_value' => '', 'return_format' => 'value',
            ],
            [
                'key' => 'field_security_frame_origins', 'label' => __('Allowed external origins', 'wpmu-security'),
                'name' => 'security_frame_ancestors_origins', 'type' => 'textarea', 'rows' => 3,
                'instructions' => __('One HTTP(S) origin per line, e.g. https://partner.example. Do not include a path.', 'wpmu-security'),
                'conditional_logic' => [[['field' => 'field_security_frame_mode', 'operator' => '==', 'value' => 'custom']]],
            ],
        ],
        'location' => [[['param' => 'options_page', 'operator' => '==', 'value' => 'wpmu-security-settings']]], 'position' => 'normal', 'active' => true,
    ]);
}
