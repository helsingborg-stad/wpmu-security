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
                'key' => 'field_security_frame_entries', 'label' => __('Allowed external origins', 'wpmu-security'),
                'name' => 'security_frame_ancestors_entries', 'type' => 'repeater', 'layout' => 'table',
                'button_label' => __('Add origin', 'wpmu-security'),
                'instructions' => __('Add an HTTP(S) origin for each site allowed to embed this site.', 'wpmu-security'),
                'conditional_logic' => [[['field' => 'field_security_frame_mode', 'operator' => '==', 'value' => 'custom']]],
                'sub_fields' => [[
                    'key' => 'field_security_frame_origin_url', 'label' => __('Origin URL', 'wpmu-security'),
                    'name' => 'origin', 'type' => 'url', 'required' => 1,
                    'instructions' => __('For example, https://partner.example. Do not include a path.', 'wpmu-security'),
                ]],
            ],
        ],
        'location' => [[['param' => 'options_page', 'operator' => '==', 'value' => 'wpmu-security-settings']]], 'position' => 'normal', 'active' => true,
    ]);
}
