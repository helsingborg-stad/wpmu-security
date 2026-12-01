<?php
if (function_exists('acf_add_local_field_group')) {
    acf_add_local_field_group([
        'key' => 'group_security_frame_ancestors',
        'title' => __('Allow other sites to display this site', 'wpmu-security'),
        'fields' => [
            [
                'key' => 'field_security_frame_mode', 'label' => __('Which sites may display this site in a frame?', 'wpmu-security'),
                'name' => 'security_frame_ancestors_mode', 'type' => 'select',
                'instructions' => __('Choose which websites may display this site inside a frame. Other server security settings can also block this, so test the result after making changes.', 'wpmu-security'),
                'choices' => ['' => __('Keep current setting (default)', 'wpmu-security'), 'none' => __('No sites', 'wpmu-security'), 'self' => __('Only this site', 'wpmu-security'), 'custom' => __('This site and selected other sites', 'wpmu-security')],
                'default_value' => '', 'return_format' => 'value',
            ],
            [
                'key' => 'field_security_frame_entries', 'label' => __('Other sites allowed to display this site', 'wpmu-security'),
                'name' => 'security_frame_ancestors_entries', 'type' => 'repeater', 'layout' => 'table',
                'button_label' => __('Add a site', 'wpmu-security'),
                'instructions' => __('Add one website address per row, including https://. Only that exact address and port are allowed.', 'wpmu-security'),
                'conditional_logic' => [[['field' => 'field_security_frame_mode', 'operator' => '==', 'value' => 'custom']]],
                'sub_fields' => [[
                    'key' => 'field_security_frame_origin_url', 'label' => __('Website address', 'wpmu-security'),
                    'name' => 'origin', 'type' => 'url', 'required' => 1,
                    'instructions' => __('For example, https://partner.example. Do not add a page path, query or login details.', 'wpmu-security'),
                ]],
            ],
        ],
        'location' => [[['param' => 'options_page', 'operator' => '==', 'value' => 'wpmu-security-settings']]], 'position' => 'normal', 'active' => true,
    ]);
}
