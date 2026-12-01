<?php
if (function_exists('acf_add_local_field_group')) {
    acf_add_local_field_group([
        'key' => 'group_security_trusted_types', 'title' => __('Protect against unsafe scripts (Trusted Types)', 'wpmu-security'),
        'fields' => [
            ['key' => 'field_security_tt_mode', 'name' => 'security_trusted_types_mode', 'label' => __('How should this protection work?', 'wpmu-security'), 'type' => 'select',
                'instructions' => __('This optional protection can prevent unsafe changes to pages. Start with reports only, then test editing and connected services before blocking anything.', 'wpmu-security'),
                'choices' => ['' => __('Off (default)', 'wpmu-security'), 'report-only' => __('Reports only (do not block)', 'wpmu-security'), 'enforce' => __('Block unsafe activity', 'wpmu-security')], 'default_value' => '', 'return_format' => 'value'],
            ['key' => 'field_security_tt_reporting', 'name' => 'security_trusted_types_reporting', 'label' => __('Save reports in WordPress', 'wpmu-security'), 'type' => 'true_false', 'ui' => 1, 'default_value' => 0, 'instructions' => __('When on, reports are saved under Settings → Security reports. This requires HTTPS. Reports only mode still shows problems in the browser developer tools when saving is off.', 'wpmu-security')],
            ['key' => 'field_security_tt_policies', 'name' => 'security_trusted_types_policies', 'label' => __('Approved policy names', 'wpmu-security'), 'type' => 'repeater', 'layout' => 'table',
                'instructions' => __('Advanced: list the names your site’s scripts use. Leave empty to allow any name. Adding a name does not create a policy.', 'wpmu-security'), 'button_label' => __('Add policy name', 'wpmu-security'),
                'sub_fields' => [['key' => 'field_security_tt_name', 'name' => 'name', 'label' => __('Policy name', 'wpmu-security'), 'type' => 'text', 'required' => 1]]],
        ],
        'location' => [[['param' => 'options_page', 'operator' => '==', 'value' => 'wpmu-security-settings']]], 'position' => 'normal', 'active' => true,
    ]);
}
