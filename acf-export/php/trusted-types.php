<?php
if (function_exists('acf_add_local_field_group')) {
    acf_add_local_field_group([
        'key' => 'group_security_trusted_types', 'title' => __('Trusted Types', 'wpmu-security'),
        'fields' => [
            ['key' => 'field_security_tt_mode', 'name' => 'security_trusted_types_mode', 'label' => __('Mode', 'wpmu-security'), 'type' => 'select',
                'instructions' => __('Enforcement can break scripts and editing. Start with report-only and verify all integrations before enforcing.', 'wpmu-security'),
                'choices' => ['' => __('Disabled (default)', 'wpmu-security'), 'report-only' => __('Report only', 'wpmu-security'), 'enforce' => __('Enforce', 'wpmu-security')], 'default_value' => '', 'return_format' => 'value'],
            ['key' => 'field_security_tt_reporting', 'name' => 'security_trusted_types_reporting', 'label' => __('Collect violation reports', 'wpmu-security'), 'type' => 'true_false', 'ui' => 1, 'default_value' => 0, 'instructions' => __('Optionally store reports in Settings → CSP Reports. Requires HTTPS.', 'wpmu-security')],
            ['key' => 'field_security_tt_policies', 'name' => 'security_trusted_types_policies', 'label' => __('Allowed policy names', 'wpmu-security'), 'type' => 'repeater', 'layout' => 'table',
                'instructions' => __('Leave empty to allow policy names without restriction. This does not create a policy.', 'wpmu-security'), 'button_label' => __('Add policy name', 'wpmu-security'),
                'sub_fields' => [['key' => 'field_security_tt_name', 'name' => 'name', 'label' => __('Policy name', 'wpmu-security'), 'type' => 'text', 'required' => 1]]],
        ],
        'location' => [[['param' => 'options_page', 'operator' => '==', 'value' => 'wpmu-security-settings']]], 'position' => 'normal', 'active' => true,
    ]);
}
