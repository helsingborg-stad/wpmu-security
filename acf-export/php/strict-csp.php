<?php
if (function_exists('acf_add_local_field_group')) {
    acf_add_local_field_group([
        'key' => 'group_security_strict_csp', 'title' => __('Additional script protection (strict CSP)', 'wpmu-security'),
        'fields' => [
            ['key' => 'field_security_strict_mode', 'name' => 'security_strict_csp_mode', 'label' => __('How should this protection work?', 'wpmu-security'), 'type' => 'select',
                'instructions' => __('This optional protection applies tighter rules to scripts. It is off by default, so the existing protection continues unchanged. Start with reports only and test the site before blocking anything.', 'wpmu-security'),
                'choices' => ['' => __('Off (default)', 'wpmu-security'), 'report-only' => __('Reports only (do not block)', 'wpmu-security'), 'enforce' => __('Block unsafe activity', 'wpmu-security')], 'default_value' => '', 'return_format' => 'value'],
            ['key' => 'field_security_strict_nonce', 'name' => 'security_strict_csp_nonce', 'label' => __('Use stronger script verification', 'wpmu-security'), 'type' => 'true_false', 'ui' => 1, 'default_value' => 0, 'instructions' => __('Advanced: give approved scripts a unique pass for each page load. This requires page-cache changes and can break scripts. Ask a site administrator to configure and test caching before turning it on.', 'wpmu-security')],
            ['key' => 'field_security_strict_reporting', 'name' => 'security_strict_csp_reporting', 'label' => __('Save reports in WordPress', 'wpmu-security'), 'type' => 'true_false', 'ui' => 1, 'default_value' => 0, 'instructions' => __('When on, reports are saved under Settings → Security reports. This requires HTTPS. Reports only mode still shows problems in the browser developer tools when saving is off.', 'wpmu-security')],
            ['key' => 'field_security_strict_hashes', 'name' => 'security_strict_csp_hashes', 'label' => __('Approved script fingerprints', 'wpmu-security'), 'type' => 'repeater', 'layout' => 'table',
                'instructions' => __('Advanced: add a fingerprint (SHA-256 hash) for each reviewed inline script that must be allowed. If the script changes, its fingerprint must also change. Ask a developer for help.', 'wpmu-security'), 'button_label' => __('Add a fingerprint', 'wpmu-security'),
                'sub_fields' => [['key' => 'field_security_strict_hash', 'name' => 'hash', 'label' => __('Script fingerprint (SHA-256)', 'wpmu-security'), 'type' => 'text', 'required' => 1]]],
        ],
        'location' => [[['param' => 'options_page', 'operator' => '==', 'value' => 'wpmu-security-settings']]], 'position' => 'normal', 'active' => true,
    ]);
}
