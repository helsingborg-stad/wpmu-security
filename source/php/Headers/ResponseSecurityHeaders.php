<?php

namespace WPMUSecurity\Headers;

use WpService\WpService;

class ResponseSecurityHeaders
{
    public function __construct(private WpService $wpService) {}

    public function addHooks(): void
    {
        $this->wpService->addAction('send_headers', [$this, 'addHeaders']);
    }

    public function addHeaders(): void
    {
        if (headers_sent()) {
            return;
        }

        $existingHeaders = array_map(
            static fn(string $header): string => strtolower(trim(explode(':', $header, 2)[0])),
            headers_list(),
        );

        $policy = $this->wpService->applyFilters('WPMUSecurity/Headers/ReferrerPolicy', 'origin');
        $validPolicies = ['no-referrer', 'no-referrer-when-downgrade', 'origin',
            'origin-when-cross-origin', 'same-origin', 'strict-origin',
            'strict-origin-when-cross-origin', 'unsafe-url'];
        if (!in_array($policy, $validPolicies, true)) {
            $policy = 'origin';
        }

        $defaults = [
            'Referrer-Policy' => $policy,
            'X-Content-Type-Options' => 'nosniff',
        ];

        // Opt in to avoid breaking existing cross-origin popup integrations.
        $coop = $this->wpService->applyFilters('WPMUSecurity/Headers/CrossOriginOpenerPolicy', '');
        if (in_array($coop, ['same-origin', 'same-origin-allow-popups', 'unsafe-none'], true)) {
            $defaults['Cross-Origin-Opener-Policy'] = $coop;
        }

        foreach ($defaults as $name => $value) {
            if (!in_array(strtolower($name), $existingHeaders, true)) {
                header("{$name}: {$value}");
            }
        }
    }
}
