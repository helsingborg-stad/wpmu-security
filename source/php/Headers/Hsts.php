<?php

namespace WPMUSecurity\Headers;

use WpService\WpService;
use WPMUSecurity\Config;

class Hsts
{
    public function __construct(private WpService $wpService, private Config $config) {}

    public function addHooks(): void
    {
        $this->wpService->addAction('send_headers', [$this, 'addHstsHeader']);
    }

    public function addHstsHeader(): void
    {
        if (!$this->wpService->isSsl() || headers_sent()) {
            return;
        }

        foreach (headers_list() as $header) {
            if (strtolower(trim(explode(':', $header, 2)[0])) === 'strict-transport-security') {
                return;
            }
        }

        $value = 'max-age=' . $this->config->getHstsMaxAge();
        if ($this->config->getHstsIncludeSubDomains()) {
            $value .= '; includeSubDomains';
        }
        header('Strict-Transport-Security: ' . $value);
    }
}
