<?php

namespace WPMUSecurity\Admin;

use AcfService\Implementations\FakeAcfService;
use PHPUnit\Framework\TestCase;
use WpService\Implementations\FakeWpService;

class ApiRateLimitSettingsTest extends TestCase
{
    public function testSettingsPreserveDefaultsAndUseValidSavedIntegers(): void
    {
        $acf = new class extends FakeAcfService {
            public array $values = [];
            public function getField(string $selector, int|false|string $postId = false, bool $formatValue = true, bool $escapeHtml = false) { return $this->values[$selector] ?? false; }
        };
        $wp = new class extends FakeWpService {
            public array $filters = [];
            public function addAction(string $hookName, callable $callback, int $priority = 10, int $acceptedArgs = 1): true { return true; }
            public function addFilter(string $hookName, callable $callback, int $priority = 10, int $acceptedArgs = 1): true { $this->filters[$hookName] = $callback; return true; }
        };
        $settings = new Settings($wp, $acf);
        $settings->addHooks();
        $cases = [
            ['WPSecurity/RateLimit/Api/GET/MaxRequests', 'security_api_read_limit', 600, '123'],
            ['WPSecurity/RateLimit/Api/GET/TimeWindow', 'security_api_read_window', 300, '90'],
            ['WPSecurity/RateLimit/Api/POST/MaxRequests', 'security_api_write_limit', 50, '17'],
            ['WPSecurity/RateLimit/Api/POST/TimeWindow', 'security_api_write_window', 300, '45'],
        ];
        foreach ($cases as [$hook, $field, $default, $saved]) {
            self::assertArrayHasKey($hook, $wp->filters);
            self::assertSame($default, $wp->filters[$hook]($default));
            $acf->values[$field] = $saved;
            self::assertSame((int) $saved, $wp->filters[$hook]($default));
            foreach (['0', '-1', '1.5', '9999999999999999999999', 'invalid'] as $invalid) {
                $acf->values[$field] = $invalid;
                self::assertSame($default, $wp->filters[$hook]($default));
            }
        }
    }
}
