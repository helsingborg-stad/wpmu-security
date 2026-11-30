<?php

namespace WPMUSecurity\Headers;

use PHPUnit\Framework\TestCase;
use WPMUSecurity\Config;
use WpService\Implementations\FakeWpService;

function headers_sent(): bool { return false; }
function headers_list(): array { return $GLOBALS['hsts_test_existing'] ?? []; }
function header(string $header): void { $GLOBALS['hsts_test_output'][] = $header; }

/** @runTestsInSeparateProcesses */
class HstsTest extends TestCase
{
    /** @dataProvider cases */
    public function testRequestSecurityAndConfiguration(bool $ssl, int $age, bool $subdomains, array $existing, array $expected): void
    {
        $GLOBALS['hsts_test_existing'] = $existing;
        $GLOBALS['hsts_test_output'] = [];
        $wp = new class($ssl, $age, $subdomains) extends FakeWpService {
            public function __construct(private bool $ssl, private int $age, private bool $subdomains) {}
            public function isSsl(): bool { return $this->ssl; }
            public function applyFilters(string $hookName, mixed $value, mixed ...$args): mixed {
                return str_ends_with($hookName, 'GetHstsMaxAge') ? $this->age : $this->subdomains;
            }
        };
        (new Hsts($wp, new Config('WPMUSecurity/Config/', $wp)))->addHstsHeader();
        self::assertSame($expected, $GLOBALS['hsts_test_output']);
    }

    public function cases(): array
    {
        return [
            'HTTP' => [false, 31536000, false, [], []],
            'HTTPS' => [true, 31536000, false, [], ['Strict-Transport-Security: max-age=31536000']],
            'configured' => [true, 600, true, [], ['Strict-Transport-Security: max-age=600; includeSubDomains']],
            'existing' => [true, 600, true, ['strict-transport-security: max-age=10'], []],
        ];
    }
}
