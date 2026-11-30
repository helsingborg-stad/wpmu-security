<?php

namespace WPMUSecurity\Headers;

use PHPUnit\Framework\TestCase;
use WpService\Implementations\FakeWpService;

if (!function_exists(__NAMESPACE__ . chr(92) . 'headers_sent')) {
    function headers_sent(): bool { return false; }
    function headers_list(): array { return $GLOBALS['security_test_existing'] ?? []; }
    function header(string $header): void { $GLOBALS['security_test_output'][] = $header; }
}

/** @runTestsInSeparateProcesses */
class ResponseSecurityHeadersTest extends TestCase
{
    /** @dataProvider cases */
    public function testCoop(string $value, array $existing, array $expected): void
    {
        $GLOBALS['security_test_existing'] = $existing;
        $GLOBALS['security_test_output'] = [];
        $wp = new class($value) extends FakeWpService {
            public function __construct(private string $value) {}
            public function applyFilters(string $hookName, mixed $value, mixed ...$args): mixed { return $this->value; }
        };
        (new ResponseSecurityHeaders($wp))->addHeaders();
        self::assertSame($expected, array_values(array_filter($GLOBALS['security_test_output'], fn($header) => str_starts_with($header, 'Cross-Origin-Opener-Policy:'))));
    }

    public function cases(): array
    {
        return [
            'disabled' => ['', [], []],
            'isolation' => ['same-origin', [], ['Cross-Origin-Opener-Policy: same-origin']],
            'popups' => ['same-origin-allow-popups', [], ['Cross-Origin-Opener-Policy: same-origin-allow-popups']],
            'opt out' => ['unsafe-none', [], ['Cross-Origin-Opener-Policy: unsafe-none']],
            'invalid' => ["same-origin\r\nInjected: yes", [], []],
            'existing' => ['same-origin', ['cross-origin-opener-policy: unsafe-none'], []],
        ];
    }
}
