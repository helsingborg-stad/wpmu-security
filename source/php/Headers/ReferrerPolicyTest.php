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
class ReferrerPolicyTest extends TestCase
{
    /** @dataProvider cases */
    public function testPolicy($configured, array $existing, array $expected): void
    {
        $GLOBALS['security_test_existing'] = $existing;
        $GLOBALS['security_test_output'] = [];
        $wp = new class($configured) extends FakeWpService {
            public function __construct(private $configured) {}
            public function applyFilters(string $hookName, mixed $value, mixed ...$args): mixed { return $this->configured ?? $value; }
        };
        (new ResponseSecurityHeaders($wp))->addHeaders();
        self::assertSame($expected, array_values(array_filter($GLOBALS['security_test_output'], fn($h) => str_starts_with($h, 'Referrer-Policy:'))));
    }
    public function cases(): array
    {
        return [
            'default' => [null, [], ['Referrer-Policy: origin']],
            'configured' => ['strict-origin-when-cross-origin', [], ['Referrer-Policy: strict-origin-when-cross-origin']],
            'invalid' => ["origin\r\nInjected: x", [], ['Referrer-Policy: origin']],
            'existing' => ['origin', ['referrer-policy: same-origin'], []],
        ];
    }
}
