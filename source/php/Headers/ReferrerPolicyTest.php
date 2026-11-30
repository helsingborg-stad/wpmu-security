<?php
namespace WPMUSecurity\Headers;
use PHPUnit\Framework\TestCase;
use WpService\Implementations\FakeWpService;
function headers_sent(): bool { return false; }
function headers_list(): array { return $GLOBALS['referrer_existing'] ?? []; }
function header(string $header): void { $GLOBALS['referrer_output'][] = $header; }
/** @runTestsInSeparateProcesses */
class ReferrerPolicyTest extends TestCase
{
    /** @dataProvider cases */
    public function testPolicy($configured, array $existing, array $expected): void
    {
        $GLOBALS['referrer_existing'] = $existing;
        $GLOBALS['referrer_output'] = [];
        $wp = new class($configured) extends FakeWpService {
            public function __construct(private $configured) {}
            public function applyFilters(string $hookName, mixed $value, mixed ...$args): mixed { return $this->configured ?? $value; }
        };
        (new ResponseSecurityHeaders($wp))->addHeaders();
        self::assertSame($expected, array_values(array_filter($GLOBALS['referrer_output'], fn($h) => str_starts_with($h, 'Referrer-Policy:'))));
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
