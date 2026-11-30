<?php
namespace WPMUSecurity\Policy;
use PHPUnit\Framework\TestCase;
use WpService\Implementations\FakeWpService;
class FrameAncestorsTest extends TestCase
{
    /** @dataProvider cases */
    public function testAncestors(array $ancestors, string $expected): void
    {
        $wp = new class($ancestors) extends FakeWpService {
            public function __construct(private array $ancestors) {}
            public function applyFilters(string $hookName, mixed $value, mixed ...$args): mixed { return $this->ancestors; }
        };
        $header = (new ContentSecurityPolicy($wp))->createCategorizedCspHeader(['script-src' => ["'self'"]]);
        self::assertStringContainsString("script-src 'self'", $header);
        if ($expected === '') { self::assertStringNotContainsString('frame-ancestors', $header); }
        else { self::assertStringContainsString($expected, $header); }
    }
    public function cases(): array
    {
        return [
            'default' => [[], ''],
            'same origin' => [["'self'"], "frame-ancestors 'self'"],
            'partners' => [["'self'", 'https://partner.example:443'], "frame-ancestors 'self' https://partner.example:443"],
            'none' => [["'none'"], "frame-ancestors 'none'"],
            'conflict' => [["'none'", "'self'"], ''],
            'injection' => [['https://example.com; script-src *'], ''],
        ];
    }
}
