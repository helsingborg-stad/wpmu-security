<?php
namespace WPMUSecurity\Policy;
use PHPUnit\Framework\TestCase;
use WpService\Implementations\FakeWpService;
class TrustedTypesTest extends TestCase
{
    public function testModesAndValidation(): void
    {
        $wp = new class extends FakeWpService {
            public array $config = [];
            public function applyFilters(string $hookName, mixed $value, mixed ...$args): mixed { return $this->config; }
            public function addAction(string $hookName, callable $callback, int $priority = 10, int $acceptedArgs = 1): true { return true; }
        };
        $policy = new TrustedTypes($wp);
        $policy->addHooks();
        self::assertNull($policy->header());
        $wp->config = ['mode' => 'report-only', 'policies' => ['app', 'app', 'editor'], 'endpoint' => 'https://reports.example/csp'];
        self::assertSame(['Content-Security-Policy-Report-Only', "require-trusted-types-for 'script'; trusted-types app editor; report-uri https://reports.example/csp"], $policy->header());
        $wp->config = ['mode' => 'enforce'];
        self::assertSame(['Content-Security-Policy', "require-trusted-types-for 'script'"], $policy->header());
        $wp->config = ['mode' => 'enforce', 'policies' => ["app; script-src *"]];
        self::assertNull($policy->header());
        $wp->config = ['mode' => 'report-only', 'endpoint' => "https://reports.example/;script-src"];
        self::assertNull($policy->header());
        $wp->config = ['mode' => 'enforce', 'endpoint' => 'http://reports.example/'];
        self::assertNull($policy->header());
    }
}
