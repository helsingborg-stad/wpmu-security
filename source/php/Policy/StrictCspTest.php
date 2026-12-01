<?php
namespace WPMUSecurity\Policy;
use PHPUnit\Framework\TestCase;
use WpService\Implementations\FakeWpService;

class StrictCspTest extends TestCase
{
    public function testCandidateAndValidation(): void
    {
        $wp = new class extends FakeWpService {
            public array $config = [];
            public function applyFilters(string $hookName, mixed $value, mixed ...$args): mixed { return $this->config; }
        };
        $strict = new StrictCsp($wp);
        $policies = ['script-src' => ["'unsafe-inline'", "'unsafe-eval'", 'example.com'], 'style-src' => ["'unsafe-inline'"]];
        self::assertNull($strict->candidate($policies));
        $hash = 'sha256-' . base64_encode(hash('sha256', 'alert(1)', true));
        $wp->config = ['mode' => 'report-only', 'hashes' => [$hash, $hash], 'endpoint' => 'https://reports.example/csp'];
        $candidate = $strict->candidate($policies);
        self::assertSame(['example.com', "'" . $hash . "'"], $candidate['policies']['script-src']);
        self::assertSame(["'unsafe-inline'"], $candidate['policies']['style-src']);
        self::assertSame('report-only', $candidate['mode']);
        self::assertSame($candidate, $strict->candidate($policies)); // Stable across cached responses; no nonce.
        $wp->config = ['mode' => 'enforce'];
        self::assertSame(["'none'"], $strict->candidate(['script-src' => ["'unsafe-inline'", "'unsafe-eval'"]])['policies']['script-src']);
        $wp->config = ['mode' => 'enforce', 'hashes' => ['sha256-invalid']];
        self::assertNull($strict->candidate($policies));
        $wp->config = ['mode' => 'report-only', 'endpoint' => 'https://reports.example/;script-src'];
        self::assertNull($strict->candidate($policies));
        self::assertFalse(StrictCsp::validEndpoint('http://reports.example'));
    }
    public function testNoncePolicyOmitsDiscoveredHosts(): void
    {
        $wp = new class extends FakeWpService {
            public function applyFilters(string $hookName, mixed $value, mixed ...$args): mixed { return ['mode' => 'report-only', 'nonce_strict' => true]; }
        };
        $strict = new StrictCsp($wp);
        $policies = ['script-src' => ["'unsafe-inline'", "'unsafe-eval'", 'untrusted.example']];
        self::assertNull($strict->candidate($policies));
        $nonce = base64_encode(random_bytes(16));
        $candidate = $strict->candidate($policies, $nonce);
        self::assertSame(["'nonce-" . $nonce . "'", "'strict-dynamic'"], $candidate['policies']['script-src']);
        self::assertNull($strict->candidate($policies, 'invalid'));
        self::assertNotSame($nonce, base64_encode(random_bytes(16)));
    }

}
