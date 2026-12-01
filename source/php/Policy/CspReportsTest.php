<?php
namespace WPMUSecurity\Policy;
use PHPUnit\Framework\TestCase;

class CspReportsTest extends TestCase
{
    public function testParsesLegacyAndModernReportsWithoutPrivateData(): void
    {
        $legacy = json_encode(['csp-report' => ['document-uri' => 'https://site.example/private?token=secret', 'effective-directive' => 'script-src-elem', 'blocked-uri' => 'https://cdn.example:8443/private.js?key=secret', 'script-sample' => 'secret']]);
        self::assertSame([['directive' => 'script-src-elem', 'blocked' => 'https://cdn.example:8443']], CspReports::parse($legacy));
        $modern = json_encode([['type' => 'csp-violation', 'body' => ['effectiveDirective' => 'require-trusted-types-for', 'blockedURL' => 'trusted-types-sink']]]);
        self::assertSame([['directive' => 'require-trusted-types-for', 'blocked' => 'trusted-types-sink']], CspReports::parse($modern));
        self::assertSame([], CspReports::parse('{bad'));
        self::assertSame([], CspReports::parse(str_repeat('a', 16385)));
        self::assertSame([], CspReports::parse('{"csp-report":{"effective-directive":"script-src; injected"}}'));
        $many = array_fill(0, 10, ['type' => 'csp-violation', 'body' => ['effectiveDirective' => 'script-src']]);
        self::assertCount(5, CspReports::parse(json_encode($many)));
    }
    public function testCollectionIsOptInAndUsesOnlyNativeHttpsEndpoint(): void
    {
        $native = 'https://site.example/wp-json/wpmu-security/v1/csp-reports';
        self::assertSame(['mode' => 'report-only'], CspReports::selectEndpoint(['mode' => 'report-only', 'endpoint' => 'https://external.example'], $native));
        self::assertSame(['mode' => 'report-only', 'reporting' => true, 'endpoint' => $native], CspReports::selectEndpoint(['mode' => 'report-only', 'reporting' => true, 'endpoint' => 'https://external.example'], $native));
        self::assertSame(['mode' => 'report-only', 'reporting' => true], CspReports::selectEndpoint(['mode' => 'report-only', 'reporting' => true], 'http://site.example/csp'));
        self::assertSame(['mode' => '', 'reporting' => true], CspReports::selectEndpoint(['mode' => '', 'reporting' => true], $native));
    }

}
