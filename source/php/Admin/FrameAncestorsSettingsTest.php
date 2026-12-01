<?php
namespace WPMUSecurity\Admin;
use PHPUnit\Framework\TestCase;
use WpService\Implementations\FakeWpService;
use AcfService\Implementations\FakeAcfService;
class FrameAncestorsSettingsTest extends TestCase
{
    public function testModesAndSavedOrigins(): void
    {
        $acf = new class extends FakeAcfService {
            public array $values = [];
            public function getField(string $selector, int|false|string $postId = false, bool $formatValue = true, bool $escapeHtml = false) { return $this->values[$selector] ?? false; }
        };
        $wp = new class extends FakeWpService {
            public function __(string $text, string $domain = 'default'): string { return $text; }
            public function addAction(string $hookName, callable $callback, int $priority = 10, int $acceptedArgs = 1): true { return true; }
            public function addFilter(string $hookName, callable $callback, int $priority = 10, int $acceptedArgs = 1): true { return true; }
        };
        $settings = new Settings($wp, $acf);
        $settings->addHooks(); // Ensures the registered callbacks are callable.
        self::assertSame(['existing'], $settings->frameAncestors(['existing']));
        $acf->values['security_frame_ancestors_mode'] = 'none';
        self::assertSame(["'none'"], $settings->frameAncestors([]));
        $acf->values['security_frame_ancestors_mode'] = 'custom';
        $acf->values['security_frame_ancestors_entries'] = [['origin' => 'https://partner.example/'], ['origin' => 'https://other.example:8443'], ['origin' => 'https://bad.example/path']];
        self::assertSame(["'self'", 'https://partner.example', 'https://other.example:8443'], $settings->frameAncestors([]));
        self::assertTrue($settings->validateFrameOrigin(true, 'https://partner.example/', [], ''));
        self::assertNotTrue($settings->validateFrameOrigin(true, 'https://partner.example/path', [], ''));
        self::assertNotTrue($settings->validateFrameOrigin(true, 'https://user:pass@partner.example', [], ''));
        self::assertNotTrue($settings->validateFrameOrigin(true, 'https://partner.example?query=1', [], ''));
        self::assertNotTrue($settings->validateFrameOrigin(true, 'not a URL', [], ''));
    }
}
