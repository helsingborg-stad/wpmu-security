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
        $wp = new class extends FakeWpService { public function __(string $text, string $domain = 'default'): string { return $text; } };
        $settings = new Settings($wp, $acf);
        self::assertSame(['existing'], $settings->frameAncestors(['existing']));
        $acf->values['security_frame_ancestors_mode'] = 'none';
        self::assertSame(["'none'"], $settings->frameAncestors([]));
        $acf->values['security_frame_ancestors_mode'] = 'custom';
        $acf->values['security_frame_ancestors_origins'] = "https://partner.example\nhttps://other.example:8443";
        self::assertSame(["'self'", 'https://partner.example', 'https://other.example:8443'], $settings->frameAncestors([]));
        self::assertTrue($settings->validateFrameOrigins(true, "https://partner.example\n", [], ''));
        self::assertNotTrue($settings->validateFrameOrigins(true, 'https://partner.example/path', [], ''));
    }
}
