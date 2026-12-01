<?php
namespace WPMUSecurity\Admin;
use PHPUnit\Framework\TestCase;
use WpService\Implementations\FakeWpService;
use AcfService\Implementations\FakeAcfService;
class CoopSettingsTest extends TestCase
{
    public function testSavedValueAndUnsetDefault(): void
    {
        $acf = new class extends FakeAcfService {
            public $value = false;
            public function getField(string $selector, int|false|string $postId = false, bool $formatValue = true, bool $escapeHtml = false) { return $this->value; }
        };
        $settings = new Settings(new FakeWpService(), $acf);
        self::assertSame('same-origin', $settings->coopPolicy('same-origin'));
        $acf->value = 'same-origin-allow-popups';
        self::assertSame('same-origin-allow-popups', $settings->coopPolicy(''));
    }
}
