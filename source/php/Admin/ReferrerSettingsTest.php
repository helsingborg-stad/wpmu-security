<?php
namespace WPMUSecurity\Admin;
use PHPUnit\Framework\TestCase;
use WpService\Implementations\FakeWpService;
use AcfService\Implementations\FakeAcfService;
class ReferrerSettingsTest extends TestCase
{
    public function testSavedValueAndUnsetDefault(): void
    {
        $acf = new class extends FakeAcfService {
            public $value = false;
            public function getField(string $selector, int|false|string $postId = false, bool $formatValue = true, bool $escapeHtml = false) { return $this->value; }
        };
        $settings = new Settings(new FakeWpService(), $acf);
        self::assertSame('origin', $settings->referrerPolicy('origin'));
        $acf->value = 'no-referrer';
        self::assertSame('no-referrer', $settings->referrerPolicy('origin'));
    }
}
