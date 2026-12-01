<?php

namespace WPMUSecurity\Policy\Resolver;

use DOMDocument;
use PHPUnit\Framework\TestCase;
use WPMUSecurity\Policy\DomWrapper;
use WPMUSecurity\Policy\Url;

class ConnectSrcResolverTest extends TestCase
{
    public function testExtractsOriginsWithoutSurroundingParentheses(): void
    {
        $html = <<<'HTML'
<html><body>
<input data-js-validation-message-value-missing="Please enter a valid URL (e.g. https://website.com)">
<input data-example="Example (https://partner.example:8443)">
<script>
  fetch(`https://api.example.com`);
  const example = (https://inline.example:8080);
  const escaped = "https:\/\/escaped.example:9443/path(foo)";
</script>
</body></html>
HTML;
        $doc = new DOMDocument();
        $doc->loadHTML($html);
        $result = (new ConnectSrcResolver(new Url()))->resolve(new DomWrapper($doc));
        self::assertContains('website.com', $result);
        self::assertContains('partner.example:8443', $result);
        self::assertContains('inline.example:8080', $result);
        self::assertContains('api.example.com', $result);
        self::assertContains('escaped.example:9443', $result);
        $scripts = (new ScriptSrcResolver(new Url()))->resolve(new DomWrapper($doc));
        self::assertContains('inline.example:8080', $scripts);
        self::assertContains('api.example.com', $scripts);
        self::assertContains('escaped.example:9443', $scripts);
        foreach (array_merge($result, $scripts) as $host) {
            self::assertStringNotContainsString(')', $host);
        }
    }
}
