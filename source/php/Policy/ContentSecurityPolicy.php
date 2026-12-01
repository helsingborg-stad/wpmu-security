<?php

namespace WPMUSecurity\Policy;

use WpService\WpService;
use DOMDocument;
use WPMUSecurity\Policy\DomWrapper;
use WPMUSecurity\Policy\Resolver\ScriptSrcResolver;
use WPMUSecurity\Policy\Resolver\StyleSrcResolver;
use WPMUSecurity\Policy\Resolver\ImgSrcResolver;
use WPMUSecurity\Policy\Resolver\MediaSrcResolver;
use WPMUSecurity\Policy\Resolver\FrameSrcResolver;
use WPMUSecurity\Policy\Resolver\ObjectSrcResolver;
use WPMUSecurity\Policy\Resolver\FormActionResolver;
use WPMUSecurity\Policy\Resolver\FontSrcResolver;
use WPMUSecurity\Policy\Resolver\ConnectSrcResolver;
use WPMUSecurity\Policy\Resolver\DefaultResolver;

/**
 * Class ContentSecurityPolicy
 *
 * This class is responsible for generating and sending Content Security Policy (CSP) headers
 * based on the domains found in the HTML markup, localized scripts, and WordPress content directories.
 * 
 * It is only compatible with Themes implementing a filter that allows reading the output markup.
 */
class ContentSecurityPolicy
{
    private ?string $scriptNonce = null;

    public function __construct(private WpService $wpService){}

    /**
     * Adds hooks for generating and sending Content Security Policy (CSP) headers.
     *
     * @return void
     */
    public function addHooks(): void
    {
        $this->wpService->addFilter('Website/HTML/output', [$this, 'read'], 10, 1);
        $this->wpService->addAction('template_redirect', [$this, 'prepareStrictNonce'], 0);
        (new TrustedTypes($this->wpService))->addHooks();
    }

    /** Set up a fresh nonce before WordPress renders frontend scripts. */
    public function prepareStrictNonce(): void
    {
        $config = $this->wpService->applyFilters('WpSecurity/StrictCsp', []);
        if (!is_array($config) || empty($config['nonce_strict']) || !in_array($config['mode'] ?? '', ['report-only', 'enforce'], true)) { return; }
        $nonce = base64_encode(random_bytes(16));
        if ((new StrictCsp($this->wpService))->candidate(['script-src' => []], $nonce) === null) { return; }
        $this->scriptNonce = $nonce;
        if (!defined('DONOTCACHEPAGE')) { define('DONOTCACHEPAGE', true); }
        if (!headers_sent()) {
            header('Cache-Control: private, no-store, no-cache, must-revalidate, max-age=0');
            header('Pragma: no-cache');
            header('Expires: Wed, 11 Jan 1984 05:00:00 GMT');
        }
        $this->wpService->addFilter('wp_script_attributes', [$this, 'addScriptNonce']);
        $this->wpService->addFilter('wp_inline_script_attributes', [$this, 'addScriptNonce']);
    }

    public function addScriptNonce($attributes): array
    {
        if (!is_array($attributes)) { return []; }
        if ($this->scriptNonce !== null) { $attributes['nonce'] = $this->scriptNonce; }
        return $attributes;
    }

    /**
     * Reads the markup and extracts domains to create a CSP header.
     *
     * @param string $markup The HTML markup to process.
     */
    public function read($markup): string
    {
        if (empty($markup)) {
            return "";
        }

        $cspPolicies    = $this->getCategorizedDomainsFromMarkup($markup);
        $cspHeader      = $this->createCategorizedCspHeader($cspPolicies);
        $strict = (new StrictCsp($this->wpService))->candidate($cspPolicies, $this->scriptNonce);
        if ($strict !== null) {
            $strictHeader = $this->createCategorizedCspHeader($strict['policies']);
            if ($strict['endpoint'] !== '') {
                $strictHeader .= '; report-uri ' . $strict['endpoint'];
            }
            if ($strict['mode'] === 'report-only' && !headers_sent()) {
                header('Content-Security-Policy-Report-Only: ' . $strictHeader, false);
            } elseif ($strict['mode'] === 'enforce') {
                $cspHeader = $strictHeader;
            }
        }
        $this->sendCspHeaders($cspHeader);

        return $markup;
    }

    /**
     * Sends the Content Security Policy headers if not already sent.
     *
     * @param string $cspHeader The CSP header to send.
     * @return void
     */
    public function sendCspHeaders($cspHeader): void
    {
        $trusted = (new TrustedTypes($this->wpService))->header();
        $ownHeader = $trusted !== null && $trusted[0] === 'Content-Security-Policy'
            ? $trusted[0] . ': ' . $trusted[1] : null;
        $hasOwnHeader = false;
        foreach (headers_list() as $header) {
            if (stripos($header, 'Content-Security-Policy:') !== 0) { continue; }
            if ($ownHeader !== null && $header === $ownHeader && !$hasOwnHeader) {
                $hasOwnHeader = true;
                continue;
            }
            return;
        }
        if (!headers_sent()) {
            header('Content-Security-Policy: ' . $cspHeader, !$hasOwnHeader);
        }
    }

    /**
     * Creates a categorized Content Security Policy header string from the provided policies.
     *
     * @param array $cspPolicies The categorized CSP policies with their respective URLs.
     * @return string The constructed categorized CSP header string.
     */
    public function createCategorizedCspHeader(array $cspPolicies): string
    {
        $csp = '';
        foreach ($cspPolicies as $policy => $domains) {
            if (!empty($domains)) {

                $implodedDomains = array_map(function ($domain) {
                    return trim($domain);
                }, $domains);
                $implodedDomains = implode(' ', $implodedDomains);

                $csp .= "$policy " . $implodedDomains . "; ";
            }
        }

        // Empty configuration preserves existing installations. Accept only source
        // expressions that cannot inject another directive or response header.
        $ancestors = $this->wpService->applyFilters('WpSecurity/FrameAncestors', []);
        if (!array_key_exists('frame-ancestors', $cspPolicies) && is_array($ancestors) && $ancestors !== []) {
            $valid = array_filter($ancestors, static function ($source): bool {
                return is_string($source) && (in_array($source, ["'self'", "'none'"], true)
                    || preg_match('~^https?://(?:\*\.)?[a-zA-Z0-9.-]+(?::[0-9]+)?$~D', $source));
            });
            if (count($valid) === count($ancestors) && !(count($valid) > 1 && in_array("'none'", $valid, true))) {
                $csp .= 'frame-ancestors ' . implode(' ', $valid) . '; ';
            }
        }

        $csp .= " base-uri 'self';";
        $csp .= " upgrade-insecure-requests;";
        $csp .= " block-all-mixed-content;";

        return rtrim($csp, '; ');
    }

    /**
     * Extracts and categorizes domains from the provided HTML markup using resolvers.
     *
     * @param string $html The HTML markup to search for domains.
     * @return array An associative array with categorized domains.
     */
    public function getCategorizedDomainsFromMarkup($html): array {
        $dom = new DOMDocument();

        @$dom->loadHTML($html);
        $wrapper = new DomWrapper($dom);
        $urlHelper = new \WPMUSecurity\Policy\Url();

        $resolvers = [
            'script-src'    => new ScriptSrcResolver($urlHelper),
            'style-src'     => new StyleSrcResolver($urlHelper),
            'img-src'       => new ImgSrcResolver($urlHelper),
            'media-src'     => new MediaSrcResolver($urlHelper),
            'frame-src'     => new FrameSrcResolver($urlHelper),
            'object-src'    => new ObjectSrcResolver($urlHelper),
            'form-action'   => new FormActionResolver($urlHelper),
            'font-src'      => new FontSrcResolver($urlHelper),
            'connect-src'   => new ConnectSrcResolver($urlHelper),
            'default-src'   => new DefaultResolver($urlHelper),
        ];

        $cspPolicies = [];
        foreach ($resolvers as $policy => $resolver) {
            $resolvedValue          = $resolver->resolve($wrapper);
            $cspPolicies[$policy]   = empty($resolvedValue) ? ["'none'"] : $resolvedValue;
        }
        return $this->wpService->applyFilters('WpSecurity/Csp', $cspPolicies);
    }
}