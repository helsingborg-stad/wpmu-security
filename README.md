# 🔐 WordPress Security Hardening Plugin

A lightweight WordPress plugin focused on modern security hardening best practices without unnecessary bloat.

## 🚀 Features

- ✅ Generic login error messages (prevent user enumeration)
- ✅ Generic password reset responses
- ✅ HTTP Strict Transport Security (HSTS)
- ✅ CORS configuration
- ✅ Subresource Integrity (SRI) for scripts and styles
- ✅ XML-RPC disabling
- ✅ Comment sanitization (anti-XSS)
- ✅ Content Security Policy (CSP)
- ✅ **Custom port number support** (development environments, custom setups)
- ✅ Api Rate Limiter

## ⚙️ Configuration

This plugin is designed to be hassle free, however if you like to add domains that are not detected in the content security policy. Please use the following filter: 

```php
add_filter(
    'WpSecurity/Csp',
    function ($domains) {
        if(!isset($domains['connect-src'])) {
            $domains['connect-src'] = [];
        }
        $domains['connect-src'][] = 'https://*.domain.com';
        $domains['connect-src'][] = 'https://*.domain.net';
        return $domains;
    }
);
```

## 🔧 Custom Port Support

The plugin fully supports WordPress installations running on custom ports (e.g., `localhost:8080` for development). All security features work correctly with custom ports:

- ✅ CSP headers include port numbers in domain policies
- ✅ CORS headers respect the full URL with port
- ✅ SRI verification works with local assets on custom ports
- ✅ All URL parsing and domain matching handles ports correctly

No additional configuration is needed - the plugin automatically detects and handles custom ports from your WordPress site URL.

For detailed information about custom port support, see [CUSTOM_PORTS.md](CUSTOM_PORTS.md).
### HTTP Strict Transport Security

HSTS is sent only when WordPress `is_ssl()` identifies the current request as HTTPS.
Behind a trusted reverse proxy, configure WordPress and the proxy together so that
`is_ssl()` sees HTTPS; never accept forwarded protocol headers directly from
untrusted clients. Configure the edge as well for redirects, static files, errors,
and cache hits that bypass PHP. Avoid conflicting edge and PHP headers.

The existing `WPSecurity/GetHstsMaxAge` filter remains available (default
31536000 seconds). `includeSubDomains` is now opt-in using
`WPSecurity/GetHstsIncludeSubDomains`; enable it only when every
subdomain supports HTTPS. Preload is not enabled. Previously HSTS could be sent
on HTTP because the site URL was used instead of the request; installations behind
proxies should verify their HTTPS detection when upgrading.

### Cross-Origin-Opener-Policy

COOP is disabled by default to preserve existing popup authentication and other
integrations. Choose a policy under Settings → Security, or filter `WPMUSecurity/Headers/CrossOriginOpenerPolicy`
to `same-origin`, `same-origin-allow-popups`, or `unsafe-none`. The plugin
preserves an existing PHP response header. `same-origin` isolates cross-origin
windows but may break communication with authentication or payment popups;
`same-origin-allow-popups` offers compatibility for some integrations, but does
not restrict popup compatibility to selected domains. Test
actual popup flows before enabling it. Configure the web server or proxy
consistently, since it can overwrite or add headers after PHP, and configure
cache-served and static responses at the edge.

### Referrer-Policy

The default remains `origin` for compatibility. Use Settings → Security or filter
`WPMUSecurity/Headers/ReferrerPolicy` to a valid policy, for example
`strict-origin-when-cross-origin`; invalid values fall back to `origin`.
`origin` sends only the origin on same- and cross-origin requests, including
HTTPS-to-HTTP requests. `strict-origin-when-cross-origin` sends the full URL
same-origin, only the origin cross-origin, and nothing on an HTTPS downgrade.
Choose after reviewing analytics and privacy requirements. An existing PHP
header is respected; a web server, CDN or cache may replace it or add another
header after PHP. Configure the same policy at the edge for redirects, static
files, errors and cache hits, and check actual HTTPS responses for duplicates.

### Frame ancestors

`frame-src` controls what this site embeds, not who may embed it. To opt in to
embedding restrictions, use Settings → Security or filter `WpSecurity/FrameAncestors` to an array such as
`["'self'", 'https://partner.example']` or `["'none'"]`. The default is empty
for compatibility. The ACF repeater accepts exact HTTP(S) origin URLs, optionally with a port,
and validates each row. The programmatic filter also accepts wildcard
subdomains, `'self'`, and `'none'`; invalid configurations are ignored. This directive is sent only when the plugin's CSP is generated. The
plugin does not change X-Frame-Options: remove any conflicting SAMEORIGIN or
DENY header at the server or other plugins if external embeds are authorized.
Multiple CSP headers are all enforced, so another policy can still block an
allowed embed. Configure and test redirects and cached responses at the edge.

### REST API rate limits

Settings → Security provides optional GET and POST/PUT request limits and time
windows. Blank fields keep the current default or existing PHP filter value.
GET defaults to 600 requests per 300 seconds per route; POST/PUT defaults to
50 per 300 seconds. OPTIONS is checked by both. Users who can edit posts are
exempt. A persistent object cache is required to count across requests, and
upstream caching or rate limiting can change the effective behavior. Very low
limits can block legitimate clients; test integrations after a change.

The existing `WPSecurity/RateLimit/Api/GET/MaxRequests`,
`WPSecurity/RateLimit/Api/GET/TimeWindow`,
`WPSecurity/RateLimit/Api/POST/MaxRequests`, and
`WPSecurity/RateLimit/Api/POST/TimeWindow` filters remain available. A saved
setting runs at priority 10; use a later filter priority to override it in code.

### Trusted Types

Settings → Security → Trusted Types is disabled by default. Report-only emits
an additional `Content-Security-Policy-Report-Only` header and does not block
violations. The built-in collector is used when no endpoint is specified, or supply an HTTPS
`report-uri` endpoint you operate and monitor. Enforcement emits an additional CSP
header with `require-trusted-types-for 'script'`. Browsers enforce all CSP
headers together; this does not replace an existing policy. Other server or CDN
policies, headers and cache hits may change the result and must be configured
and tested at the edge. Browser support varies; unsupported browsers do not gain
Trusted Types protection.

Optionally add allowed Trusted Types policy names one per row. An empty list does
not restrict names. This plugin does not create a JavaScript Trusted Types policy
or a permissive default policy: application code must create appropriate policies
and safely convert values at protected DOM sinks. A permissive `default` policy
can undermine enforcement. Start in report-only, inventory violations, then test
frontend, login, Gutenberg, admin, Modularity and third-party integrations before
opting in to enforcement. Existing installations remain disabled on upgrade.

The `WpSecurity/TrustedTypes` filter can supply an array with `mode` (`report-only`
or `enforce`), optional `policies` (names), and optional HTTPS `endpoint`.
Invalid configuration is ignored. The ACF setting runs at priority 10; a later
filter can override it.

### Staged CSP hardening

Settings → Security → Strict CSP rollout is disabled by default. On themes that
invoke `Website/HTML/output`, report-only emits a candidate alongside the current
policy; enforce replaces this plugin's generated policy with that candidate.
An existing enforced CSP set by another PHP component is left in place. The
optional HTTPS reporting URL overrides the built-in collector.

The candidate removes `'unsafe-eval'` and `'unsafe-inline'` from `script-src`.
Reviewed, stable inline scripts can be allowed with individual SHA-256 hashes in
the repeater (enter `sha256-` and the base64 digest, without quotes). Hashes
must cover the exact script bytes and be updated when the script changes. Inline
event handlers cannot be approved with these hashes; migrate them to external
scripts and event listeners. Replace eval and dynamic function construction.
The candidate retains the existing host allowlist, including hosts discovered
from markup, and may retain `style-src 'unsafe-inline'`. It is therefore an
incremental hardening policy, not a nonce/`strict-dynamic` trust-based strict CSP.
Do not automatically hash all inline response content: that would also trust
injected content. No nonces are generated, so there are no nonce-bearing cached
responses to reuse; future nonce support must account for full-page and edge caches.

The local Municipio frontend emits inline scripts and styles and the current
policy permits eval; third-party scripts and site-specific markup can introduce
further dependencies. Inventory WordPress login/admin and Gutenberg, Municipio,
Modularity and every active integration on the actual deployment. Collect reports
in report-only, migrate or explicitly approve reviewed scripts, and verify all
critical frontend and editorial flows before enforcement. The theme output hook
is not guaranteed on login, admin, REST, cached or proxy-served responses, so
this setting does not promise CSP coverage there. Check actual headers, cache
and CDN behavior in production. A separate trust-based nonce/strict-dynamic
migration and full dependency inventory remain follow-up work.

Developers can supply `WpSecurity/StrictCsp` with `mode` (`report-only` or
`enforce`), optional `hashes` (an array), and optional HTTPS `endpoint`. Invalid
configuration is ignored; a later filter can override the ACF settings.

### Built-in CSP reports

When the staged Trusted Types or CSP settings are enabled,
an empty reporting endpoint defaults to this site's HTTPS WordPress REST endpoint.
A configured external HTTPS endpoint takes precedence. On HTTP installations no
collector URL is added automatically. The collector can only receive reports when
one of those policies selects it; existing CSP behavior remains unchanged.

Administrators can inspect and clear reports under Settings → CSP Reports. The
collector keeps at most 100 recent entries, accepts at most 100 requests per minute
per site, and rejects request bodies over 16 KiB. It stores only the directive,
blocked origin or type, and receipt time: page URLs, paths, queries, script samples,
IP addresses and user agents are not retained by the plugin. Reports older than
seven days are hidden and are purged on the next report or daily WordPress cron
run (cron may be delayed on inactive sites). The quota is global, so an abusive
client can temporarily crowd out legitimate reports; web-server or edge rate
limits are recommended for public deployments. Reports are untrusted and may be
lost under concurrent updates, so this is a diagnostic sample, not an audit log.
The web server and infrastructure may maintain their own request logs.
