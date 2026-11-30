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
### Trusted Types

Settings → Security → Trusted Types is disabled by default. Report-only emits
an additional `Content-Security-Policy-Report-Only` header and does not block
violations. Supply an HTTPS `report-uri` endpoint you operate and monitor; the
plugin does not collect or store reports. Enforcement emits an additional CSP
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
