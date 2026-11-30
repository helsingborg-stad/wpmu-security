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
### Staged CSP hardening

Settings → Security → Strict CSP rollout is disabled by default. On themes that
invoke `Website/HTML/output`, report-only emits a candidate alongside the current
policy; enforce replaces this plugin's generated policy with that candidate.
An existing enforced CSP set by another PHP component is left in place. The
optional HTTPS reporting URL must be operated and monitored separately.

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
