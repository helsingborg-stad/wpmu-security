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
### Built-in CSP reports

When the staged Trusted Types or CSP settings from PRs #44 and #45 are enabled,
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
