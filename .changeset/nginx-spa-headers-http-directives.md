---
'@fuzdev/zap': minor
---

feat: the nginx site takes `spa_headers` and `http_directives`

- `spa_headers` adds `[name, value]` response headers to `location /`, the HTML, after `Cache-Control` (a `Vary` on a site serving one URL in several languages); a name `location /` already sets, or one given twice, is refused, and a value is held to what `csp` may hold
- `http_directives` writes http-context directives at the top of the site file, above its servers (a `map` that `spa_try_files` or an `extra_locations` block reads), so `nginx -t` checks them with what reads them; a `server` or `location` block in it is refused
