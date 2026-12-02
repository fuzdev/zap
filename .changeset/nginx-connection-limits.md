---
'@fuzdev/zap': minor
---

break: replace `rate_limit_zone` with `limit_zones`, and cap connections in the nginx site

- `limit_zones` (same options, plus `conn_size`) writes the limits file: the per-address key `LIMIT_KEY` (an IPv6 address by its `/64`, which `limit_req` now keys on too) and the rate and connection zones. On a running host write it at a new path (`limits.conf`) beside the old `rate_limit_zone` file, and remove the old file in a `script` after the site file: each write is checked alone with `nginx -t`, and the new file at the old path fails it (the old site still names `global`), as the new site does before the new file exists
- the rate zone is renamed `rate_address` (`RATE_LIMIT_ZONE`): nginx refuses a reload that gives a running zone a new key, keeping the old config with `nginx -t` passing, so the new key takes a new name; reference it through `RATE_LIMIT_ZONE`, not by name
- the site caps the connections `/api`, `/health`, and `/ready` hold, 200 per address and 512 in total (`conn_per_address`, `conn_total`), answering 429; `limit_conn_directives` gives the lines for a proxied `extra_locations` block
- `debian_nginx_conf` / `alpine_nginx_conf` write `nginx.conf` with 4096 worker connections, an 8192 open-file limit, client timeouts (header 10 s, body and send 20 s, keepalive 30 s) and TLS 1.2 and up at the http level; write it at `NGINX_CONF_PATH`, since the stock worker count is below what the caps hold
- `hardened_systemd_unit` takes `limit_nofile` (`LimitNOFILE=`)
