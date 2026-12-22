# @fuzdev/zap

## 0.6.0

### Minor Changes

- fix: `postgres_backup_script` counts the new backup's own size before it starts, so a large store no longer passes the free-space floor and then fills the disk ([4b4f53b](https://github.com/fuzdev/zap/commit/4b4f53b))
  
  - the script refuses unless the backup directory's filesystem has `min_free_mib` plus the new backup at its largest: the database's size and a seventh more (`bytea` that doesn't compress grows in a dump), and the archived files uncompressed; `min_free_mib` (still 256 by default) is now what a backup leaves free, not all it asks for
  - a host with less than that free now fails its backup, and a deploy that takes one in `deploy.prepare` stops: check `df` against the database and the archived directories before applying, and where it falls short remove old backups by hand; `keep` prunes only after a backup succeeds, so lowering it frees nothing until one does
  - the script runs `psql`, which comes with `pg_dump` in the PostgreSQL client package
  - apply the config to install the new script
- fix: a file with no declared mode, and a parent directory zap makes, are never writable by group or others ([6c298f9](https://github.com/fuzdev/zap/commit/6c298f9))
  
  - they are created at `0644` and `0755` less the umask, where they were `0666` and `0777`; nothing changes under the usual `022`, and under `002` they lose group write

### Patch Changes

- fix: a created user's existing home gets the user's group on Ubuntu 25.10 and later ([fa38b15](https://github.com/fuzdev/zap/commit/fa38b15))
  
  - the step named the group as `<name>:`, which uutils' `chown` reads as no group change, so a home that was there before the account kept its old group; it now looks the group up with `id -g` and names it

## 0.5.0

### Minor Changes

- feat: `fuz_app_trusted_proxies` writes `FUZ_TRUSTED_PROXIES`, the one trusted-proxy variable every server on the fuz spine reads ([d6cd0dc](https://github.com/fuzdev/zap/commit/d6cd0dc))
  
  - breaking: `env_prefix` is gone, and its options object is optional (`fuz_app_trusted_proxies()`, or `{value}` to name other proxies); the stanza's variable is `FUZ_TRUSTED_PROXIES` in place of `FUZ_<infix>_TRUSTED_PROXIES`. A config drops `env_prefix` from its call and deploys against a server binary that reads the new name

## 0.4.0

### Minor Changes

- feat: a firewall allow rule takes a port range, `{port_range: [from, to], proto}` ([c5f26a8](https://github.com/fuzdev/zap/commit/c5f26a8))
  
  - `proto` is required and `'tcp'` or `'udp'` (ufw refuses a range for both); `from` must be below `to`; both are refused when the config is read
  - ufw writes `ufw allow <from>:<to>/<proto>`, nftables `<proto> dport <from>-<to> accept`, and detection matches each form
- feat: the nginx site takes `spa_headers` and `http_directives` ([212f4c9](https://github.com/fuzdev/zap/commit/212f4c9))
  
  - `spa_headers` adds `[name, value]` response headers to `location /`, the HTML, after `Cache-Control` (a `Vary` on a site serving one URL in several languages); a name `location /` already sets, or one given twice, is refused, and a value is held to what `csp` may hold
  - `http_directives` writes http-context directives at the top of the site file, above its servers (a `map` that `spa_try_files` or an `extra_locations` block reads), so `nginx -t` checks them with what reads them; a `server` or `location` block in it is refused

## 0.3.0

### Minor Changes

- feat: add `postgres_backup_script` (`recipe_backup.ts`), a database dump and an archive of named directories kept per kind, and `hardened_systemd_timer`, a sandboxed scheduled job ([fa846db](https://github.com/fuzdev/zap/commit/fa846db))
- break: replace `rate_limit_zone` with `limit_zones`, and cap connections in the nginx site ([fa846db](https://github.com/fuzdev/zap/commit/fa846db))
  
  - `limit_zones` (same options, plus `conn_size`) writes the limits file: the per-address key `LIMIT_KEY` (an IPv6 address by its `/64`, which `limit_req` now keys on too) and the rate and connection zones. On a running host write it at a new path (`limits.conf`) beside the old `rate_limit_zone` file, and remove the old file in a `script` after the site file: each write is checked alone with `nginx -t`, and the new file at the old path fails it (the old site still names `global`), as the new site does before the new file exists
  - the rate zone is renamed `rate_address` (`RATE_LIMIT_ZONE`): nginx refuses a reload that gives a running zone a new key, keeping the old config with `nginx -t` passing, so the new key takes a new name; reference it through `RATE_LIMIT_ZONE`, not by name
  - the site caps the connections `/api`, `/health`, and `/ready` hold, 200 per address and 512 in total (`conn_per_address`, `conn_total`), answering 429; `limit_conn_directives` gives the lines for a proxied `extra_locations` block
  - `debian_nginx_conf` / `alpine_nginx_conf` write `nginx.conf` with 4096 worker connections, an 8192 open-file limit, client timeouts (header 10 s, body and send 20 s, keepalive 30 s) and TLS 1.2 and up at the http level; write it at `NGINX_CONF_PATH`, since the stock worker count is below what the caps hold
  - `hardened_systemd_unit` takes `limit_nofile` (`LimitNOFILE=`)
- break: rename `hardened_openrc_service`'s `ulimit_nofile` to `limit_nofile`, and add `memory_max` ([d073e93](https://github.com/fuzdev/zap/commit/d073e93))
  
  - `limit_nofile` still writes `rc_ulimit='-n N'`, and now refuses anything but a whole number of at least 1, as `hardened_systemd_unit`'s does; rename the option in a config
  - `memory_max` caps the service's cgroup (`rc_cgroup_settings` with `memory.max` and `memory.swap.max 0`), and `start_pre` refuses to start unless both caps landed in the service's cgroup; it needs a cgroup v2 host with swap accounting (`rc_cgroup_mode="unified"`, the `cgroups` service in `sysinit`)
  - `memory_max` in both `hardened_openrc_service` and `hardened_systemd_unit` refuses a byte size below 1M, which would OOM the service at start

## 0.2.0

### Minor Changes

- feat: `hardened_systemd_unit` sets `PrivateUsers=true` (off beside capabilities) and `InaccessiblePaths=-/run/user` by default, and takes `memory_max`, written with `MemorySwapMax=0`; the site recipe rate-limits `/health` and caps the probes' bodies at 1k ([f4e9619](https://github.com/fuzdev/zap/commit/f4e9619))

## 0.1.0

### Minor Changes

- feat: publish the authoring surface for `zap.ts` configs - the builder types, the schema, and the recipes ([e408111](https://github.com/fuzdev/zap/commit/e408111))
  
  - `zap.ts` types the builder a config's default export receives (`ZapBuilder`), and `schema.ts` every resource kind, target, and content form the `zap` binary reads, each type from its one module; the types name only the package and service managers with a backend (`apt`, `apk`; `systemd`, `openrc`) and admit none of the pipeline fields the engine always refuses
  - the `recipe_*.ts` modules are pure functions and constants giving config fragments, imported by full path (`@fuzdev/zap/recipe_ssh.ts`): nginx sites for a static single-page app with an `/api` backend (with an `hsts` option, `includeSubDomains` off by default), the catch-all, TLS and rate-limit snippets, `spa_csp`, SSH hardening and its verify, `ssh_port` shared by the verify, `fail2ban_jail`, and the web firewalls, hardened systemd units and OpenRC services, certbot issuance, renewal, and deploy hooks, PostgreSQL, sysctl link protections, and the `fuz_app_*` env and bootstrap recipes for fuz_app servers
  - every recipe takes one options object (a few take none) and returns one field's value or a `Pick` of one resource's payload to spread into a builder call (`ScriptCommands` for a script's `check` and `run`); distro-divergent recipes come in `debian_*` / `alpine_*` pairs over a public `*_core` that takes the distro's values in the same object; `security_header_directives({hsts})` and `site_security_header_directives({csp, hsts})` take the site's `hsts` with no default, so a block that repeats the headers sends the site's policy
  - the small helpers take their values directly: `env_ref(name)` makes a reference and `carries_reference(value)` recognizes one (`env_ref.ts`), `single_quote(value)` and `letsencrypt_live_path(domain, file)` each build one string, and the checks recipes compose (`sudo_as_user`, `to_ssh_port`, `validate_run_parts_name`, `validate_certbot_options`) take the name of the recipe asking first, then what they check
  - every module ships as TypeScript source, which `fgro` evaluates through the `gro` export condition, and as `dist/` JavaScript and declarations for TypeScript and editors, whose declaration maps resolve to the shipped `src/lib` sources
  - the `zap` CLI and `fgro` are built from source, not part of the package
