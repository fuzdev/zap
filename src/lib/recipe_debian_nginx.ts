/**
 * Debian/Ubuntu nginx site recipes — the `nginx_site_core` body wired to the
 * Debian layout (`sites-available` + `sites-enabled` symlink, `snippets/` for
 * the SSL include, `conf.d/` for the limits file), and its `nginx.conf`.
 *
 * The neutral core (the server block) lives in `recipe_nginx.ts`;
 * these wrappers only supply the distro-specific paths, so the load-bearing
 * config isn't duplicated. The Alpine sibling is `recipe_alpine_nginx.ts`.
 *
 * Recipes are pure functions evaluated in zap's sandboxed config eval
 * (`gro eval`: no I/O, clock, or randomness); the output is deterministic.
 *
 * @module
 */

import {
	type NginxSiteContent,
	type NginxSpaSiteOptions,
	type NginxCatchAll,
	type NginxCatchAllOptions,
	type NginxConfOptions,
	SSL_PARAMS_PATH,
	nginx_catch_all_core,
	nginx_conf_core,
	nginx_site_core
} from './recipe_nginx.ts';

/**
 * Build the full Debian nginx site config for a single-page app.
 *
 * Delegates to `nginx_site_core` with the SSL-snippet path `SSL_PARAMS_PATH`. The
 * caller gives the result as the `content` of a file at
 * `/etc/nginx/sites-available/<domain>` and symlinks it
 * into `sites-enabled`.
 *
 * @returns the site's `template` content, `domain` and `port` its `vars`, plus any
 * `redirect_domain_<i>` (see `nginx_site_core`).
 */
export function debian_nginx_spa_site(options: NginxSpaSiteOptions): NginxSiteContent {
	return nginx_site_core({
		...options,
		ssl_snippet_path: SSL_PARAMS_PATH
	});
}

/**
 * Build the Debian catch-all: the removal of the stock `sites-enabled/default` symlink,
 * and the catch-all `default_server` file at `/etc/nginx/conf.d/00-catch-all.conf`
 * (`conf.d/`, which Debian's `nginx.conf` includes in its `http` block). See
 * `nginx_catch_all_core`: order the file after the removal and after the SSL
 * parameters, and give `http2` and `ssl` as the site recipe has them.
 *
 * @returns the removal `script` payload and the catch-all `file` payload.
 */
export function debian_nginx_catch_all(options?: NginxCatchAllOptions): NginxCatchAll {
	return nginx_catch_all_core({
		...options,
		default_path: '/etc/nginx/sites-enabled/default',
		catch_all_path: '/etc/nginx/conf.d/00-catch-all.conf'
	});
}

/**
 * Build Debian's `nginx.conf` (`NGINX_CONF_PATH`, over the one the `nginx` package
 * installs): the package's own settings, with the worker limits and client timeouts of
 * `nginx_conf_core` set and the http-level `ssl_protocols` held to TLS 1.2 and 1.3, the
 * versions the site's `ssl_params` allows. The includes are the package's: `conf.d/`
 * (the limits file) and `sites-enabled/` in the http block, `modules-enabled/` in the
 * main one. Write it with `NGINX_VALIDATE` as its `validate`, after the package.
 *
 * The file is a dpkg conffile: once it differs from the package's, an upgrade that
 * changes the package's copy asks which to keep, and unattended-upgrades, by default,
 * holds that package back rather than ask (`Dpkg::Options::=--force-confold` keeps
 * this file and lets it through). The next apply writes this file again either way.
 *
 * @returns the file's text.
 */
export function debian_nginx_conf(options?: NginxConfOptions): string {
	return nginx_conf_core({
		...options,
		main: `user www-data;
worker_processes auto;
pid /run/nginx.pid;
error_log /var/log/nginx/error.log;
include /etc/nginx/modules-enabled/*.conf;`,
		http: `    sendfile on;
    tcp_nopush on;
    types_hash_max_size 2048;
    server_tokens off;

    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;

    access_log /var/log/nginx/access.log;

    gzip on;`,
		http_includes: `    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;`
	});
}
