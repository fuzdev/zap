import { assert, test } from 'vitest';

import {
	alpine_nginx_catch_all,
	alpine_nginx_conf,
	alpine_nginx_spa_site
} from '#lib/recipe_alpine_nginx.ts';
import { nginx_catch_all_server, SSL_PARAMS_PATH } from '#lib/recipe_nginx.ts';

const CSP = "default-src 'self'";

test('alpine_nginx_spa_site keeps the SSL snippet outside auto-included http.d', () => {
	const site = alpine_nginx_spa_site({
		domain: 'app.example.com',
		port: '4040',
		root: '/srv/build',
		csp: CSP
	}).template;

	// The snippet lives in snippets/ (not http.d/), or nginx -t fails on the
	// re-declared `shared:SSL` zone — verified live against Alpine nginx.
	assert.ok(
		site.includes('    include /etc/nginx/snippets/ssl_params.conf;\n'),
		'snippet include outside http.d'
	);
});

test('alpine_nginx_catch_all removes the stock default and adds a catch-all after it', () => {
	const { remove_default, catch_all } = alpine_nginx_catch_all();

	assert.equal(
		remove_default.check,
		"test ! -e '/etc/nginx/http.d/default.conf' && test ! -L '/etc/nginx/http.d/default.conf' && test -e '/etc/nginx/nginx.conf'"
	);
	assert.equal(
		remove_default.run,
		`set -e
sudo rm -f -- '/etc/nginx/http.d/default.conf'
sudo nginx -t`
	);
	assert.equal(catch_all.path, '/etc/nginx/http.d/00-catch-all.conf');
	assert.equal(catch_all.validate, 'sudo nginx -t');
	assert.deepEqual(catch_all.content, {
		type: 'inline',
		content: nginx_catch_all_server({ ssl_snippet_path: SSL_PARAMS_PATH })
	});
	// the site's SSL parameters, which the default server's handshakes start from
	const text = catch_all.content.type === 'inline' ? catch_all.content.content : '';
	assert.ok(text.includes(`\n    include ${SSL_PARAMS_PATH};\n`), text);
	const certbot = alpine_nginx_catch_all({ ssl: 'certbot' }).catch_all.content;
	assert.ok(
		certbot.type === 'inline' &&
			certbot.content.includes('\n    include /etc/letsencrypt/options-ssl-nginx.conf;\n') &&
			!certbot.content.includes(SSL_PARAMS_PATH),
		JSON.stringify(certbot)
	);
});

test('alpine_nginx_conf keeps the package layout and sets the limits', () => {
	const conf = alpine_nginx_conf();
	for (const line of [
		'user nginx;\n',
		'include /etc/nginx/modules/*.conf;\ninclude /etc/nginx/conf.d/*.conf;\n',
		'worker_rlimit_nofile 8192;\n',
		'    worker_connections 4096;\n',
		'    ssl_protocols TLSv1.2 TLSv1.3;\n',
		'    map $http_upgrade $connection_upgrade {\n',
		'    keepalive_timeout 30s;\n',
		'    include /etc/nginx/http.d/*.conf;\n}\n'
	]) {
		assert.ok(conf.includes(line), line);
	}
	assert.ok(!conf.includes('TLSv1.1'), 'no TLS below 1.2');
});

test('alpine_nginx_conf reproduces the reference file byte-for-byte', () => {
	assert.equal(
		alpine_nginx_conf(),
		`# Written by zap over the package's nginx.conf.
user nginx;
worker_processes auto;
pcre_jit on;
error_log /var/log/nginx/error.log warn;
include /etc/nginx/modules/*.conf;
include /etc/nginx/conf.d/*.conf;
# Workers raise their own open-file limit past the service manager's soft
# one; every connection a worker holds takes a descriptor, and a proxied
# request two.
worker_rlimit_nofile 8192;

events {
    worker_connections 4096;
}

http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    server_tokens off;
    client_max_body_size 1m;
    sendfile on;
    tcp_nopush on;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;
    ssl_session_cache shared:SSL:2m;
    ssl_session_timeout 1h;
    ssl_session_tickets off;

    gzip_vary on;

    map $http_upgrade $connection_upgrade {
        default upgrade;
        '' close;
    }

    log_format main '$remote_addr - $remote_user [$time_local] "$request" '
            '$status $body_bytes_sent "$http_referer" '
            '"$http_user_agent" "$http_x_forwarded_for"';
    access_log /var/log/nginx/access.log main;

    # Client timeouts: the hold a slow client gets on a connection. The body
    # and send timeouts bound the gap between two reads or writes, not the
    # whole transfer.
    client_header_timeout 10s;
    client_body_timeout 20s;
    send_timeout 20s;
    keepalive_timeout 30s;
    reset_timedout_connection on;

    include /etc/nginx/http.d/*.conf;
}
`
	);
});
