import { assert, test } from 'vitest';

import {
	debian_nginx_catch_all,
	debian_nginx_conf,
	debian_nginx_spa_site
} from '#lib/recipe_debian_nginx.ts';
import { nginx_catch_all_server, SSL_PARAMS_PATH } from '#lib/recipe_nginx.ts';

const CSP = "default-src 'self'";

test('debian_nginx_spa_site wires the Debian snippets SSL include', () => {
	const site = debian_nginx_spa_site({
		domain: 'app.example.com',
		port: '4040',
		root: '/srv/build',
		csp: CSP
	}).template;

	assert.ok(
		site.includes('    include /etc/nginx/snippets/ssl_params.conf;\n'),
		'Debian snippets include'
	);
	assert.ok(!site.includes('/etc/nginx/http.d/'), 'no Alpine http.d path');
});

test('debian_nginx_catch_all removes the stock default and adds a catch-all after it', () => {
	const { remove_default, catch_all } = debian_nginx_catch_all();

	assert.equal(
		remove_default.check,
		"test ! -e '/etc/nginx/sites-enabled/default' && test ! -L '/etc/nginx/sites-enabled/default' && test -e '/etc/nginx/nginx.conf'"
	);
	assert.equal(
		remove_default.run,
		`set -e
sudo rm -f -- '/etc/nginx/sites-enabled/default'
sudo nginx -t`
	);
	assert.equal(catch_all.path, '/etc/nginx/conf.d/00-catch-all.conf');
	assert.equal(catch_all.validate, 'sudo nginx -t');
	assert.deepEqual(catch_all.content, {
		type: 'inline',
		content: nginx_catch_all_server({ ssl_snippet_path: SSL_PARAMS_PATH })
	});
	// the site's SSL parameters, which the default server's handshakes start from
	const text = catch_all.content.type === 'inline' ? catch_all.content.content : '';
	assert.ok(text.includes(`\n    include ${SSL_PARAMS_PATH};\n`), text);
	const certbot = debian_nginx_catch_all({ ssl: 'certbot' }).catch_all.content;
	assert.ok(
		certbot.type === 'inline' &&
			certbot.content.includes('\n    include /etc/letsencrypt/options-ssl-nginx.conf;\n') &&
			!certbot.content.includes(SSL_PARAMS_PATH),
		JSON.stringify(certbot)
	);
});

test('debian_nginx_conf keeps the package layout and sets the limits', () => {
	const conf = debian_nginx_conf();
	for (const line of [
		'user www-data;\n',
		'pid /run/nginx.pid;\n',
		'include /etc/nginx/modules-enabled/*.conf;\n',
		'worker_rlimit_nofile 8192;\n',
		'    worker_connections 4096;\n',
		'    ssl_protocols TLSv1.2 TLSv1.3;\n',
		'    client_header_timeout 10s;\n',
		'    include /etc/nginx/conf.d/*.conf;\n    include /etc/nginx/sites-enabled/*;\n}\n'
	]) {
		assert.ok(conf.includes(line), line);
	}
	assert.ok(!conf.includes('TLSv1.1'), 'no TLS below 1.2');
	assert.ok(debian_nginx_conf({ worker_connections: 100 }).includes('worker_connections 100;'));
});

test('debian_nginx_conf reproduces the reference file byte-for-byte', () => {
	assert.equal(
		debian_nginx_conf(),
		`# Written by zap over the package's nginx.conf.
user www-data;
worker_processes auto;
pid /run/nginx.pid;
error_log /var/log/nginx/error.log;
include /etc/nginx/modules-enabled/*.conf;
# Workers raise their own open-file limit past the service manager's soft
# one; every connection a worker holds takes a descriptor, and a proxied
# request two.
worker_rlimit_nofile 8192;

events {
    worker_connections 4096;
}

http {
    sendfile on;
    tcp_nopush on;
    types_hash_max_size 2048;
    server_tokens off;

    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;

    access_log /var/log/nginx/access.log;

    gzip on;

    # Client timeouts: the hold a slow client gets on a connection. The body
    # and send timeouts bound the gap between two reads or writes, not the
    # whole transfer.
    client_header_timeout 10s;
    client_body_timeout 20s;
    send_timeout 20s;
    keepalive_timeout 30s;
    reset_timedout_connection on;

    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}
`
	);
});
