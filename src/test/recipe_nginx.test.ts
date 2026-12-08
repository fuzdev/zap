import { assert, test } from 'vitest';

import { env_ref } from '#lib/env_ref.ts';
import {
	NGINX_VALIDATE,
	type NginxConfOptions,
	type NginxSiteCoreOptions,
	nginx_catch_all_server,
	nginx_config_verify,
	nginx_site_core,
	limit_conn_directives,
	limit_zones,
	nginx_conf_core,
	security_header_directives,
	SSL_PARAMS_PATH,
	site_security_header_directives,
	ssl_params
} from '#lib/recipe_nginx.ts';

// The core takes the distro-varying `ssl_snippet_path`; these tests pin the
// Debian path (the byte-for-byte goldens were captured from the Debian deploys).
// The wrapper-specific paths are covered in `recipe_{debian,alpine}_nginx.test.ts`.
const build_site = (
	options: Omit<NginxSiteCoreOptions, 'ssl_snippet_path' | 'domain' | 'port'>
): string =>
	nginx_site_core({
		ssl_snippet_path: '/etc/nginx/snippets/ssl_params.conf',
		domain: 'app.example.com',
		port: '4040',
		...options
	}).template;

// The fuz_app SPA Content-Security-Policy, shared by the fuz_app sites.
// `{{domain}}` stays a literal placeholder for zap's template engine.
const CSP =
	"default-src 'self'; " +
	"script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; " +
	"font-src 'self'; " +
	"connect-src 'self' wss://{{domain}}; " +
	"object-src 'none'; " +
	"base-uri 'self'; " +
	"form-action 'self'; " +
	"frame-ancestors 'self'";

test('ssl_params reproduces the reference SSL_PARAMS snippet byte-for-byte', () => {
	const expected = `ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384;
ssl_prefer_server_ciphers off;
ssl_session_cache shared:zap_SSL:10m;
ssl_session_timeout 1d;
ssl_session_tickets off;
`;

	assert.equal(ssl_params(), expected);
});

test('ssl_params names the session cache zone it is given, and refuses one that is not a name', () => {
	assert.include(
		ssl_params({ session_cache_zone: 'app_SSL' }),
		'\nssl_session_cache shared:app_SSL:10m;\n'
	);
	for (const session_cache_zone of ['', 'a b', 'a;', 'a:1m', 'a}', 'a\nb']) {
		assert.throws(
			() => ssl_params({ session_cache_zone }),
			/ssl_params: session_cache_zone .* must be letters, digits, or `_`/,
			session_cache_zone
		);
	}
});

test('limit_zones reproduces the reference limits file byte-for-byte', () => {
	assert.equal(
		limit_zones(),
		`# The per-address key: an IPv6 address by its /64 (its first four groups,
# read from the text nginx writes, lowercase with "::" for the longest run
# of two or more zero groups), anything else whole. The first three entries
# are the addresses whose "::" ends inside the first four groups; in every
# other one it reaches the fifth, so the groups written before it and zeros
# make the key. nginx takes the first entry that matches. An address in
# ::/96 or ::ffff:0:0/96 is written with a dotted tail, and lands on "::".
# Named captures: a regex map overwrites a location's $1, $2, ...
map $remote_addr $limit_key {
    "~^::(?<limit_p>[0-9a-f]+:[0-9a-f]+)(?::[0-9a-f]+){4}$" 0:0:$limit_p;
    "~^::(?<limit_p>[0-9a-f]+)(?::[0-9a-f]+){4}$" 0:0:0:$limit_p;
    "~^(?<limit_p>[0-9a-f]+)::(?<limit_q>[0-9a-f]+)(?::[0-9a-f]+){4}$" $limit_p:0:0:$limit_q;
    "~^(?<limit_p>[0-9a-f]+:[0-9a-f]+:[0-9a-f]+:[0-9a-f]+):" $limit_p;
    "~^(?<limit_p>[0-9a-f]+:[0-9a-f]+:[0-9a-f]+)::" $limit_p:0;
    "~^(?<limit_p>[0-9a-f]+:[0-9a-f]+)::" $limit_p:0:0;
    "~^(?<limit_p>[0-9a-f]+)::" $limit_p:0:0:0;
    "~^::" 0:0:0:0;
    default $remote_addr;
}

limit_req_zone $limit_key zone=rate_address:10m rate=10r/s;
limit_conn_zone $limit_key zone=conn_address:10m;
limit_conn_zone $server_name zone=conn_total:1m;
`
	);
});

test('limit_zones renders overrides for size, rate, and conn_size', () => {
	const zones = limit_zones({ size: '20m', rate: '600r/m', conn_size: '512k' });
	assert.ok(zones.includes('limit_req_zone $limit_key zone=rate_address:20m rate=600r/m;\n'));
	assert.ok(zones.includes('limit_conn_zone $limit_key zone=conn_address:512k;\n'));
});

test('limit_zones refuses a size, conn_size, or rate that is not in its form', () => {
	for (const size of ['', '10m;', '10m rate=1r/s', '1g', 'm', '10m\n']) {
		assert.throws(() => limit_zones({ size }), /limit_zones: size .* must be a number/, size);
		assert.throws(
			() => limit_zones({ conn_size: size }),
			/limit_zones: conn_size .* must be a number/,
			size
		);
	}
	for (const rate of ['', '10r/s;', '10r/h', '10', 'r/s', '10r/s burst=5', '10r/s\n']) {
		assert.throws(
			() => limit_zones({ rate }),
			/limit_zones: rate .* must be requests per second or minute/,
			rate
		);
	}
});

/**
 * The key nginx's `map` gives `addr`: the first regex entry that matches, in order, its
 * value with the named capture substituted, or the address itself. nginx's map takes
 * PCRE; these entries use nothing JS regexes read differently.
 */
const limit_key_of = (addr: string): string => {
	const entries = [...limit_zones().matchAll(/^ {4}"~(.+)" (\S+);$/gm)];
	assert.equal(entries.length, 8);
	for (const [, pattern, value] of entries) {
		const match = new RegExp(pattern!).exec(addr);
		if (match) return value!.replace(/\$([a-z_]+)/g, (_, name: string) => match.groups![name]!);
	}
	return addr;
};

/**
 * An IPv6 address in RFC 5952 text, which nginx writes `$remote_addr` in but for the
 * dotted tail it gives `::/96` and `::ffff:0:0/96`, tested apart.
 */
const rfc5952 = (groups: Array<number>): string => {
	// the longest run of two or more zero groups, the first of equal ones, becomes `::`
	let best_start = -1;
	let best_length = 1;
	for (let i = 0; i < 8;) {
		if (groups[i] !== 0) {
			i++;
			continue;
		}
		let j = i;
		while (j < 8 && groups[j] === 0) j++;
		if (j - i > best_length) {
			best_start = i;
			best_length = j - i;
		}
		i = j;
	}
	const hex = groups.map((g) => g.toString(16));
	if (best_start === -1) return hex.join(':');
	return `${hex.slice(0, best_start).join(':')}::${hex.slice(best_start + best_length).join(':')}`;
};

test('the limit key is an IPv6 address cut to its /64, and an IPv4 address whole', () => {
	assert.equal(limit_key_of('203.0.113.7'), '203.0.113.7');
	assert.equal(limit_key_of('2001:db8:1:2:3:4:5:6'), '2001:db8:1:2');
	assert.equal(limit_key_of('2001:db8:1:2::'), '2001:db8:1:2');
	assert.equal(limit_key_of('2001:db8:1::5'), '2001:db8:1:0');
	assert.equal(limit_key_of('2001:db8::1'), '2001:db8:0:0');
	assert.equal(limit_key_of('2001::1:2:3:4'), '2001:0:0:0');
	assert.equal(limit_key_of('::1'), '0:0:0:0');
	assert.equal(limit_key_of('::'), '0:0:0:0');
	assert.equal(limit_key_of('::1:2:3:4:5:6'), '0:0:1:2');
	assert.equal(limit_key_of('::1:2:3:4:5'), '0:0:0:1');
	assert.equal(limit_key_of('7::1:2:3:4:5'), '7:0:0:1');
	assert.equal(limit_key_of('::ffff:192.0.2.1'), '0:0:0:0');
	// nginx writes ::/96 with a dotted tail too
	assert.equal(limit_key_of('::0.0.10.119'), '0:0:0:0');
	assert.equal(limit_key_of('::10.102.10.119'), '0:0:0:0');
	// every pattern of zero groups, against the key read from the groups themselves:
	// the four leading ones, each without its leading zeros
	for (let mask = 0; mask < 1 << 8; mask++) {
		const groups = Array.from({ length: 8 }, (_, i) => (mask & (1 << i) ? 0 : 0x1a0 + i));
		const addr = rfc5952(groups);
		const expected = groups
			.slice(0, 4)
			.map((g) => g.toString(16))
			.join(':');
		assert.equal(limit_key_of(addr), expected, addr);
	}
});

test('limit_conn_directives caps the address and site zones, 200 and 512 by default', () => {
	assert.deepEqual(limit_conn_directives(), [
		'limit_conn conn_address 200;',
		'limit_conn conn_total 512;'
	]);
	assert.deepEqual(limit_conn_directives({ conn_per_address: 20, conn_total: 64 }), [
		'limit_conn conn_address 20;',
		'limit_conn conn_total 64;'
	]);
});

test('limit_conn_directives refuses a cap that is not a whole number, or a per-address cap above the total', () => {
	for (const bad of [0, -1, 1.5, Number.NaN]) {
		assert.throws(
			() => limit_conn_directives({ conn_per_address: bad }),
			/conn_per_address .* must be a whole number/
		);
		assert.throws(
			() => limit_conn_directives({ conn_total: bad }),
			/conn_total .* must be a whole number/
		);
	}
	assert.throws(
		() => limit_conn_directives({ conn_per_address: 600 }),
		/conn_per_address 600 exceeds conn_total 512/
	);
});

test('the site caps connections in every proxied location and nowhere else', () => {
	const site = build_site({
		root: '/srv/build',
		csp: CSP,
		conn_per_address: 30,
		conn_total: 90
	});
	assert.equal(site.split('        limit_conn conn_address 30;\n').length - 1, 3);
	assert.equal(site.split('        limit_conn conn_total 90;\n').length - 1, 3);
	assert.equal(site.split('limit_conn ').length - 1, 6, 'only the three proxied locations');
	assert.throws(
		() => build_site({ root: '/srv/build', csp: CSP, conn_per_address: 0 }),
		/conn_per_address 0 must be a whole number/
	);
});

const build_conf = (options?: NginxConfOptions): string =>
	nginx_conf_core({
		main: 'user test;',
		http: '    sendfile on;',
		http_includes: '    include /x/*.conf;',
		...options
	});

test('nginx_conf_core sets the worker limits and timeouts, 4096 connections and 8192 files by default', () => {
	assert.equal(
		build_conf(),
		`# Written by zap over the package's nginx.conf.
user test;
# Workers raise their own open-file limit past the service manager's soft
# one; every connection a worker holds takes a descriptor, and a proxied
# request two.
worker_rlimit_nofile 8192;

events {
    worker_connections 4096;
}

http {
    sendfile on;

    # Client timeouts: the hold a slow client gets on a connection. The body
    # and send timeouts bound the gap between two reads or writes, not the
    # whole transfer.
    client_header_timeout 10s;
    client_body_timeout 20s;
    send_timeout 20s;
    keepalive_timeout 30s;
    reset_timedout_connection on;

    include /x/*.conf;
}
`
	);
	const tuned = build_conf({
		worker_connections: 1000,
		worker_rlimit_nofile: 2000,
		client_header_timeout: '5s',
		client_body_timeout: '1m',
		send_timeout: '500ms',
		keepalive_timeout: '15'
	});
	for (const line of [
		'worker_rlimit_nofile 2000;',
		'worker_connections 1000;',
		'client_header_timeout 5s;',
		'client_body_timeout 1m;',
		'send_timeout 500ms;',
		'keepalive_timeout 15;'
	]) {
		assert.ok(tuned.includes(line), line);
	}
});

test('nginx_conf_core refuses a limit or timeout out of its form', () => {
	assert.throws(() => build_conf({ worker_connections: 0 }), /worker_connections 0 must be/);
	assert.throws(
		() => build_conf({ worker_rlimit_nofile: 1.5 }),
		/worker_rlimit_nofile 1.5 must be/
	);
	assert.throws(
		() => build_conf({ worker_connections: 4096, worker_rlimit_nofile: 8191 }),
		/worker_rlimit_nofile 8191 is less than twice worker_connections 4096/
	);
	for (const bad of ['', '0', '10 s', '10s;', '10d', '-1s', '10s\n']) {
		assert.throws(
			() => build_conf({ keepalive_timeout: bad }),
			/keepalive_timeout .* must be a whole number/,
			bad
		);
	}
});

test('nginx_site_core reproduces a reference site byte-for-byte', () => {
	const site = build_site({
		root: '/home/app/app/current/build',
		csp: CSP,
		ssl: 'snippet',
		client_max_body_size: '4m',
		client_max_body_size_comment: 'the app has no large uploads — keep request bodies modest.',
		spa_try_files: '$uri $uri/index.html /200.html'
	});

	const expected = `# Main HTTPS server
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name {{domain}};

    ssl_certificate /etc/letsencrypt/live/{{domain}}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{{domain}}/privkey.pem;
    include /etc/nginx/snippets/ssl_params.conf;

    server_tokens off;

    # Rate limiting is scoped to the proxied /api, /health, and /ready locations, NOT
    # applied server-wide. A global limit_req here also throttles the static
    # /_app/* chunks, and the SPA cold-loads dozens of them in one parallel
    # burst — exceeding the burst and rejecting assets, which breaks
    # hydration. Static assets are fingerprinted and immutable; they don't
    # need request-rate protection.

    # Throttling answers 429, not nginx's default 503. A throttled client is
    # being asked to slow down, not told the server is unavailable: 429 is the
    # status clients back off on, and it keeps rate limiting out of the 5xx
    # bucket that uptime monitoring reads as an outage. Set server-level so
    # every limit_req below inherits it. The connection caps answer the same
    # way: past one, the client is asked to come back.
    limit_req_status 429;
    limit_conn_status 429;

    # the app has no large uploads — keep request bodies modest.
    client_max_body_size 4m;

    root /home/app/app/current/build;

    # Security headers
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Content-Security-Policy "${CSP}" always;

    # API and health routes -> backend. The /api prefix covers the backend's
    # HTTP API and any WebSocket under it; the upgrade headers below carry both.
    location /api {
        # Rate limit dynamic API traffic only, per client address. burst absorbs
        # the requests a page sends at once on load. This is one coarse limit
        # for the whole prefix: tighter per-route limits (on a login, say) are
        # the backend's to enforce.
        limit_req zone=rate_address burst=50 nodelay;
        # Connections held at once, per address and for the whole site; a
        # WebSocket counts for as long as it is open.
        limit_conn conn_address 200;
        limit_conn conn_total 512;

        proxy_pass http://127.0.0.1:{{port}};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_cache_bypass $http_upgrade;

        # Forward the client's Authorization header, so bearer-token API clients
        # work through nginx. nginx checks no credential: the backend decides
        # what a token may do, and is expected to refuse one where it shouldn't
        # be used (sent from a browser page, say, or to a route that takes
        # only a session) and to limit failed attempts.
        proxy_set_header Authorization $http_authorization;

        # Timeouts
        proxy_connect_timeout 60s;
        proxy_send_timeout 60s;
        proxy_read_timeout 60s;
    }

    location /health {
        # A probe carries no body. Pages probe it beside their /api calls, which
        # share the per-address bucket, so it takes /api's burst.
        limit_req zone=rate_address burst=50 nodelay;
        limit_conn conn_address 200;
        limit_conn conn_total 512;
        client_max_body_size 1k;

        proxy_pass http://127.0.0.1:{{port}};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # Readiness check, answered by the backend: a zap deploy with a health gate
    # polls it after each release and rolls the release back on a failing
    # answer (a 404 reads as no readiness check unless the gate's path is
    # /ready). Proxied like /health so it reaches the backend rather than
    # 404ing at nginx.
    location = /ready {
        limit_req zone=rate_address burst=5 nodelay;
        limit_conn conn_address 200;
        limit_conn conn_total 512;
        client_max_body_size 1k;
        proxy_pass http://127.0.0.1:{{port}};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # Static files with caching
    location /_app {
        expires 1y;
        add_header Cache-Control "public, immutable";
        add_header Strict-Transport-Security "max-age=31536000" always;
        add_header X-Frame-Options "SAMEORIGIN" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header Referrer-Policy "strict-origin-when-cross-origin" always;
        add_header Content-Security-Policy "${CSP}" always;
        try_files $uri =404;
    }

    # Serve static files, fall back to the SPA shell for client-side routes.
    #
    # Cache-Control on the HTML entry point: force revalidation on every
    # request (browser sends If-None-Match, server returns 304 if unchanged
    # ~ a few hundred bytes). Without this, browsers apply heuristic
    # caching to the shell, which after a deploy means they serve the OLD
    # shell — and the old shell references OLD hashed /_app/* asset URLs
    # that no longer exist in the new release directory. Result: broken
    # page until the user hard-refreshes one or more times. The /_app/*
    # assets above are content-hashed and immutable, so they can stay
    # cached forever — only the entry point needs to revalidate.
    location / {
        # nginx drops inherited add_header directives in any location that sets
        # its own, so the security headers + CSP must be repeated here — this is
        # the HTML (prerendered routes and the SPA shell), where they matter most.
        add_header Cache-Control "no-cache, must-revalidate" always;
        add_header Strict-Transport-Security "max-age=31536000" always;
        add_header X-Frame-Options "SAMEORIGIN" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header Referrer-Policy "strict-origin-when-cross-origin" always;
        add_header Content-Security-Policy "${CSP}" always;
        # Serve prerendered route HTML when present (a real <title> and content,
        # for SEO); fall back to the SPA shell for client-side routes.
        try_files $uri $uri/index.html /200.html;
    }
}

# HTTP -> HTTPS redirect
server {
    listen 80;
    listen [::]:80;
    server_name {{domain}};

    # ACME HTTP-01 challenge (certbot --webroot). Served over plain HTTP and
    # NOT redirected, so certbot renew works with nginx running on port 80
    # (the standalone authenticator the first issuance uses can't bind 80
    # while nginx holds it).
    location /.well-known/acme-challenge/ {
        root /var/www/certbot;
        default_type "text/plain";
        try_files $uri =404;
    }

    location / {
        return 301 https://{{domain}}$request_uri;
    }
}
`;

	assert.equal(site, expected);
});

test('ssl: certbot emits the certbot-managed SSL lines and not the snippet include', () => {
	const site = build_site({
		root: '/home/app/app/current/build',
		csp: CSP,
		ssl: 'certbot'
	});

	assert.ok(
		site.includes('    include /etc/letsencrypt/options-ssl-nginx.conf;\n'),
		'certbot options include'
	);
	assert.ok(
		site.includes('    ssl_dhparam /etc/letsencrypt/ssl-dhparams.pem;\n'),
		'certbot ssl_dhparam'
	);
	assert.ok(
		!site.includes('/etc/nginx/snippets/ssl_params.conf'),
		'no snippet include in certbot mode'
	);
});

test('ssl defaults to the snippet include', () => {
	const site = build_site({ root: '/srv/build', csp: CSP });

	assert.ok(
		site.includes('    include /etc/nginx/snippets/ssl_params.conf;\n'),
		'snippet include by default'
	);
	assert.ok(!site.includes('options-ssl-nginx.conf'), 'no certbot options by default');
});

test('omitting client_max_body_size omits the directive', () => {
	const site = build_site({ root: '/srv/build', csp: CSP });

	// the probes carry a cap of their own; the server has none
	assert.ok(!site.includes('\n    client_max_body_size'), 'no client_max_body_size line');
	// The rate-limit paragraph still flows straight into `root` — the omitted
	// block leaves no stray blank line behind it.
	assert.ok(
		site.includes('    limit_conn_status 429;\n\n    root /srv/build;'),
		'rate-limit paragraph flows into root with one blank line'
	);
});

test('error_page_404 renders before the SPA catch-all', () => {
	const site = build_site({
		root: '/srv/build',
		csp: CSP,
		error_page_404: '/404.html'
	});

	assert.ok(site.includes('    error_page 404 /404.html;\n'), 'error_page line present');
	// It sits between the `/_app` block's `try_files` and the SPA catch-all comment.
	const error_index = site.indexOf('error_page 404');
	const app_index = site.indexOf('location /_app');
	const catchall_index = site.indexOf('# Serve static files, fall back to the SPA shell');
	assert.ok(error_index > app_index, 'error_page after the /_app block');
	assert.ok(error_index < catchall_index, 'error_page before the SPA catch-all');
});

test('error_page_404 is omitted by default', () => {
	const site = build_site({ root: '/srv/build', csp: CSP });
	assert.ok(!site.includes('error_page'), 'no error_page line by default');
});

test('extra_locations are injected verbatim before the /_app static block', () => {
	const extra = `    # app-specific block
    location /custom {
        return 404;
    }`;
	const site = build_site({
		root: '/srv/build',
		csp: CSP,
		extra_locations: extra
	});

	assert.ok(site.includes(extra), 'extra_locations rendered verbatim');
	const extra_index = site.indexOf('location /custom');
	const health_index = site.indexOf('location /health');
	const app_index = site.indexOf('location /_app');
	assert.ok(extra_index > health_index, 'extra_locations after /health');
	assert.ok(extra_index < app_index, 'extra_locations before /_app');
});

test('http2 defaults on, on both HTTPS sockets and nowhere else', () => {
	const site = build_site({ root: '/srv/build', csp: CSP });
	// The `listen` parameter, not the `http2 on;` directive: the directive needs
	// nginx >= 1.25.1 and the fleet runs 1.24, where it fails `nginx -t`.
	assert.ok(!site.includes('http2 on;'), 'not the 1.25.1+ directive form');
	assert.ok(site.includes('    listen 443 ssl http2;\n'), 'ipv4 socket');
	assert.ok(site.includes('    listen [::]:443 ssl http2;\n'), 'ipv6 socket');
	// the redirect server is plaintext HTTP/1.1; h2 there would be h2c, not this
	assert.equal(site.match(/http2/g)?.length, 2, 'HTTPS server only');
});

test('http2: false omits the parameter', () => {
	const site = build_site({ root: '/srv/build', csp: CSP, http2: false });
	assert.ok(!site.includes('http2'), 'no http2 anywhere');
	assert.ok(site.includes('    listen 443 ssl;\n    listen [::]:443 ssl;\n'), 'listen pair intact');
});

test('api_burst overrides the /api limit_req burst', () => {
	const site = build_site({
		root: '/srv/build',
		csp: CSP,
		api_burst: 100
	});
	assert.ok(site.includes('limit_req zone=rate_address burst=100 nodelay;'), 'burst from input');
});

test('acme_webroot overrides the challenge root in the redirect server', () => {
	const site = build_site({
		root: '/srv/build',
		csp: CSP,
		acme_webroot: '/srv/acme'
	});
	assert.ok(site.includes('        root /srv/acme;\n'), 'acme_webroot from input');
});

test('redirect_domains adds an HTTPS redirect server and joins the HTTP server_name', () => {
	const site = build_site({
		root: '/srv/build',
		csp: CSP,
		redirect_domains: ['www.{{domain}}', 'old.example.org']
	});

	const expected_redirect = `
# HTTPS redirect to the canonical domain
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name www.{{domain}} old.example.org;

    ssl_certificate /etc/letsencrypt/live/{{domain}}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{{domain}}/privkey.pem;
    include /etc/nginx/snippets/ssl_params.conf;

    server_tokens off;

    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    location / {
        return 301 https://{{domain}}$request_uri;
    }
}

# HTTP -> HTTPS redirect
`;
	assert.ok(
		site.includes(expected_redirect),
		'redirect server sits between the main and HTTP servers'
	);
	assert.ok(
		site.includes('    server_name {{domain}} www.{{domain}} old.example.org;\n'),
		'HTTP server answers for every name'
	);
	assert.equal(
		site.split('server_name {{domain}};').length - 1,
		1,
		'the main HTTPS server keeps the canonical name alone'
	);
});

test('redirect_domains omitted emits no redirect server', () => {
	const site = build_site({ root: '/srv/build', csp: CSP });

	assert.ok(!site.includes('# HTTPS redirect to the canonical domain'));
	assert.equal(site.split('server_name {{domain}};').length - 1, 2, 'HTTPS + HTTP servers');
});

test('the output ends with a trailing newline', () => {
	const site = build_site({ root: '/srv/build', csp: CSP });
	assert.ok(site.endsWith('\n'), 'trailing newline');
});

test('nginx_config_verify runs NGINX_VALIDATE as its one assertion', () => {
	assert.deepEqual(nginx_config_verify(), {
		assertions: [{ type: 'command', run: NGINX_VALIDATE }]
	});
});

test('every HTTPS location that sets its own headers carries the full set, the CSP included', () => {
	const site = build_site({ root: '/srv/app/build', csp: CSP });
	const https = site.slice(0, site.indexOf('# HTTP -> HTTPS redirect'));
	const blocks = https.split(/\n {4}location /).slice(1);
	let checked = 0;
	for (const block of blocks) {
		const body = block.slice(0, block.indexOf('\n    }'));
		if (!body.includes('add_header')) continue;
		checked++;
		for (const directive of site_security_header_directives({ csp: CSP, hsts: {} })) {
			assert.ok(body.includes(directive), `${body.split('\n', 1)[0]}: ${directive}`);
		}
	}
	assert.equal(checked, 2, 'the /_app and SPA blocks set their own headers');
});

test('site_security_header_directives is the base set plus the site CSP', () => {
	assert.deepEqual(site_security_header_directives({ csp: CSP, hsts: {} }), [
		...security_header_directives({ hsts: {} }),
		`add_header Content-Security-Policy "${CSP}" always;`
	]);
	const hsts = { include_subdomains: true };
	assert.deepEqual(site_security_header_directives({ csp: CSP, hsts }), [
		...security_header_directives({ hsts }),
		`add_header Content-Security-Policy "${CSP}" always;`
	]);
	assert.ok(
		!security_header_directives({ hsts: {} }).some((directive) =>
			directive.includes('Content-Security')
		)
	);
	assert.throws(
		() => site_security_header_directives({ csp: 'a"; add_header X y', hsts: {} }),
		/must hold no/
	);
	assert.throws(() => site_security_header_directives({ csp: 'a\nb', hsts: {} }), /must hold no/);
});

test('refuses an extra_locations block that sets a header but no CSP', () => {
	const site = (extra_locations: string) =>
		build_site({ root: '/srv/app/build', csp: CSP, extra_locations });
	const headers = site_security_header_directives({ csp: CSP, hsts: {} })
		.map((d) => `        ${d}`)
		.join('\n');
	// none set: the block inherits the server's set
	site(`    location /a {\n        proxy_pass http://127.0.0.1:1;\n    }`);
	// the full set, or a policy of its own
	site(`    location /a {\n        add_header Cache-Control "no-store" always;\n${headers}\n    }`);
	site(
		`    location /f {\n        add_header content-security-policy "sandbox" always;\n        add_header X-Content-Type-Options "nosniff" always;\n    }`
	);
	// a `\${name}` variable's braces are part of its word, not a block holding it
	site(
		`    location /a {\n        add_header X-A "1";\n        add_header Content-Security-Policy default-src\${x};\n    }`
	);
	for (const extra of [
		`    location /mapdata/ {\n        add_header Cache-Control "public, max-age=3600" always;\n    }`,
		// a CSP in a comment or a nested block is not this block's
		`    location /a {\n        # add_header Content-Security-Policy "x";\n        add_header X-A "1";\n    }`,
		`    location /a {\n        add_header X-A "1";\n        location /a/b {\n            add_header Content-Security-Policy "x";\n        }\n    }`,
		`    location /a {\n        if ($x) {\n            add_header X-A "1";\n        }\n${headers}\n    }`,
		// an escaped quote doesn't end a quoted value early, and the block after is read
		`    location /a { add_header X-A "a\\"b" always; add_header X-B "1"; } location /b { add_header X-C "1"; }`,
		`    location /a { add_header X-A 'a\\'b' always; add_header X-B "1"; } location /b { add_header X-C "1"; }`,
		// an empty policy is none
		`    location /a {\n        add_header Content-Security-Policy "" always;\n    }`,
		`    location /a {\n        add_header Content-Security-Policy " " always;\n    }`
	]) {
		assert.throws(
			() => site(extra),
			/sets add_header but no non-empty Content-Security-Policy.*site_security_header_directives\(\{csp, hsts\}\)/,
			extra
		);
	}
});

test('refuses a CSP that would end or escape its quoted value', () => {
	for (const csp of ['a"b', 'a\\', "default-src 'self' $host", 'a\rb']) {
		assert.throws(() => site_security_header_directives({ csp, hsts: {} }), /must hold no/, csp);
	}
});

test('the catch-all is the default_server on every socket the site listens on, with its http2', () => {
	const sockets = (text: string) =>
		[...text.matchAll(/^\s*listen (.*);$/gm)].map((m) => m[1]!.replace(' default_server', ''));
	for (const http2 of [true, false]) {
		const site = build_site({ root: '/srv/app/build', csp: CSP, http2 });
		const catch_all = nginx_catch_all_server({ http2, ssl_snippet_path: SSL_PARAMS_PATH });
		assert.deepEqual(
			new Set(sockets(catch_all)),
			new Set(sockets(site)),
			`the catch-all listens where the site does, with the same parameters (http2 ${http2})`
		);
		assert.ok(
			sockets(catch_all).length === catch_all.match(/default_server/g)?.length,
			'every catch-all socket is the default'
		);
		assert.ok(!site.includes('default_server'), 'the site claims none');
	}
	const text = nginx_catch_all_server({ ssl_snippet_path: SSL_PARAMS_PATH });
	assert.ok(text.includes('\n    ssl_reject_handshake on;\n    return 444;\n'), text);
	// the site's SSL parameters, as the site includes them, in either mode
	for (const ssl of ['snippet', 'certbot'] as const) {
		const site = build_site({ root: '/srv/app/build', csp: CSP, ssl });
		const catch_all = nginx_catch_all_server({ ssl, ssl_snippet_path: SSL_PARAMS_PATH });
		const params = (t: string) =>
			t.split('\n').filter((l) => /^ {4}(include|ssl_dhparam) /.test(l));
		assert.deepEqual(params(catch_all), [...new Set(params(site))], ssl);
		assert.ok(params(catch_all).length > 0, ssl);
	}
	assert.ok(!text.includes('ssl_certificate'), 'no certificate to show');
});

test('nginx_site_core returns the template content with its two values and their kinds', () => {
	const content = nginx_site_core({
		ssl_snippet_path: '/etc/nginx/snippets/ssl_params.conf',
		domain: 'app.example.com',
		port: 4040,
		root: '/home/app/app/current/build',
		csp: CSP,
		ssl: 'certbot',
		redirect_domains: ['www.{{domain}}']
	});
	assert.equal(content.type, 'template');
	assert.deepEqual(content.vars, { domain: 'app.example.com', port: 4040 });
	assert.deepEqual(content.kinds, { domain: 'hostname', port: 'port' });
	const placeholders = new Set([...content.template.matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]));
	assert.deepEqual(placeholders, new Set(Object.keys(content.kinds)));
});

/** The core with the test's fixed domain and port, returning the whole content. */
const build_content = (
	options: Omit<NginxSiteCoreOptions, 'ssl_snippet_path' | 'domain' | 'port'>
) =>
	nginx_site_core({
		ssl_snippet_path: '/etc/nginx/snippets/ssl_params.conf',
		domain: env_ref('DEPLOY_DOMAIN'),
		port: '4040',
		...options
	});

test('a redirect_domains reference becomes its own hostname variable', () => {
	const mirror = env_ref('MIRROR_DOMAIN');
	const content = build_content({ root: '/srv/build', csp: CSP, redirect_domains: [mirror] });

	assert.deepEqual(content.vars, {
		domain: env_ref('DEPLOY_DOMAIN'),
		port: '4040',
		redirect_domain_0: mirror
	});
	assert.deepEqual(content.kinds, {
		domain: 'hostname',
		port: 'port',
		redirect_domain_0: 'hostname'
	});
	assert.ok(!content.template.includes('\uFDD0'), 'the template carries no reference');
	assert.ok(
		content.template.includes('    server_name {{redirect_domain_0}};\n'),
		'redirect server'
	);
	assert.ok(
		content.template.includes('    server_name {{domain}} {{redirect_domain_0}};\n'),
		'HTTP server'
	);
});

test('redirect_domains mixes literal names and references, each variable named by its index', () => {
	const mirror = env_ref('MIRROR_DOMAIN');
	const legacy = `old.${env_ref('LEGACY_ZONE')}`;
	const content = build_content({
		root: '/srv/build',
		csp: CSP,
		redirect_domains: ['www.{{domain}}', mirror, 'old.example.org', legacy]
	});

	assert.deepEqual(content.vars, {
		domain: env_ref('DEPLOY_DOMAIN'),
		port: '4040',
		redirect_domain_1: mirror,
		redirect_domain_3: legacy
	});
	assert.deepEqual(content.kinds, {
		domain: 'hostname',
		port: 'port',
		redirect_domain_1: 'hostname',
		redirect_domain_3: 'hostname'
	});
	assert.ok(
		content.template.includes(
			'    server_name www.{{domain}} {{redirect_domain_1}} old.example.org {{redirect_domain_3}};\n'
		),
		'redirect server, in entry order'
	);
	assert.ok(
		content.template.includes(
			'    server_name {{domain}} www.{{domain}} {{redirect_domain_1}} old.example.org {{redirect_domain_3}};\n'
		),
		'HTTP server, in entry order'
	);
	const placeholders = new Set([...content.template.matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]));
	assert.deepEqual(placeholders, new Set(Object.keys(content.vars)));
});

test('refuses a literal redirect_domains entry that is not a host name', () => {
	for (const name of [
		'{{mirror}}',
		'{{port}}.example.org',
		'www{{domain}}',
		'',
		'a..b',
		'-a.example.org',
		'a-.example.org',
		'*.example.org',
		'a_b.example.org',
		'a.example.org;',
		'a.example.org b.example.org',
		'a.example.org}',
		'a.example.org\n',
		`${'a'.repeat(64)}.example.org`,
		`${'a.'.repeat(127)}ab`
	]) {
		assert.throws(
			() => build_content({ root: '/srv/build', csp: CSP, redirect_domains: [name] }),
			/redirect_domains\[0\] .* must be a host name/,
			name
		);
	}
	// whole labels may be the placeholder, and a long name is a host name
	build_content({
		root: '/srv/build',
		csp: CSP,
		redirect_domains: ['www.{{domain}}', '{{domain}}.example.org', `${'a'.repeat(63)}.example.org`]
	});
});

test('refuses a redirect_domains reference that also holds a placeholder', () => {
	assert.throws(
		() =>
			build_content({
				root: '/srv/build',
				csp: CSP,
				redirect_domains: [`www.${env_ref('ZONE')}.{{domain}}`]
			}),
		/redirect_domains\[0\] carries a reference and a `\{\{`/
	);
});

test('refuses another input writing a redirect_domains reference placeholder', () => {
	assert.throws(
		() =>
			build_content({
				root: '/srv/build',
				csp: CSP,
				redirect_domains: [env_ref('MIRROR_DOMAIN')],
				extra_locations: `    location /m {\n        return 301 https://{{redirect_domain_0}};\n    }`
			}),
		/the placeholder `\{\{redirect_domain_0\}\}` is the redirect_domains reference's own/
	);
});

test('hsts sets the Strict-Transport-Security header of every HTTPS server alike', () => {
	const hsts_lines = (site: string) =>
		site.split('\n').filter((line) => line.includes('Strict-Transport-Security'));
	const cases: Array<[Parameters<typeof build_site>[0]['hsts'], string | null]> = [
		[undefined, '"max-age=31536000"'],
		[{}, '"max-age=31536000"'],
		[{ include_subdomains: true }, '"max-age=31536000; includeSubDomains"'],
		[{ max_age: 0 }, '"max-age=0"'],
		[{ max_age: 600, include_subdomains: true }, '"max-age=600; includeSubDomains"'],
		[false, null]
	];
	for (const [hsts, value] of cases) {
		const site = build_site({
			root: '/srv/build',
			csp: CSP,
			hsts,
			redirect_domains: ['www.{{domain}}']
		});
		const lines = hsts_lines(site);
		if (value === null) {
			assert.deepEqual(lines, [], 'no header anywhere');
			continue;
		}
		// the main server, its /_app and SPA blocks, and the redirect server
		assert.equal(lines.length, 4, JSON.stringify(hsts));
		for (const line of lines) {
			assert.equal(
				line.trim(),
				`add_header Strict-Transport-Security ${value} always;`,
				JSON.stringify(hsts)
			);
		}
		assert.deepEqual(
			security_header_directives({ hsts: hsts ?? {} }).filter((d) =>
				d.includes('Strict-Transport-Security')
			),
			[`add_header Strict-Transport-Security ${value} always;`]
		);
	}
	assert.ok(
		!security_header_directives({ hsts: false }).some((d) =>
			d.includes('Strict-Transport-Security')
		)
	);
});

test('refuses an hsts max_age that is not a whole number of seconds', () => {
	for (const max_age of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
		assert.throws(
			() => build_site({ root: '/srv/build', csp: CSP, hsts: { max_age } }),
			/nginx_site_core: hsts\.max_age .* must be a whole number/,
			String(max_age)
		);
		assert.throws(
			() => security_header_directives({ hsts: { max_age } }),
			/security_header_directives: hsts\.max_age/,
			String(max_age)
		);
	}
});

test('the comments the site writes make no claim about a particular backend', () => {
	const site = build_site({ root: '/srv/build', csp: CSP });
	const comments = site
		.split('\n')
		.filter((line) => line.trim().startsWith('#'))
		.join('\n');
	for (const word of ['fuz_app', 'spine', 'is_browser_context', 'credential_types', 'daemon']) {
		assert.notInclude(comments, word);
	}
	// the shell's name is `spa_try_files`'s, not the comments'
	assert.notInclude(comments, '200.html');
});

test('refuses a value that would end its directive or change how nginx reads it', () => {
	const structural = [';', '{', '}', '"', "'", '#', '\\', '\t', '\r', '\n', '\0'];
	const one_word: Array<'root' | 'acme_webroot'> = ['root', 'acme_webroot'];
	for (const field of one_word) {
		for (const value of [...structural.map((c) => `/srv/a${c}b`), '/srv/a b', '', ' ']) {
			assert.throws(
				() => build_site({ root: '/srv/build', csp: CSP, [field]: value }),
				new RegExp(`nginx_site_core: ${field} `),
				`${field}: ${JSON.stringify(value)}`
			);
		}
	}
	const words: Array<'spa_try_files' | 'error_page_404'> = ['spa_try_files', 'error_page_404'];
	for (const field of words) {
		for (const value of [...structural.map((c) => `$uri ${c} /200.html`), '', ' ']) {
			assert.throws(
				() => build_site({ root: '/srv/build', csp: CSP, [field]: value }),
				new RegExp(`nginx_site_core: ${field} .* must be nginx words`),
				`${field}: ${JSON.stringify(value)}`
			);
		}
		// several words, and nginx variables, are the field's form
		build_site({ root: '/srv/build', csp: CSP, [field]: '$uri $uri.html =404' });
	}
	for (const ssl_snippet_path of ['/etc/a;b', '/etc/a b', '/etc/a\nb', '']) {
		assert.throws(
			() =>
				nginx_site_core({
					ssl_snippet_path,
					domain: 'app.example.com',
					port: '4040',
					root: '/srv/build',
					csp: CSP
				}),
			/nginx_site_core: ssl_snippet_path /,
			ssl_snippet_path
		);
		assert.throws(
			() => nginx_catch_all_server({ ssl_snippet_path }),
			/nginx_catch_all_server: ssl_snippet_path /,
			ssl_snippet_path
		);
	}
	// unused in certbot mode, so not read
	nginx_catch_all_server({ ssl: 'certbot', ssl_snippet_path: '' });
	for (const client_max_body_size of ['', '4m;', '4 m', '4t', 'm', '4m\n']) {
		assert.throws(
			() => build_site({ root: '/srv/build', csp: CSP, client_max_body_size }),
			/nginx_site_core: client_max_body_size .* must be a number/,
			client_max_body_size
		);
	}
	for (const client_max_body_size of ['4m', '15M', '900', '1g', '512k']) {
		build_site({ root: '/srv/build', csp: CSP, client_max_body_size });
	}
	for (const comment of ['a\nlocation / {}', 'a\rb']) {
		assert.throws(
			() =>
				build_site({
					root: '/srv/build',
					csp: CSP,
					client_max_body_size: '4m',
					client_max_body_size_comment: comment
				}),
			/nginx_site_core: client_max_body_size_comment must be one line/,
			comment
		);
	}
	// a comment runs to the end of its line, so anything else in one line is text
	build_site({
		root: '/srv/build',
		csp: CSP,
		client_max_body_size: '4m',
		client_max_body_size_comment: 'caps "uploads"; see {upload_route} # here'
	});
	for (const api_burst of [-1, 1.5, Number.NaN]) {
		assert.throws(
			() => build_site({ root: '/srv/build', csp: CSP, api_burst }),
			/nginx_site_core: api_burst .* must be a whole number/,
			String(api_burst)
		);
	}
	build_site({ root: '/srv/build', csp: CSP, api_burst: 0 });
});

test('refuses a missing or empty csp, and an hsts that is neither options nor false', () => {
	const site = (options: Record<string, unknown>) =>
		build_site({ root: '/srv/build', csp: CSP, ...options });
	for (const csp of [undefined, null, '', '  ', 42]) {
		assert.throws(() => site({ csp }), /^nginx_site_core: csp is required/, String(csp));
		assert.throws(
			() => site_security_header_directives({ csp: csp as string, hsts: {} }),
			/^site_security_header_directives: csp is required/,
			String(csp)
		);
	}
	assert.throws(() => site({ csp: 'a\0b' }), /^nginx_site_core: csp .* must hold no/);
	assert.throws(() => site_security_header_directives({ csp: 'a\0b', hsts: {} }), /must hold no/);
	for (const hsts of [null, 'on', 1, true]) {
		assert.throws(() => site({ hsts }), /^nginx_site_core: hsts must be the header's options/);
		assert.throws(
			() => security_header_directives({ hsts: hsts as never }),
			// `null` reads as missing, the rest as not options
			/^security_header_directives: hsts (is required|must be the header's options)/
		);
	}
});

test('the header helpers take the site hsts with no default, so a block matches the site', () => {
	const hsts = { include_subdomains: true };
	assert.include(
		security_header_directives({ hsts }),
		'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'
	);
	// a config evaluated as JavaScript can leave it out, pass null, or pass nothing at all
	for (const loose of [{}, { hsts: null }, undefined, null]) {
		assert.throws(
			() => security_header_directives(loose as never),
			/^security_header_directives: hsts is required/,
			JSON.stringify(loose)
		);
	}
	for (const loose of [{ csp: CSP }, { csp: CSP, hsts: null }]) {
		assert.throws(
			() => site_security_header_directives(loose as never),
			/^security_header_directives: hsts is required/,
			JSON.stringify(loose)
		);
	}
	for (const loose of [undefined, null, { hsts: {} }]) {
		assert.throws(
			() => site_security_header_directives(loose as never),
			/^site_security_header_directives: csp is required/,
			JSON.stringify(loose)
		);
	}
	// the site's own blocks repeat exactly the set a block of the caller's gets
	const site = build_site({ root: '/srv/build', csp: CSP, hsts });
	for (const directive of site_security_header_directives({ csp: CSP, hsts })) {
		assert.include(site, `        ${directive}\n`);
	}
});

test('spa_headers render in location / after Cache-Control, before the security set', () => {
	const site = build_site({
		root: '/srv/build',
		csp: CSP,
		spa_headers: [['Vary', 'Cookie, Accept-Language']]
	});
	const catchall = site.slice(site.indexOf('    location / {'));
	const vary = catchall.indexOf('        add_header Vary "Cookie, Accept-Language" always;\n');
	assert.ok(vary > catchall.indexOf('Cache-Control'), 'after Cache-Control');
	assert.ok(vary < catchall.indexOf('Content-Security-Policy'), 'before the security set');
	assert.equal(site.match(/add_header Vary/g)?.length, 1, 'only in location /');
});

test('spa_headers default to none', () => {
	const site = build_site({ root: '/srv/build', csp: CSP });
	assert.ok(!site.includes('Vary'), 'no extra header by default');
});

test('spa_headers refuse a malformed name, a header location / sets, and a breaking value', () => {
	const cases: Array<[readonly [string, string], RegExp]> = [
		[['Bad Name', 'x'], /must be a header name/],
		[['', 'x'], /must be a header name/],
		[['cache-control', 'no-store'], /already sets/],
		[['Content-Security-Policy', "default-src 'none'"], /already sets/],
		[['Vary', ''], /must be non-empty/],
		[['Vary', 'Cookie"; add_header X "y'], /must be non-empty with no/],
		[['Vary', '$http_cookie'], /must be non-empty with no/],
		[['Vary', 'a\nb'], /must be non-empty with no/]
	];
	for (const [header, pattern] of cases) {
		assert.throws(
			() => build_site({ root: '/srv/build', csp: CSP, spa_headers: [header] }),
			pattern,
			JSON.stringify(header)
		);
	}
});

test('http_directives render verbatim above the servers', () => {
	const map = `map $cookie_app_locale $app_locale_prefix {
    default "";
    es /es;
}`;
	const site = build_site({ root: '/srv/build', csp: CSP, http_directives: map });
	assert.ok(site.startsWith(`${map}\n\n# Main HTTPS server\nserver {`), site.slice(0, 200));
});

test('http_directives are omitted by default', () => {
	const site = build_site({ root: '/srv/build', csp: CSP });
	assert.ok(site.startsWith('# Main HTTPS server\n'), 'the site starts at its server');
});

test('http_directives refuse a server or location block', () => {
	for (const directives of [
		'server {\n    listen 80;\n}',
		'map $a $b { default 1; }\nserver { listen 81; }',
		'location / { return 404; }'
	]) {
		assert.throws(
			() => build_site({ root: '/srv/build', csp: CSP, http_directives: directives }),
			/doesn't belong in http context/,
			directives
		);
	}
});

test('spa_headers refuse a name given twice, compared without case', () => {
	assert.throws(
		() =>
			build_site({
				root: '/srv/build',
				csp: CSP,
				spa_headers: [
					['Vary', 'Cookie'],
					['vary', 'Accept-Language']
				]
			}),
		/names vary again/
	);
});

test('an empty http_directives is omitted', () => {
	const site = build_site({ root: '/srv/build', csp: CSP, http_directives: '' });
	assert.ok(site.startsWith('# Main HTTPS server\n'), 'the site starts at its server');
});
