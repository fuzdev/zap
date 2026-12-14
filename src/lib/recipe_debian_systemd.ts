/**
 * Recipe for a hardened systemd service unit.
 *
 * The Alpine/OpenRC sibling is `recipe_alpine_openrc.ts`'s
 * `hardened_openrc_service` — a different artifact with a different security
 * model (the two share only the broad options shape, not content).
 *
 * `hardened_systemd_unit` builds the unit-file text for a long-running network
 * service (a compiled Rust daemon, a Node process, or any comparable service that
 * talks to a local PostgreSQL). It captures a security-hardening directive set
 * that server configs otherwise copy by hand —
 * `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=read-only`, the
 * kernel/namespace/realtime restrictions, an empty capability bounding set, the
 * `@system-service` syscall filter, `UMask=0077`, a user namespace of its own
 * (`PrivateUsers`), no view of `/run/user`, and
 * `SystemCallArchitectures=native` — as one reusable string builder so every
 * service converges on the same baseline.
 *
 * ## Loosening the baseline
 *
 * Four defaults are tight enough that a service may need one opened, each
 * through its own option, so the loosening is written where it is reviewed:
 *
 * - `capabilities` — the bounding set is empty unless the service names the
 *   capabilities it holds, which it is then also granted as ambient (a
 *   `CAP_NET_BIND_SERVICE` listener on a port below 1024).
 * - `system_call_filter` — `@system-service` with `EPERM` for anything outside
 *   it, so a refused call fails where the program can report it instead of
 *   killing the process. `false` drops the filter.
 * - `umask` — `0077`, so what the service creates is its own. A service whose
 *   files another account reads (an nginx `X-Accel-Redirect` or `alias` over a
 *   store the service writes) passes the mode that account needs, e.g. `'0022'`.
 * - `private_users` — the service runs in its own user namespace, where only root,
 *   its own account, and `nobody` exist. Code that takes over the service can't read a
 *   same-account process outside it through `/proc/<pid>/root` (it can still signal
 *   one). `false` is for a service that needs capabilities on the host,
 *   which it has none of there, or that checks other accounts' ids.
 *
 * The unit refuses `root` as its `user` or `group`, and either given as a number: the
 * hardening block assumes an unprivileged account, and root would make most of it moot.
 *
 * Recipes are imported at config eval time inside zap's sandboxed config eval
 * (`gro eval`), which has no network, no writes, and no environment, and where
 * the clock and randomness throw. This module is therefore a **pure function**: it only assembles a
 * string from its arguments — no I/O, no clock, no randomness, no imports
 * beyond types. The output is deterministic for given inputs (stable ordering,
 * trailing newline), so it stays a reliable content-addressed plan artifact.
 *
 * The caller wraps the result in a file resource, e.g.
 * `zap.file({id: 'myapp-unit', path: '/etc/systemd/system/myapp.service', content: {type: 'inline', content: hardened_systemd_unit({...})}})`.
 *
 * ## Environment injection: `env_file` vs `--env-file`
 *
 * Two ways to get env into the service, mutually exclusive in practice:
 *
 * - Set `env_file` to emit an `EnvironmentFile=` directive — systemd loads the
 *   file and the process reads its env (the compiled-binary path, where the
 *   daemon reads process env, not a file).
 * - Omit `env_file` and bake `--env-file=<path>` (or equivalent) into `exec_start`
 *   — the runtime loads the file itself (the Node path), so no
 *   `EnvironmentFile=` line is emitted at all.
 *
 * @module
 */

import { ACCOUNT_NAME, MEMORY_MAX_FLOOR, memory_bytes } from './shell.ts';

/**
 * Options for `hardened_systemd_unit`.
 *
 * Required fields are the real per-service variations across deploys
 * (`description`, `exec_start`, `user`, `working_directory`,
 * `read_write_paths`); everything else defaults to the shared baseline.
 */
export interface HardenedSystemdUnitOptions {
	/** `Description=` — human-readable unit description (e.g. the domain). */
	description: string;
	/**
	 * `ExecStart=` — the full command line, already absolute and quoted as needed.
	 * It begins with the absolute path of the program, optionally after systemd's `@`
	 * (the next word is `argv[0]`) or `:` (no `$VAR` expansion) prefix. Every other
	 * prefix is refused: `+`, `!` and `!!` run the command outside `User=` or the
	 * sandbox, and `-` reads a failing exit as success, so `Restart=on-failure` never
	 * restarts it.
	 */
	exec_start: string;
	/**
	 * `User=` — the service account, by name. Also the default for `group`. Not `root`:
	 * the unit is for an unprivileged account.
	 */
	user: string;
	/** `Group=` — the service group, by name, not `root`. Defaults to `user`. */
	group?: string;
	/** `WorkingDirectory=` — the process working directory (typically the `current` release symlink). */
	working_directory: string;
	/**
	 * `ReadWritePaths=` — the read-write holes punched through `ProtectSystem=strict`
	 * + `ProtectHome=read-only`. Space-joined into a single directive; every path
	 * must already exist or systemd namespace setup fails with status 226.
	 */
	read_write_paths: Array<string>;
	/**
	 * `EnvironmentFile=` — emitted only when set. Leave unset when `exec_start`
	 * injects env itself (e.g. Node's `--env-file=`); see the module doc.
	 */
	env_file?: string;
	/** `After=` units. Defaults to `['network.target']`; add `'postgresql.service'` for an app on a local database. */
	after?: Array<string>;
	/** `Wants=` units, the line emitted only when non-empty. Defaults to none. */
	wants?: Array<string>;
	/** `Restart=` policy. Defaults to `'on-failure'`. */
	restart?: string;
	/** `RestartSec=` seconds. Defaults to `5`. */
	restart_sec?: number;
	/**
	 * `RestrictAddressFamilies=` — space-joined. Defaults to
	 * `['AF_UNIX', 'AF_INET', 'AF_INET6']`, which covers a TCP listener, the
	 * Postgres socket, and loopback callbacks.
	 */
	restrict_address_families?: Array<string>;
	/** `WantedBy=` install target. Defaults to `'multi-user.target'`. */
	wanted_by?: string;
	/**
	 * The capabilities the service holds, as systemd names them (`CAP_NET_BIND_SERVICE`),
	 * written both as the `CapabilityBoundingSet=` and as `AmbientCapabilities=`.
	 * Defaults to none: an empty `CapabilityBoundingSet=` and no
	 * `AmbientCapabilities=` line.
	 */
	capabilities?: Array<string>;
	/**
	 * `SystemCallFilter=` — the syscall sets or names the service may call (an
	 * allow-list), written with `SystemCallErrorNumber=EPERM`. Defaults to
	 * `['@system-service']`; widen it for a workload that needs a set outside it, such
	 * as `@privileged`, `@mount`, `@debug` or `@pkey`
	 * (`systemd-analyze syscall-filter @system-service` lists what it holds), e.g.
	 * `['@system-service', '@pkey']`, or pass `false` to write no filter.
	 */
	system_call_filter?: Array<string> | false;
	/**
	 * `PrivateUsers=` — a user namespace for the service, holding root, its own account,
	 * and `nobody`. Defaults to `true`, or `false` when `capabilities` is non-empty, since
	 * a capability held there doesn't reach the host. `true` beside a non-empty
	 * `capabilities` is refused. A Unix socket's peer credentials map back to the
	 * service account for a reader outside the namespace, so PostgreSQL's peer
	 * authentication should see it unchanged; check a new host's database login after
	 * the first apply.
	 */
	private_users?: boolean;
	/**
	 * `InaccessiblePaths=` — absolute paths the service can't see, each optionally
	 * prefixed with `-` to skip one that doesn't exist. Defaults to `['-/run/user']`,
	 * where the per-account D-Bus and systemd sockets are. An empty list writes no line.
	 */
	inaccessible_paths?: Array<string>;
	/**
	 * `MemoryMax=` — the memory the service may use: bytes, a number with a `K`, `M`, `G`,
	 * or `T` suffix (at least 1M; less is an OOM at start), or a percentage of the host's
	 * memory. Written with
	 * `MemorySwapMax=0`, so the cap is not stretched into swap: past it the kernel
	 * kills a process, the whole unit stops (systemd's default `OOMPolicy`, a child such
	 * as a git subprocess included), and `restart` applies. Omitted writes neither line,
	 * and the service is unbounded. Size it above the service's peak, with the rest of
	 * the host in mind.
	 */
	memory_max?: string;
	/**
	 * `LimitNOFILE=` — the service's open-file limit, soft and hard alike. Omitted writes
	 * no line, and the service gets systemd's default: a soft limit of 1024, which a
	 * runtime that doesn't raise its own (Rust's standard library, tokio) keeps, so
	 * past 1024 sockets and files an `accept` fails. Size it above what the proxy in
	 * front may hold open to the service, plus its database pool and files.
	 */
	limit_nofile?: number;
	/**
	 * `UMask=` — four octal digits. Defaults to `'0077'`; pass `'0022'` (or `'0027'` for
	 * a group) when another account reads what the service writes.
	 */
	umask?: string;
	/**
	 * Host-specific sandboxing-rationale comment, inserted verbatim after
	 * `PrivateTmp=true` and before `PrivateDevices=true`. Pass the full comment
	 * lines (each already prefixed with `# `, newline-separated, no trailing
	 * newline); omitted means no comment. A line that doesn't begin with `#` would be
	 * a directive, and one ending in `\` would continue onto the next directive, so
	 * both are refused. This is where a deploy documents _why_
	 * its address-family / syscall-filter choices are safe for its workload —
	 * genuinely per-host prose (a git-backend service explains its subprocesses; a
	 * pure-API service notes it has none), so it can't be a shared constant.
	 */
	hardening_comment?: string;
}

/**
 * Build the hardened systemd unit-file text for `options`.
 *
 * Produces a canonical `[Unit]` / `[Service]` / `[Install]` unit with the
 * standard security-hardening block (introduced by a `# Security hardening`
 * comment), from a service's inputs, including its per-host
 * `hardening_comment`.
 *
 * @returns the complete unit-file text, terminated by a trailing newline.
 */
export function hardened_systemd_unit(options: HardenedSystemdUnitOptions): string {
	const {
		description,
		exec_start,
		user,
		group = user,
		working_directory,
		read_write_paths,
		env_file,
		after = ['network.target'],
		wants = [],
		restart = 'on-failure',
		restart_sec = 5,
		restrict_address_families = ['AF_UNIX', 'AF_INET', 'AF_INET6'],
		wanted_by = 'multi-user.target',
		capabilities = [],
		system_call_filter = ['@system-service'],
		umask = '0077',
		private_users = capabilities.length === 0,
		inaccessible_paths = ['-/run/user'],
		memory_max,
		limit_nofile,
		hardening_comment
	} = options;

	for (const [field, name] of [
		['user', user],
		['group', group]
	] as const) {
		if (!ACCOUNT_NAME.test(name)) {
			throw new Error(
				`hardened_systemd_unit: ${field} ${JSON.stringify(name)} must be an account name: a lowercase letter or \`_\`, then lowercase letters, digits, \`_\` or \`-\`, optionally ending in \`$\``
			);
		}
		if (name === 'root') {
			throw new Error(
				`hardened_systemd_unit: ${field} "root" is root, and the unit's hardening is for an unprivileged account`
			);
		}
	}
	const program = exec_start.replace(/^(?:@:?|:@?)?(?=\/)/, '');
	if (!program.startsWith('/')) {
		throw new Error(
			`hardened_systemd_unit: exec_start ${JSON.stringify(exec_start)} must begin with the program's absolute path, after at most the \`@\` or \`:\` prefix (\`+\`, \`!\` and \`!!\` run it outside User= or the sandbox, and \`-\` reads a failing exit as success)`
		);
	}
	for (const capability of capabilities) {
		if (!/^CAP_[A-Z_]+$/.test(capability)) {
			throw new Error(
				`hardened_systemd_unit: capabilities entry ${JSON.stringify(capability)} must be a capability name such as CAP_NET_BIND_SERVICE`
			);
		}
	}
	const filter = system_call_filter === false ? [] : system_call_filter;
	if (system_call_filter !== false && filter.length === 0) {
		throw new Error(
			'hardened_systemd_unit: system_call_filter is empty, which systemd reads as no filter; pass `false` to say so'
		);
	}
	for (const entry of filter) {
		if (!/^@?[a-z0-9_-]+$/.test(entry)) {
			throw new Error(
				`hardened_systemd_unit: system_call_filter entry ${JSON.stringify(entry)} must be one syscall or \`@set\` name (an allow-list entry)`
			);
		}
	}
	if (!/^[0-7]{4}$/.test(umask)) {
		throw new Error(
			`hardened_systemd_unit: umask ${JSON.stringify(umask)} must be four octal digits, such as '0077'`
		);
	}
	if (hardening_comment !== undefined) {
		for (const line of hardening_comment.split('\n')) {
			if (!line.startsWith('#') || line.endsWith('\\') || line.includes('\r')) {
				throw new Error(
					`hardened_systemd_unit: hardening_comment line ${JSON.stringify(line)} must begin with \`#\` and not end in \`\\\`, or systemd reads it as a directive`
				);
			}
		}
	}

	if (private_users && capabilities.length > 0) {
		throw new Error(
			'hardened_systemd_unit: private_users with capabilities: a capability held in a user namespace does not reach the host, so the service would not have it; drop one'
		);
	}
	if (
		memory_max !== undefined &&
		!/^(?:[1-9][0-9]?|100)%$/.test(memory_max) &&
		!(memory_bytes(memory_max) >= MEMORY_MAX_FLOOR)
	) {
		throw new Error(
			`hardened_systemd_unit: memory_max ${JSON.stringify(memory_max)} must be a number of at least 1M with an optional K, M, G, or T suffix, or a percentage up to 100%, such as '1536M' or '75%'`
		);
	}
	if (limit_nofile !== undefined && (!Number.isSafeInteger(limit_nofile) || limit_nofile < 1)) {
		throw new Error(
			`hardened_systemd_unit: limit_nofile ${limit_nofile} must be a whole number of at least 1`
		);
	}
	for (const path of inaccessible_paths) {
		if (!/^-?\/[^\s]+$/.test(path) || path.endsWith('\\')) {
			throw new Error(
				`hardened_systemd_unit: inaccessible_paths entry ${JSON.stringify(path)} must be an absolute path with no whitespace, optionally prefixed with \`-\`, and not end in \`\\\``
			);
		}
	}

	const wants_line = wants.length === 0 ? '' : `Wants=${wants.join(' ')}\n`;

	// A line break in a value would add directives to the unit; a space in a path
	// would split `ReadWritePaths=`.
	const one_line: Array<[string, string]> = [
		['description', description],
		['exec_start', exec_start],
		['user', user],
		['group', group],
		['working_directory', working_directory],
		['env_file', env_file ?? ''],
		['restart', restart],
		['wanted_by', wanted_by],
		...read_write_paths.map((path): [string, string] => ['read_write_paths', path]),
		...after.map((entry): [string, string] => ['after', entry]),
		...wants.map((entry): [string, string] => ['wants', entry]),
		...restrict_address_families.map((entry): [string, string] => [
			'restrict_address_families',
			entry
		])
	];
	// A trailing `\` would continue the value onto the next directive.
	for (const [field, value] of one_line) {
		if (/[\r\n]/.test(value) || value.endsWith('\\')) {
			throw new Error(`hardened_systemd_unit: ${field} must be one line, not ending in \`\\\``);
		}
	}
	for (const path of read_write_paths) {
		if (/\s/.test(path)) {
			throw new Error(
				`hardened_systemd_unit: read_write_paths entry ${JSON.stringify(path)} holds whitespace, which splits ReadWritePaths=`
			);
		}
	}

	// `EnvironmentFile=` is emitted only when `env_file` is set; otherwise the
	// runtime injects env via `exec_start` (e.g. Node's `--env-file=`).
	const environment_file_line = env_file === undefined ? '' : `EnvironmentFile=${env_file}\n`;

	// The per-host sandboxing-rationale comment sits between `PrivateTmp=true` and
	// `PrivateDevices=true`; omitted means no comment line at all.
	const hardening_comment_block = hardening_comment === undefined ? '' : `${hardening_comment}\n`;

	const ambient_line =
		capabilities.length === 0 ? '' : `AmbientCapabilities=${capabilities.join(' ')}\n`;
	const filter_lines =
		filter.length === 0
			? ''
			: `SystemCallFilter=${filter.join(' ')}\nSystemCallErrorNumber=EPERM\n`;

	const inaccessible_line =
		inaccessible_paths.length === 0 ? '' : `InaccessiblePaths=${inaccessible_paths.join(' ')}\n`;
	const private_users_line = private_users ? 'PrivateUsers=true\n' : '';
	const memory_line = memory_max === undefined ? '' : `MemoryMax=${memory_max}\nMemorySwapMax=0\n`;
	const nofile_line = limit_nofile === undefined ? '' : `LimitNOFILE=${limit_nofile}\n`;

	return `[Unit]
Description=${description}
After=${after.join(' ')}
${wants_line}
[Service]
Type=simple
User=${user}
Group=${group}
WorkingDirectory=${working_directory}
${environment_file_line}ExecStart=${exec_start}
Restart=${restart}
RestartSec=${restart_sec}
StandardOutput=journal
StandardError=journal
${memory_line}${nofile_line}
# Security hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=${read_write_paths.join(' ')}
${inaccessible_line}UMask=${umask}
CapabilityBoundingSet=${capabilities.join(' ')}
${ambient_line}PrivateTmp=true
${hardening_comment_block}PrivateDevices=true
${private_users_line}ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
RestrictAddressFamilies=${restrict_address_families.join(' ')}
LockPersonality=true
SystemCallArchitectures=native
${filter_lines}
[Install]
WantedBy=${wanted_by}
`;
}

/** Options for `hardened_systemd_timer`. */
export interface HardenedSystemdTimerOptions {
	/** `Description=` of both units. One line. */
	description: string;
	/**
	 * `ExecStart=` of the service: the program's absolute path and its arguments, with
	 * no prefix (each would run the job outside the sandbox or read its failure as
	 * success).
	 */
	exec_start: string;
	/** `User=`, by name, not `root`. Also `Group=`. */
	user: string;
	/**
	 * `ReadWritePaths=`: what the job writes through `ProtectSystem=strict` and
	 * `ProtectHome=read-only`. Each must exist when the job starts.
	 */
	read_write_paths: Array<string>;
	/**
	 * The timer's `OnCalendar=`, in systemd's calendar syntax (`*-*-* 04:17:00 UTC`). The
	 * timer is `Persistent=true`, so a run missed while the host was down happens at
	 * boot.
	 */
	on_calendar: string;
	/** `After=` units of the service, such as `'postgresql.service'`. Defaults to none. */
	after?: Array<string>;
	/** The timer's `RandomizedDelaySec=`, in seconds. Defaults to `600`. */
	randomized_delay_sec?: number;
	/**
	 * The service's `TimeoutStartSec=`, in seconds: a run still going then is stopped and
	 * fails, so a hung job doesn't hold back every later start. Defaults to `3600`.
	 */
	timeout_start_sec?: number;
}

/** The two unit files of `hardened_systemd_timer`. */
export interface HardenedSystemdTimer {
	/** The `<name>.service` text: the job, a sandboxed oneshot. */
	service: string;
	/** The `<name>.timer` text, which starts it. */
	timer: string;
}

/**
 * Build a scheduled job: a `oneshot` service and the timer that starts it, for files at
 * `/etc/systemd/system/<name>.service` and `<name>.timer`, with a `service` resource
 * for `<name>.timer` enabled and running whose `restart_on` names both files: zap
 * reloads systemd only when a service resource acts, so a change to the `.service`
 * file alone is otherwise never loaded. The service runs as `user`, at idle CPU and
 * I/O priority, with `NoNewPrivileges`, a read-only system and home apart from
 * `read_write_paths`, a private `/tmp`, devices, and user namespace, no
 * capabilities, and Unix sockets only (a local database's included): a job that
 * reaches the network needs a unit of its own. A run that fails, or outlasts
 * `timeout_start_sec`, leaves the service failed (`systemctl --failed`); the timer
 * starts it again at the next time.
 *
 * @returns the two unit files' texts.
 * @throws Error if `user` is not an unprivileged account name, `exec_start` doesn't
 * begin with an absolute path, a value holds a line break or a `%` (which systemd
 * expands), or `randomized_delay_sec` or `timeout_start_sec` is not a whole number
 */
export function hardened_systemd_timer(options: HardenedSystemdTimerOptions): HardenedSystemdTimer {
	const {
		description,
		exec_start,
		user,
		read_write_paths,
		on_calendar,
		after = [],
		randomized_delay_sec = 600,
		timeout_start_sec = 3600
	} = options;
	if (!ACCOUNT_NAME.test(user) || user === 'root') {
		throw new Error(
			`hardened_systemd_timer: user ${JSON.stringify(user)} must be an unprivileged account name`
		);
	}
	if (!exec_start.startsWith('/')) {
		throw new Error(
			`hardened_systemd_timer: exec_start ${JSON.stringify(exec_start)} must begin with the program's absolute path`
		);
	}
	for (const [field, value] of [
		['description', description],
		['exec_start', exec_start],
		['on_calendar', on_calendar],
		...after.map((entry): [string, string] => ['after', entry]),
		...read_write_paths.map((path): [string, string] => ['read_write_paths', path])
	]) {
		if (value === '' || /[\r\n%]/.test(value!) || value!.endsWith('\\')) {
			throw new Error(
				`hardened_systemd_timer: ${field} must be one non-empty line with no \`%\`, not ending in \`\\\``
			);
		}
	}
	for (const path of read_write_paths) {
		if (!/^\/\S*$/.test(path)) {
			throw new Error(
				`hardened_systemd_timer: read_write_paths entry ${JSON.stringify(path)} must be an absolute path with no whitespace`
			);
		}
	}
	if (!Number.isSafeInteger(randomized_delay_sec) || randomized_delay_sec < 0) {
		throw new Error(
			`hardened_systemd_timer: randomized_delay_sec ${randomized_delay_sec} must be a whole number`
		);
	}
	if (!Number.isSafeInteger(timeout_start_sec) || timeout_start_sec < 1) {
		throw new Error(
			`hardened_systemd_timer: timeout_start_sec ${timeout_start_sec} must be a whole number of at least 1`
		);
	}
	const after_line = after.length === 0 ? '' : `After=${after.join(' ')}\n`;
	const read_write_line =
		read_write_paths.length === 0 ? '' : `ReadWritePaths=${read_write_paths.join(' ')}\n`;

	return {
		service: `[Unit]
Description=${description}
${after_line}
[Service]
Type=oneshot
User=${user}
Group=${user}
ExecStart=${exec_start}
TimeoutStartSec=${timeout_start_sec}
Nice=19
IOSchedulingClass=idle
StandardOutput=journal
StandardError=journal

# Security hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
${read_write_line}InaccessiblePaths=-/run/user
CapabilityBoundingSet=
PrivateTmp=true
PrivateDevices=true
PrivateUsers=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
RestrictAddressFamilies=AF_UNIX
LockPersonality=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
`,
		timer: `[Unit]
Description=${description}

[Timer]
OnCalendar=${on_calendar}
Persistent=true
RandomizedDelaySec=${randomized_delay_sec}

[Install]
WantedBy=timers.target
`
	};
}
