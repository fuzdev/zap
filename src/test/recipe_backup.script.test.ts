import { spawnSync } from 'node:child_process';
import {
	chmodSync,
	existsSync,
	linkSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	truncateSync,
	writeFileSync
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { assert, describe, test } from 'vitest';

import { postgres_backup_script, type PostgresBackupScriptOptions } from '#lib/recipe_backup.ts';

// The backup script's space check, run under a real shell with the real `tar`: `df` and
// `psql` are stand-ins that print the sizes a test gives, `pg_dump` writes a small file
// and records that it ran, and `id` answers as an account other than root.

/** The shells the script runs under: `sh`, and BusyBox's when it is here (Alpine's). */
const SHELLS: Array<Array<string>> = [
	['sh'],
	...(spawnSync('busybox', ['sh', '-c', 'true']).status === 0 ? [['busybox', 'sh']] : [])
];

const FLOOR_KIB = 1024;

/**
 * Prepended to every `tar` stand-in: `real_tar` is the one on the test's own `PATH`, with
 * its `-C /` done by `cd` instead, since the box `gro test` runs in lets a process enter
 * `/` and not open it.
 */
const REAL_TAR = `real_tar() (
	cd / || exit
	for arg; do
		shift
		case $arg in -C | /) ;; *) set -- "$@" "$arg" ;; esac
	done
	PATH=\${PATH#*:}
	exec tar "$@"
)
`;

/** A `tar` that isn't GNU's, ending with `status` after it writes an uncompressed archive. */
const other_tar = (status: number): string =>
	`${REAL_TAR}case $1 in
--version) echo 'other tar 1.0' ;;
-cf) [ "$2" = - ] || exit 64; real_tar "$@"; exit ${status} ;;
*) real_tar "$@" ;;
esac
`;

interface Host {
	free_kib: number | string;
	/** The body of the `psql` stand-in. */
	psql: string;
	/** The body of a `tar` stand-in; `real_tar` when left out. */
	tar?: string;
}

interface Outcome {
	status: number | null;
	stderr: string;
	/** Whether `pg_dump` ran. */
	dumped: boolean;
	/** The names in the backup directory, less its lock. */
	entries: Array<string>;
	/** The size of the finished backup's archive before compression, when there is one. */
	archive_bytes: number | null;
}

/**
 * Run a script over the store `arrange` fills, then remove it all. `options.exclude` is
 * relative to the store.
 */
const run_backup = (
	shell: Array<string>,
	host: Host,
	options: Partial<PostgresBackupScriptOptions> = {},
	arrange?: (store: string) => void
): Outcome => {
	const root = mkdtempSync(join(tmpdir(), 'zap-backup-'));
	try {
		const bin = join(root, 'bin');
		const dir = join(root, 'backups');
		const store = join(root, 'store');
		mkdirSync(bin);
		mkdirSync(store);
		arrange?.(store);
		const programs: Record<string, string> = {
			id: 'echo 1000\n',
			df: `printf 'Filesystem 1024-blocks Used Available Capacity Mounted\\n/dev/x 9 9 %s 9%% /\\n' '${host.free_kib}'\n`,
			// `-X`: a `psqlrc` must not reach the size, nor a header or an aligned column
			psql: `[ "$1" = -XAtq ] || exit 64\n${host.psql}`,
			pg_dump: `touch '${root}/dumped'
for arg; do case $arg in --file=*) echo dump > "\${arg#--file=}" ;; esac; done
`,
			pg_restore: 'exit 0\n',
			tar: host.tar ?? `${REAL_TAR}real_tar "$@"\n`
		};
		for (const [name, body] of Object.entries(programs)) {
			writeFileSync(join(bin, name), `#!/bin/sh\n${body}`);
			chmodSync(join(bin, name), 0o755);
		}
		const script = join(root, 'backup.sh');
		writeFileSync(
			script,
			postgres_backup_script({
				database: 'app',
				dir,
				paths: [store],
				min_free_mib: FLOOR_KIB / 1024,
				...options,
				exclude: (options.exclude ?? []).map((path) => join(store, path))
			})
		);
		const { status, stderr } = spawnSync(shell[0]!, [...shell.slice(1), script, 'nightly'], {
			encoding: 'utf8',
			env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, LC_ALL: 'de_DE.UTF-8' }
		});
		const entries = readdirSync(dir).filter((name) => name !== '.lock');
		const archive = join(dir, entries[0] ?? '', 'files.tar.gz');
		return {
			status,
			stderr,
			dumped: existsSync(join(root, 'dumped')),
			entries,
			archive_bytes: existsSync(archive) ? gunzipSync(readFileSync(archive)).length : null
		};
	} finally {
		rmSync(root, { recursive: true, force: true });
	}
};

const psql_size = (bytes: number): string => `echo ${bytes}\n`;

const write_store_file = (store: string, path: string, bytes: number): void => {
	mkdirSync(dirname(join(store, path)), { recursive: true });
	writeFileSync(join(store, path), Buffer.alloc(bytes, 1));
};

const MIB = 1024 * 1024;

const assert_refused = (outcome: Outcome, message: RegExp): void => {
	assert.equal(outcome.status, 1, outcome.stderr);
	assert.match(outcome.stderr, message);
	assert.ok(!outcome.dumped, 'pg_dump ran');
	assert.deepEqual(outcome.entries, []);
};

/** The sizes a refusal for space names, in KiB. */
const refused_sizes = (outcome: Outcome): { estimate: number; database: number; files: number } => {
	assert_refused(outcome, /under the 1 MiB floor plus \d+ KiB for this backup/);
	const match = /plus (\d+) KiB .*\(database up to (\d+) KiB, files (\d+) KiB\)/.exec(
		outcome.stderr
	);
	assert.ok(match, outcome.stderr);
	return { estimate: Number(match[1]), database: Number(match[2]), files: Number(match[3]) };
};

describe.each(SHELLS.map((shell) => ({ shell, name: shell.join(' ') })))(
	'the space check under $name',
	({ shell }) => {
		test('refuses a backup the floor alone would let through, naming each size', () => {
			const outcome = run_backup(
				shell,
				{ free_kib: FLOOR_KIB + 2048, psql: psql_size(MIB) },
				{},
				(store) => write_store_file(store, 'a', 2 * MIB)
			);
			const { estimate, database, files } = refused_sizes(outcome);
			assert.match(outcome.stderr, /has 3072 KiB free/);
			// 1024 KiB, a seventh more, and 1 for what the divisions drop
			assert.equal(database, 1024 + 146 + 1);
			assert.isAtLeast(files, 2048);
			assert.equal(estimate, database + files);
		});

		test('starts with exactly the floor plus the estimate free, and not with 1 KiB less', () => {
			const arrange = (store: string): void => write_store_file(store, 'a', MIB);
			const psql = psql_size(MIB);
			const { estimate } = refused_sizes(run_backup(shell, { free_kib: 0, psql }, {}, arrange));
			refused_sizes(run_backup(shell, { free_kib: FLOOR_KIB + estimate - 1, psql }, {}, arrange));
			const enough = run_backup(shell, { free_kib: FLOOR_KIB + estimate, psql }, {}, arrange);
			assert.equal(enough.status, 0, enough.stderr);
			assert.equal(enough.entries.length, 1);
		});

		test('counts the files as tar archives them', () => {
			// a hard link is archived once, a sparse file whole, and `exclude` at every
			// place `tar` matches it
			const arrange = (store: string): void => {
				write_store_file(store, 'a', MIB);
				linkSync(join(store, 'a'), join(store, 'linked'));
				writeFileSync(join(store, 'sparse'), '');
				truncateSync(join(store, 'sparse'), 3 * MIB);
				write_store_file(store, '.tmp/arriving', 5 * MIB);
				write_store_file(store, `${store.slice(1)}/.tmp/nested`, 5 * MIB);
			};
			const options = { exclude: ['.tmp'] };
			const psql = psql_size(0);
			const { files } = refused_sizes(run_backup(shell, { free_kib: 0, psql }, options, arrange));
			const { archive_bytes, stderr } = run_backup(
				shell,
				{ free_kib: 100 * 1024, psql },
				options,
				arrange
			);
			assert.isNotNull(archive_bytes, stderr);
			assert.equal(files, Math.floor(archive_bytes / 1024) + 1);
			assert.isBelow(files, 5 * 1024);
		});

		test('adds sizes past 32 bits', () => {
			const database_bytes = 5_000_000_000_000_000;
			const { database } = refused_sizes(
				run_backup(shell, { free_kib: 4_000_000_000_000, psql: psql_size(database_bytes) })
			);
			assert.equal(
				database,
				Math.floor(database_bytes / 1024) + Math.floor(database_bytes / 1024 / 7) + 1
			);
		});

		test('with no paths counts the database alone', () => {
			const outcome = run_backup(
				shell,
				{ free_kib: FLOOR_KIB + 1024, psql: psql_size(MIB) },
				{ paths: [] }
			);
			assert_refused(outcome, /plus 1171 KiB .*\(database up to 1171 KiB\); nothing written/);
		});

		test('refuses when the size of the database cannot be read', () => {
			for (const psql of ['exit 2\n', 'echo 4096; exit 1\n', 'exit 0\n', 'echo 1,5\n']) {
				assert_refused(
					run_backup(shell, { free_kib: 100 * 1024, psql }),
					/could not read the size of the database app; nothing written/
				);
			}
		});

		test('refuses a missing path before the dump, naming it', () => {
			const outcome = run_backup(
				shell,
				{ free_kib: 100 * 1024, psql: psql_size(0) },
				{ paths: ['/zap-test-no-such-store'] }
			);
			assert_refused(outcome, /could not measure the files to archive; nothing written/);
			assert.match(outcome.stderr, /zap-test-no-such-store/);
		});

		test('goes on when GNU tar says a file changed while it counted', () => {
			const tar = `${REAL_TAR}real_tar "$@"; status=$?
[ "$2" != /dev/null ] || exit 1
exit $status
`;
			const outcome = run_backup(shell, { free_kib: 100 * 1024, psql: psql_size(0), tar });
			assert.equal(outcome.status, 0, outcome.stderr);
		});

		test('reads the count of a GNU tar that translates its messages', () => {
			const tar = `${REAL_TAR}if [ "$2" = /dev/null ] && [ "\${LC_ALL:-}" != C ]; then
	echo 'Gesamtzahl geschriebener Bytes: 10240 (10KiB, 100MiB/s)' >&2
	exit 0
fi
real_tar "$@"
`;
			const outcome = run_backup(shell, { free_kib: 100 * 1024, psql: psql_size(0), tar });
			assert.equal(outcome.status, 0, outcome.stderr);
		});

		test('counts through another tar, whose failing count is left to the archive', () => {
			const arrange = (store: string): void => write_store_file(store, 'a', 2 * MIB);
			const psql = psql_size(0);
			const tar = other_tar(1);
			const { files } = refused_sizes(
				run_backup(shell, { free_kib: FLOOR_KIB + 2048, psql, tar }, {}, arrange)
			);
			assert.isAtLeast(files, 2048);
			const enough = run_backup(shell, { free_kib: 100 * 1024, psql, tar }, {}, arrange);
			assert.equal(enough.status, 0, enough.stderr);
			assert.equal(files, Math.floor(enough.archive_bytes! / 1024) + 1);
		});

		test('refuses when another tar counts nothing', () => {
			assert_refused(
				run_backup(shell, {
					free_kib: 100 * 1024,
					psql: psql_size(0),
					tar: '[ "$1" != --version ] || echo \'other tar 1.0\'\nexit 1\n'
				}),
				/could not measure the files to archive; nothing written/
			);
		});
	}
);
