/**
 * A backup script for a host's application data: a PostgreSQL dump and an archive of
 * the directories beside it (a fact store, uploads), written on the host and kept per
 * kind. Neutral: the script is POSIX `sh` over `pg_dump`, `pg_restore`, `tar`, and `df`,
 * the same on Debian and Alpine. What runs it is the caller's: a timer
 * (`hardened_systemd_timer` on systemd) for a nightly copy, and a `deploy.prepare`
 * command for a copy before each release's migrations run.
 *
 * The copies stay on the host, so a lost host loses them; a copy off the host is pulled
 * from the backup directory by a machine that holds the only credential to its own
 * store, and the host holds none.
 *
 * Recipes are pure functions evaluated in zap's sandboxed config eval (`gro eval`: no
 * I/O, clock, or randomness); the output is deterministic.
 *
 * @module
 */

import { single_quote } from './shell.ts';

/** Options for `postgres_backup_script`. */
export interface PostgresBackupScriptOptions {
	/**
	 * The database to dump, by name, as the account running the script reaches it over
	 * the local socket (peer authentication).
	 */
	database: string;
	/**
	 * The absolute directory the backups go in, one subdirectory each,
	 * `<kind>-<UTC stamp>`, holding `db.dump` (`pg_dump`'s custom format) and, when
	 * `paths` is non-empty, `files.tar.gz`.
	 */
	dir: string;
	/** Absolute directories archived beside the dump. Defaults to none. */
	paths?: Array<string>;
	/**
	 * Absolute paths under `paths` left out of the archive, such as a store's directory
	 * of files still being written. Defaults to none.
	 */
	exclude?: Array<string>;
	/** The newest backups of each kind that stay; older ones are removed. Defaults to `14`. */
	keep?: number;
	/**
	 * The free space, in MiB, the backup directory's filesystem must have before a
	 * backup starts: below it the script writes nothing and fails. Defaults to `256`.
	 */
	min_free_mib?: number;
}

/** A PostgreSQL database name the script takes: an unquoted identifier. */
const DATABASE_NAME = /^[a-z_][a-z0-9_]{0,62}$/;

/** An absolute path with no blank, quote, backslash, or control character. */
const ABSOLUTE_PATH = /^\/[A-Za-z0-9._/-]*$/;

/**
 * Build the backup script's text, for a `file` with mode `0755`, owned by `root` so the
 * account that runs it can't change what runs. Run as `<script> <kind>`, by the
 * account that owns `dir` and never `root` (whose files that account couldn't prune
 * or a puller read), where the kind is lowercase letters, digits, and `_`
 * (`nightly`, `predeploy`), it:
 *
 * 1. takes the backup directory's lock (`flock -n` on `.lock`, retried for up to ten
 *    minutes, which util-linux and BusyBox both take), so a deploy's backup and a
 *    nightly one don't interleave;
 * 2. removes an earlier run's leftovers, the hidden `.tmp-*` directories;
 * 3. refuses when the backup directory's filesystem has less than `min_free_mib` free;
 * 4. dumps `database` with `pg_dump --format=custom`, waiting at most ten minutes for
 *    a table lock, and reads the dump back whole with `pg_restore --list`, so a
 *    truncated dump fails here, not at a restore;
 * 5. archives `paths` with `tar`, less `exclude`, and reads the archive back. GNU
 *    `tar`'s status 1, an entry that changed while read, is accepted: the archive is
 *    whole, and a directory that gained or lost an entry is the ordinary case for a
 *    live store. A file rewritten in place could be archived torn, so `paths` should
 *    hold files written whole and renamed into place, with the directory they are
 *    written in under `exclude`;
 * 6. moves the finished backup into place under its name; a run that fails before
 *    that removes its own `.tmp-*` directory as it exits;
 * 7. removes all but the newest `keep` backups of the kind.
 *
 * Every step that fails ends the script with a non-zero status, which a timer's
 * service reports as failed and a `deploy.prepare` command turns into a stopped deploy.
 *
 * The dump is one consistent snapshot and the archive is read after it, so a restore
 * can hold rows whose files were removed in between (or files no row names); for a
 * store of immutable, content-addressed files both are unreferenced and harmless.
 *
 * @returns the script's text, terminated by a trailing newline.
 * @throws Error if `database` is not an unquoted identifier, a path is not absolute or
 * holds a blank, quote, or backslash, an `exclude` path is not under one of `paths`, or
 * `keep` or `min_free_mib` is not a whole number of at least 1
 */
export function postgres_backup_script(options: PostgresBackupScriptOptions): string {
	const { database, dir, paths = [], exclude = [], keep = 14, min_free_mib = 256 } = options;
	if (!DATABASE_NAME.test(database)) {
		throw new Error(
			`postgres_backup_script: database ${JSON.stringify(database)} must be an unquoted identifier: a lowercase letter or \`_\`, then lowercase letters, digits, or \`_\``
		);
	}
	for (const [field, path] of [
		['dir', dir],
		...paths.map((path): [string, string] => ['paths', path]),
		...exclude.map((path): [string, string] => ['exclude', path])
	]) {
		if (!ABSOLUTE_PATH.test(path!) || path === '/' || path!.split('/').includes('..')) {
			throw new Error(
				`postgres_backup_script: ${field} ${JSON.stringify(path)} must be an absolute path below \`/\` of letters, digits, \`.\`, \`_\`, \`-\`, and \`/\`, with no \`..\``
			);
		}
	}
	for (const path of exclude) {
		if (!paths.some((parent) => path.startsWith(`${parent}/`))) {
			throw new Error(
				`postgres_backup_script: exclude ${JSON.stringify(path)} must be under one of \`paths\``
			);
		}
	}
	for (const [field, value] of [
		['keep', keep],
		['min_free_mib', min_free_mib]
	] as const) {
		if (!Number.isSafeInteger(value) || value < 1) {
			throw new Error(
				`postgres_backup_script: ${field} ${value} must be a whole number of at least 1`
			);
		}
	}

	const files_step =
		paths.length === 0
			? ''
			: `tar_status=0
tar -czf "$tmp/files.tar.gz"${exclude.map((path) => ` --exclude=${single_quote(path.slice(1))}`).join('')} -C / -- ${paths.map((path) => single_quote(path.slice(1))).join(' ')} || tar_status=$?
# GNU tar's 1 is a file or directory that changed while read, such as a store gaining
# an entry; any other failure, or a 1 from another tar, fails the backup
if [ "$tar_status" -ne 0 ]; then
    if [ "$tar_status" -ne 1 ] || ! tar --version 2>/dev/null | grep -q 'GNU tar'; then
        echo "backup: tar failed with status $tar_status" >&2
        exit 1
    fi
fi
tar -tzf "$tmp/files.tar.gz" > /dev/null
`;

	return `#!/bin/sh
# Written by zap: a dump of one PostgreSQL database and an archive of the
# directories beside it, kept per kind. Usage: <script> <kind>
set -eu
umask 077

kind=\${1:-}
case $kind in
'' | *[!a-z0-9_]*)
    echo "backup: the kind must be lowercase letters, digits and _, such as nightly" >&2
    exit 2
    ;;
esac

if [ "$(id -u)" = 0 ]; then
    echo "backup: run as the account that owns the backups, not root" >&2
    exit 2
fi

dir=${single_quote(dir)}
mkdir -p -- "$dir"

# one run at a time: a run still holding the lock is waited for, then this one fails
exec 9> "$dir/.lock"
waited=0
until flock -n 9; do
    if [ "$waited" -ge 600 ]; then
        echo "backup: could not lock $dir/.lock within ten minutes" >&2
        exit 1
    fi
    sleep 5
    waited=$((waited + 5))
done

# an earlier run's leftovers: a backup that failed partway, freed before the floor
for leftover in "$dir"/.tmp-*; do
    if [ -e "$leftover" ]; then rm -rf -- "$leftover"; fi
done

free_kib=$(df -Pk -- "$dir" | awk 'NR == 2 { print $4 }')
case $free_kib in
'' | *[!0-9]*)
    echo "backup: could not read the free space of $dir" >&2
    exit 1
    ;;
esac
if [ "$free_kib" -lt ${min_free_mib * 1024} ]; then
    echo "backup: $dir has $free_kib KiB free, under the ${min_free_mib} MiB floor; nothing written" >&2
    exit 1
fi

name="$kind-$(date -u +%Y%m%dT%H%M%SZ)"
if [ -e "$dir/$name" ]; then
    echo "backup: $dir/$name exists; one backup of a kind a second" >&2
    exit 1
fi
tmp="$dir/.tmp-$name"
# a run that fails from here removes what it wrote
trap 'rm -rf -- "$tmp"' EXIT
mkdir -- "$tmp"

pg_dump --format=custom --lock-wait-timeout=600s --file="$tmp/db.dump" --dbname=${single_quote(database)}
pg_restore --list "$tmp/db.dump" > /dev/null
${files_step}mv -- "$tmp" "$dir/$name"
trap - EXIT

# the newest ${keep} of this kind stay
ls -1d -- "$dir/$kind"-* | sort -r | tail -n +${keep + 1} | while read -r old; do
    rm -rf -- "$old"
done

echo "backup: $dir/$name"
`;
}
