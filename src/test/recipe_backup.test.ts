import { assert, test } from 'vitest';

import { postgres_backup_script } from '#lib/recipe_backup.ts';

const BASE = { database: 'app', dir: '/home/app/app/shared/backups' };

test('postgres_backup_script reproduces the reference script byte-for-byte', () => {
	assert.equal(
		postgres_backup_script({
			...BASE,
			paths: ['/home/app/app/shared/facts'],
			exclude: ['/home/app/app/shared/facts/.tmp']
		}),
		`#!/bin/sh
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

dir='/home/app/app/shared/backups'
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

# an earlier run's leftovers: a backup that failed partway, freed before the space check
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

# the most this backup should take: the database and a seventh more, since bytea is
# dumped as hex, and bytes that don't compress come out of that about 14% larger, and
# the files uncompressed
database_bytes=$(psql -XAtq --dbname='app' -c 'SELECT pg_database_size(current_database())') || database_bytes=
case $database_bytes in
'' | *[!0-9]*)
    echo "backup: could not read the size of the database app; nothing written" >&2
    exit 1
    ;;
esac
database_kib=$((database_bytes / 1024 + database_bytes / 1024 / 7 + 1))

if tar --version 2>/dev/null | grep -q 'GNU tar'; then gnu_tar=1; else gnu_tar=0; fi
if [ "$gnu_tar" = 1 ]; then
    # GNU tar writing to /dev/null counts the files without reading them; its 1 is a
    # file that changed or went away meanwhile
    tar_status=0
    tar_report=$(LC_ALL=C tar -cf /dev/null --totals --exclude='home/app/app/shared/facts/.tmp' -C / -- 'home/app/app/shared/facts' 2>&1) || tar_status=$?
    if [ "$tar_status" -gt 1 ]; then
        printf '%s\\n' "$tar_report" >&2
        echo "backup: could not measure the files to archive; nothing written" >&2
        exit 1
    fi
    files_bytes=$(printf '%s\\n' "$tar_report" | sed -n 's/^Total bytes written: \\([0-9]*\\).*/\\1/p')
else
    # another tar's status is lost here: it fails on a file that went away, and the
    # archive below runs the same tar and does check it
    files_bytes=$(tar -cf - --exclude='home/app/app/shared/facts/.tmp' -C / -- 'home/app/app/shared/facts' | wc -c | tr -d ' ')
fi
case $files_bytes in
'' | 0 | *[!0-9]*)
    echo "backup: could not measure the files to archive; nothing written" >&2
    exit 1
    ;;
esac
files_kib=$((files_bytes / 1024 + 1))

estimate_kib=$((database_kib + files_kib))
if [ $((free_kib - 262144)) -lt "$estimate_kib" ]; then
    echo "backup: $dir has $free_kib KiB free, under the 256 MiB floor plus $estimate_kib KiB for this backup at its largest (database up to $database_kib KiB, files $files_kib KiB); nothing written" >&2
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

pg_dump --format=custom --lock-wait-timeout=600s --file="$tmp/db.dump" --dbname='app'
pg_restore --list "$tmp/db.dump" > /dev/null
tar_status=0
tar -czf "$tmp/files.tar.gz" --exclude='home/app/app/shared/facts/.tmp' -C / -- 'home/app/app/shared/facts' || tar_status=$?
# GNU tar's 1 is a file or directory that changed while read, such as a store gaining
# an entry; any other failure, or a 1 from another tar, fails the backup
if [ "$tar_status" -ne 0 ]; then
    if [ "$tar_status" -ne 1 ] || [ "$gnu_tar" != 1 ]; then
        echo "backup: tar failed with status $tar_status" >&2
        exit 1
    fi
fi
tar -tzf "$tmp/files.tar.gz" > /dev/null
mv -- "$tmp" "$dir/$name"
trap - EXIT

# the newest 14 of this kind stay
ls -1d -- "$dir/$kind"-* | sort -r | tail -n +15 | while read -r old; do
    rm -rf -- "$old"
done

echo "backup: $dir/$name"
`
	);
});

test('postgres_backup_script with no paths archives nothing, and takes keep and the floor', () => {
	const script = postgres_backup_script({ ...BASE, keep: 5, min_free_mib: 1 });
	assert.ok(!script.includes('tar '));
	assert.ok(!script.includes('tar_status'));
	assert.ok(script.includes('| tail -n +6 |'));
	assert.ok(script.includes('free_kib - 1024)) -lt'));
});

test('postgres_backup_script refuses a database, path, or count out of its form', () => {
	for (const database of ['', 'App', '1app', 'app;x', "app'", 'a b']) {
		assert.throws(() => postgres_backup_script({ ...BASE, database }), /database/, database);
	}
	for (const dir of ['', 'relative', '/', '/a b', "/a'b", '/a/../b', '/a\nb', '/a$b']) {
		assert.throws(() => postgres_backup_script({ ...BASE, dir }), /dir .* must be/, dir);
		assert.throws(() => postgres_backup_script({ ...BASE, paths: [dir] }), /paths .* must be/, dir);
	}
	for (const exclude of ['/home/app/app/shared/facts', '/elsewhere/.tmp', 'relative']) {
		assert.throws(
			() =>
				postgres_backup_script({
					...BASE,
					paths: ['/home/app/app/shared/facts'],
					exclude: [exclude]
				}),
			/exclude/,
			exclude
		);
	}
	for (const bad of [0, -1, 1.5, Number.NaN]) {
		assert.throws(() => postgres_backup_script({ ...BASE, keep: bad }), /keep/);
		assert.throws(() => postgres_backup_script({ ...BASE, min_free_mib: bad }), /min_free_mib/);
	}
});
