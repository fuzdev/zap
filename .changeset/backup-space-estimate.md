---
'@fuzdev/zap': minor
---

fix: `postgres_backup_script` counts the new backup's own size before it starts, so a large store no longer passes the free-space floor and then fills the disk

- the script refuses unless the backup directory's filesystem has `min_free_mib` plus the new backup at its largest: the database's size and a seventh more (`bytea` that doesn't compress grows in a dump), and the archived files uncompressed; `min_free_mib` (still 256 by default) is now what a backup leaves free, not all it asks for
- a host with less than that free now fails its backup, and a deploy that takes one in `deploy.prepare` stops: check `df` against the database and the archived directories before applying, and where it falls short remove old backups by hand; `keep` prunes only after a backup succeeds, so lowering it frees nothing until one does
- the script runs `psql`, which comes with `pg_dump` in the PostgreSQL client package
- apply the config to install the new script
