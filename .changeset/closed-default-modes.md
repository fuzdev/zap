---
'@fuzdev/zap': minor
---

fix: a file with no declared mode, and a parent directory zap makes, are never writable by group or others

- they are created at `0644` and `0755` less the umask, where they were `0666` and `0777`; nothing changes under the usual `022`, and under `002` they lose group write
