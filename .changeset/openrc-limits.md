---
'@fuzdev/zap': minor
---

break: rename `hardened_openrc_service`'s `ulimit_nofile` to `limit_nofile`, and add `memory_max`

- `limit_nofile` still writes `rc_ulimit='-n N'`, and now refuses anything but a whole number of at least 1, as `hardened_systemd_unit`'s does; rename the option in a config
- `memory_max` caps the service's cgroup (`rc_cgroup_settings` with `memory.max` and `memory.swap.max 0`), and `start_pre` refuses to start unless both caps landed in the service's cgroup; it needs a cgroup v2 host with swap accounting (`rc_cgroup_mode="unified"`, the `cgroups` service in `sysinit`)
- `memory_max` in both `hardened_openrc_service` and `hardened_systemd_unit` refuses a byte size below 1M, which would OOM the service at start
