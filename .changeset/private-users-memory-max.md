---
'@fuzdev/zap': minor
---

feat: `hardened_systemd_unit` sets `PrivateUsers=true` (off beside capabilities) and `InaccessiblePaths=-/run/user` by default, and takes `memory_max`, written with `MemorySwapMax=0`; the site recipe rate-limits `/health` and caps the probes' bodies at 1k
