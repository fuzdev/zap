---
'@fuzdev/zap': minor
---

feat: `fuz_app_trusted_proxies` writes `FUZ_TRUSTED_PROXIES`, the one trusted-proxy variable every server on the fuz spine reads

- breaking: `env_prefix` is gone, and its options object is optional (`fuz_app_trusted_proxies()`, or `{value}` to name other proxies); the stanza's variable is `FUZ_TRUSTED_PROXIES` in place of `FUZ_<infix>_TRUSTED_PROXIES`. A config drops `env_prefix` from its call and deploys against a server binary that reads the new name
