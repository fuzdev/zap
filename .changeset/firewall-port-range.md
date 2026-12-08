---
'@fuzdev/zap': minor
---

feat: a firewall allow rule takes a port range, `{port_range: [from, to], proto}`

- `proto` is required and `'tcp'` or `'udp'` (ufw refuses a range for both); `from` must be below `to`; both are refused when the config is read
- ufw writes `ufw allow <from>:<to>/<proto>`, nftables `<proto> dport <from>-<to> accept`, and detection matches each form
