# zap_core

> The IO convergence engine over the pure `zap_types` plan.

Everything with ambient authority lives here: config eval (a pinned `gro eval`
via the shared `fuz_eval` crate), detection, the planner's IO half,
execution over a `Connection`, secrets, the lock, the last-run report, content
resolution, and event emission. The pure plan fact comes from `zap_types`; this
crate detects, diffs (via `zap_types`), executes, and emits.

## Modules

`src/lib.rs` lists the modules, and each one's `//!` doc is the detail. Where to look:

- a command: `commands/<command>.rs`, and `commands/deploy/mod.rs`, which names its
  submodules. The cores share `target.rs` (the eval seams and gates),
  `detect_pass.rs` (the pass and its record), `checks.rs` (gates, findings, banners),
  `prompt.rs`, and `preview.rs` (a recorded preview and its withdrawal);
- the config eval: `config/mod.rs`; every core evals through `config/eval_cache.rs`;
- running a command or writing a file on either connection: `connection/mod.rs`; a
  pass's reads: `connection/observe/mod.rs`;
- a kind's detection and execution, and the pending-trigger markers: `resource/`;
- references, `~`, and the env file: `resolve.rs`. Fetching, hashing and verifying
  content is `resolver/`;
- `zap.lock` IO: `lock/mod.rs`; the layout of `~/.zap`: `home.rs`.

One home each:

- **Printed text** goes through `escape`, masked by `secret` first and escaped after,
  never the other way round.
- **An HTTP client** is built only in `tls`: `build_http_client` for a fetch (it
  refuses a redirect to a URL Zap wouldn't fetch), `build_probe_client` for a deploy's
  polls (no redirect at all).
- **Operator-side SHA-512** is only `digest`.
- **A failed change's code** is `error`'s to read from an `Error` or a native io error
  (`error_code()`, `io_error_code`), and `zap_types::error_code::classify_error`'s from
  an exit status or bare text.

Not built: `dag` (one layered scheduler shared by resources and pipeline steps);
execution is sequential. The `event` module streams to stdout JSON-lines, or to the
bin's progress sink, and keeps no run log under `~/.zap`.

## Command invariants

- **Two tiers.** `plan` / `apply` / `status` are the convergence roles; `detect` is a
  stage inspector one level down (the detect half of `run_plan`, rendered raw).
  `deploy` is a sibling imperative act with a pure `DeployPlan`. `lock` / `update`
  are the lock verbs.
- **One gate seam.** Every core reads its config through `eval_target` or
  `eval_untargeted`, which read the toolchain pin from `zap.lock` first (`zap lock` passes the
  pin it computed, `zap lock --check` the lock's once checked: `PinFrom::Given`), and both run the private `config_gates` (the secret gate and
  the structural gate, `validate_config_structure`), so no core holds an ungated
  `ZapConfig`. `zap config validate` is that seam plus a resource count. A wetrun
  adds the env gate (`unresolved_env_message`); `--skip-preflight` skips none of
  these.
- **Not-established outranks established.** A comparing dry run with an unset
  reference is `unverifiable`; a resource detection couldn't read is held
  (`PlanResult::held`) as `undetermined`, and so is each change held behind it
  (`HoldCause`). Both lead the render and exit 1, outranking
  0 and 2; deploy's preflight bails with exit 2. Warnings carry only narrative.
- **Read-only commands validate the lock, never mint it.** `plan`, `detect`,
  `status`, and `deploy` inspect it and withhold any pin that isn't current, so its
  resource holds; only `apply` (and the lock verbs) mint. Apply's `LockStale` /
  `LockUnverifiable` are errors (exit 2), not verdicts.
- **Every detection pass over an identified host writes the last-run report**
  (none for a masked host or a failed pass; the write is advisory), and every
  command's exit code comes from its report, or from the `Error` it returns —
  the bin maps, it doesn't decide. The codes are `docs/cli.md`'s. Each report also says,
  through `commands::Delivered` beside its type, whether its run changed something, which
  decides the code of a run whose report couldn't be written.
- **The engine reads no configuration-bearing env var.** Everything
  environment-dependent is a config-declared reference; its own reads (`HOME`,
  `PATH`, `ZAP_HOME`, `ZAP_EVAL_CACHE*`) feed no plan. `ZAP_GRO` is read
  through `config::gro::gro_setting` (tests aside), which the bin calls, and
  passed to the cores as a parameter. `ZAP_MINISIGN` is read by the bin and
  recorded once for the process (`resolver::set_minisign_setting`), which the
  signature check reads.

## Testing

The integration tests are one binary, `suite`: a new file in `tests/` takes a `mod`
line in `tests/main.rs`, which `cargo xtask check-release` holds.

The suite is **hermetic — no external/remote network dependency**. Command execution
mocks through `MockConnection`; fetch tests serve bytes from a one-shot
`std::net::TcpListener` on loopback. Tests that need `busybox`, `git`, `setfacl`,
or `getfacl` skip without it, and tests that evaluate a config skip without
`ZAP_GRO` (a gro, passed to the cores as their `gro` parameter;
`scratch_tempdir` and `scratch_write_config` give a config its project and its
lock's toolchain pin); `tests/required_programs.rs` fails when one is missing
unless `ZAP_TEST_ALLOW_NO_GRO=1` / `ZAP_TEST_ALLOW_NO_BUSYBOX=1` /
`ZAP_TEST_ALLOW_NO_GIT=1` / `ZAP_TEST_ALLOW_NO_SETFACL=1` /
`ZAP_TEST_ALLOW_NO_GETFACL=1` is set. Real targets are the VM procedure in
`docs/testing.md` and `cargo xtask differential` (`docs/differential.md`). A
network-mock or live-fetch dep is a dependency-gate decision. Shell snippets, the
put/extract scripts, and command framing run under the system sh and under
BusyBox in `connection/observe/tests/` (`parity.rs`, `snippets.rs`, `steps.rs`,
`put.rs`, `extract.rs`, `framing.rs`); a new probe snippet or root script gets
a case there. A test of what a write keeps or a made directory inherits takes its
directory from `test_scratch::tempdir` (under the build's target directory), since
below `/tmp` nothing is kept. `tests/renders.rs` fails for a render fn missing from its
hostile-string table.
