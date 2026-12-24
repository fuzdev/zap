# Contributing

How to build, check, and test Zap when you are changing it. The project-wide
guidelines and code of conduct are at
[fuz.dev/contributing](https://www.fuz.dev/contributing). To install Zap for
use, see [install.md](./install.md).

## Builds

| Command | Produces |
|---|---|
| `cargo xtask install` | a release build at `~/.zap/bin/zap`, the binary on your `PATH` |
| `cargo build -p zap` | a debug binary at `target/debug/zap` |
| `cargo xtask build-musl` | static binaries for `x86_64` and `aarch64` Linux at `target/<triple>/release/zap`, with no glibc dependency (needs `zig` and `cargo-zigbuild`); evaluating a config still needs a `gro` that runs on that machine |

## Checks

```sh
cargo clippy --workspace --all-targets -- -D warnings   # the engine's lints
cargo test --workspace                   # the engine's suite
gro check --build --lint                 # the site and the TypeScript surface
cargo fmt -p zap -p zap_core -p zap_types -p xtask   # format the engine
cargo xtask check-release                # production binaries link no test or audit crate
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --all-features --document-private-items  # the docs build
```

CI runs each of these as a gate, a warning from clippy or rustdoc included, and
runs the suite a second time under `umask 000`, since a mode the tests assert is
only as strict as the umask their files are made under.

Run `npm ci` before `gro check`. After an engine change, run
`cargo xtask install`: the `zap` on your `PATH` is whatever was last installed,
and a stale one mis-plans in ways that look like config bugs.

Format with the packages named, never `cargo fmt --all`: rustfmt follows the
path dependencies into the sibling `fuz` checkout and would reformat its files.

### The hermetic suites

Nothing in them reaches a remote host. A test that runs an external program
checks nothing where the program is missing, so each crate's
`required_programs` test fails there instead, unless `ZAP_TEST_ALLOW_NO_<NAME>=1`
says the absence is expected:

| Crate | Programs |
|---|---|
| `zap` | `gro` (`ZAP_GRO`), `git` |
| `zap_core` | `gro` (`ZAP_GRO`), `busybox`, `git`, `setfacl`, `getfacl` |
| `xtask` | `openssl`, `curl`, `busybox` |

The `busybox` is Debian's or Ubuntu's `busybox` package. The shell of
`busybox-static` runs its own applets before it looks at `PATH`, where the tests put
their stand-in commands, so `zap_core`'s `required_programs` refuses it.

`gro` is the one not looked up on `PATH`: the tests that evaluate a config run
the gro `ZAP_GRO` names, by absolute path
(`ZAP_GRO=/abs/path/to/gro cargo test --workspace`). The site's
`zap config validate` e2e needs `ZAP_GRO` and a built `target/debug/zap`
(`cargo build -p zap`), and skips without them. Legs that need `fakeroot` run
only where it is installed; a missing one is noted on stderr (`--nocapture`) and
the test passes.

CI has no `gro` to give the suite (its `gro check` runs the Node gro,
through `npx`), so the tests that evaluate a config, and the e2e, don't run
there: CI sets `ZAP_TEST_ALLOW_NO_GRO=1`, and the e2e
reports itself skipped. Run them locally with `ZAP_GRO` set before you push a
change to config evaluation.

Validating against real machines is separate:
[testing.md](./testing.md) for the VMs, [differential.md](./differential.md)
for the harness that compares two `zap` builds on them.

## Adding a resource kind

A new kind touches every crate; the module maps are `crates/zap_types/CLAUDE.md`
and `crates/zap_core/CLAUDE.md`.

1. **Schema**: in `crates/zap_types/src/schema/`, the `ResourceKind` variant
   (`mod.rs`) and its payload struct (`resources.rs`). `tests/fidelity.rs` guards
   the round trip. The kind's arms beside it: the references its fields take
   (`texts.rs`), and what it claims exclusively (`crates/zap_types/src/claim.rs`).
2. **Detection**: `crates/zap_types/src/observe/<kind>.rs`, typed read-only
   `queries` and a pure `interpret` returning a `Detection`, wired in
   `Observed::for_resource` (`crates/zap_core/src/resource/detect/observed.rs`;
   the match is exhaustive, so a missing arm fails to compile). A kind that can
   drift gets a `CurrentState` variant for what it observes
   (`crates/zap_types/src/detected.rs`). Every kind is read
   live on every pass.
3. **Execution**: the kind's arm in `change_commands`
   (`crates/zap_core/src/resource/execute.rs`; the match is exhaustive), which
   `run_change`'s match dispatches on: a kind with command steps runs them, a
   native one gets an arm in `run_native`, and `file` and `build` have their own
   executors. What a plan prints for it is an arm in
   `crates/zap_core/src/commands/render.rs`, and a `CurrentState` variant's `--diff`
   lines are one in `crates/zap_types/src/diff_view.rs`. A kind Zap writes natively
   also lists its scripts in `Change::native` (`crates/zap_types/src/plan.rs`), which
   the plan's hash covers: that match has a wildcard, so nothing fails without it.
4. **Steps and hashing**: `crates/zap_types/src/plan/steps/<kind>.rs`, with inline
   command goldens, and the field selection in `crates/zap_types/src/config_hash.rs`.
5. **Builder**: `src/lib/zap.ts`, `src/lib/schema.ts`, and the driver's
   `RESOURCE_TYPES` (`crates/zap_core/src/config/driver.js`); a test fails when it
   and `ResourceType` differ.
6. **Tests**: detection goldens (`crates/zap_core/tests/fixtures/detection/`), the
   fidelity round trip, and a resource of the kind in
   `src/test/fixtures/kitchen_sink_config.ts`, which `config_conformance` requires.
7. **Docs**: the kind's entry in [resources.md](./resources.md).

## Recipes

The shipped recipes follow the design rules in
[recipes.md](./recipes.md#design-rules).
