# zap_types

> The pure domain model for Zap convergence — IO-free by construction.

Zero ambient authority: no `tokio`, process, or network, and no `uuid` / `time` /
`getrandom`. So the plan-producing path has no clock and no RNG: given the same
declaration, detections, and lock, the plan cannot vary run to run — the
determinism enforced by the dependency graph.
Everything here is data or a pure transform: the Describe and Plan halves of
Describe → Detect → Plan → Apply → Observe. The IO engine that consumes these types
is `zap_core`.

## Modules

`src/lib.rs` lists the modules, and each one's `//!` doc is the detail. A kind's code
is in `schema/` (the payload and its wire parse), `observe/<kind>.rs` (its queries and
`interpret`), and, when command steps carry it out, `plan/steps/<kind>.rs`. One home
each:

- **A field that takes a reference** is a `text::Text`, which has no `Display`;
  `var_ref` is the only scanner of the markers.
- **Which reference is a secret**: `secrecy::SecretRule::classify`. **Which URL may be
  fetched**: `fetch_url`. **What a resource manages that no other may**: `claim`.
- **A privileged write, directory creation, snapshot, raw read, or archive extract**
  goes through the constant scripts in `put` and `extract`, with every value an
  argument or on stdin. The exceptions: `DirStep`'s `mkdir -p` ahead of the attributes
  script, the `pg_hba.conf` rule's own script in `postgres`, the swap file's commands
  (`plan/steps/swap.rs`), and the owner and mode of a `user`'s home directory
  (`plan/steps/user.rs`).
- **A resource's `cwd` and `env`** (a `script`'s, for its `check` and its `run` alike,
  and a `build`'s) are composed only by `shell::run_context`, and free text in a shell
  command is quoted by `shell::single_quote`.
- **Package and service manager commands** are templates in `package_managers` and
  `service_managers`, with no `sudo`: the planner adds it. A service probe that fails
  to read is no answer, never "stopped".
- **Hashes**: `config_hash` keeps one version per artifact, by `HashDomain` (the lock
  entry's `config_hash`, `plan_hash`, the deploy plan, the last-run report). Bump one
  only for a change the hashed bytes can't show; `HashDomain`'s rustdoc is the rule.
  The last-run report's is also its format version, so a change to its shape bumps it.
  The provenance digests (`PROVENANCE_VERSION`) are outside the domains.
- **On-disk contracts** (`lock`, `last_run`, `deploy_preview`, `eval_inputs`) are
  shapes and pure rules here, their IO in `zap_core`. `review_plan` in `last_run` is
  the wetrun review rule.

What is printed carries its own masking seam: `Event`, `ChangeOutcome`, `StepOutcome`,
`Detection`, `CurrentState`, `ResidualResource`, `DeployPlan`, `Target`, and a plan's
`ReferenceValue` each have a `map_text(f)` over exactly their free text, destructured
in full, so an added field doesn't compile until it is placed.

## The plan fact

A `Change` carries only what the executor needs; detection narrative (`before`,
`reason`, skips) and execution state stay out, rejoined at render time or held on
`event::ChangeOutcome`. The desired side is resolved into the fact (a tracked pin
folded in), while environment values stay inert in each change and are recorded
beside them (`Plan::references`, a secret only as the fact). The two hashes and what
each covers: `plan.rs` and `config_hash.rs` module docs.

## Modeling principles

This crate is the schema, so it carries the load of making bad states
unrepresentable — magic strings and "valid only when…" invariants become Rust
types, validated where the JSON is parsed.

- **Closed sets are enums, not strings.** Every fixed-value field is a
  `#[serde(rename_all)]` enum; an unknown value is rejected at config-eval with a
  precise `unknown variant` error. A single-variant enum still earns its keep
  (`DatabaseEngine`).
- **Leniency only for genuine extensibility.** A `String` (or catch-all variant) is
  justified *only* for a value passed through verbatim to an external system with an
  open set we don't dispatch on.
- **The TS mirror is part of the boundary.** `src/lib/schema.ts` mirrors this crate's
  config schema, except the managers with no backend (`pacman`, `brew`, `launchd`),
  which parse here and are left out there; the kitchen-sink fixture
  (`src/test/fixtures/kitchen_sink_config.ts`, parsed by `zap_core`'s
  `config_conformance` test) holds the two together; a field the engine hard-rejects
  (`validate.rs`) carries the rejection in its TSDoc, and a scalar newtype's format is
  noted wherever the TS side degrades to `string`.
- **Impossible states unrepresentable.** *Mutually exclusive → enum* (`FileDrift`,
  `SudoDrift`); *co-present → struct of `Option`s* (`UserDrift`). A field meaningful
  for only some variants lives **inside** them (`strip_components` in `ExtractMode`'s
  tar variants, a sudo command list in `UserSudo::Restricted`). `UserSudo`'s
  hand-rolled serde rejects `sudo: true`, which a derived `bool` arm would read as a
  removal.
- **Defensive fallbacks fail closed.** An unreachable or defensive arm errors (or
  holds) rather than returning a neutral value that reads as a finding: a neutral
  default in a defensive arm is a guessed fact.

See the [fuz-stack skill](https://docs.fuz.dev/skills/fuz-stack)'s `rust-patterns.md` §Type modeling for the cross-ecosystem statement.

## Testing

Each `plan/steps/*.rs` builder carries inline command goldens (exact
`PlanStep` strings, the injection surface); a new step or kind adds them.
`tests/fidelity.rs` guards the wire round-trip and pins which paths take a
reference.
