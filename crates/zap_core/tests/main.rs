//! `zap_core`'s integration tests, one binary: each file beside this one is a
//! module of it, declared here (`cargo xtask check-release` refuses one that
//! isn't). A binary a file would link the engine once each. One file's tests run by its
//! module: `cargo test -p zap_core --test suite lock::`.

mod common;
mod config_conformance;
mod config_eval;
mod deploy;
mod detection;
mod execution;
mod lock;
mod planning;
mod recipe_quoting;
mod renders;
mod required_programs;
mod scratch;
mod status;
mod toolchain_pin;
