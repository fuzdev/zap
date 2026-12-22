//! `zap`'s integration tests, one binary: each file beside this one is a
//! module of it, declared here (`cargo xtask check-release` refuses one that
//! isn't). A binary a file would link the engine once each. One file's tests run by its
//! module: `cargo test -p zap --test suite lock_cli::`.

mod common;
mod config_sandbox_cli;
mod deploy_cli;
mod env_file_cli;
mod eval_cache_cli;
mod home_cli;
mod json_wetrun_cli;
mod lock_cli;
mod required_programs;
mod scratch;
mod stream_cli;
