//! Shared test helpers for the `zap` integration suite.

pub use crate::scratch::gro;

/// Is there a test `gro` (`ZAP_GRO`, which the `zap` the tests run reads too)? The
/// config-eval tests require it and check nothing without it; `required_programs.rs`
/// is the test that fails there.
pub fn gro_available() -> bool {
    gro().is_some()
}
