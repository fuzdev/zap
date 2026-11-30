//! Shared test helpers for the `zap_core` integration suite.

// `allow`, not `expect`: this module is compiled into every test binary, and
// which helpers go unused differs from one binary to the next.
#![allow(dead_code, reason = "each test binary uses only part of this module")]
#![expect(
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::OnceLock;

use zap_core::config::eval::PinnedGro;
use zap_types::plan::{LocalAccount, Machine};
use zap_types::scalar::ContentHash;

use crate::scratch;

pub use crate::scratch::gro;

/// Is there a test `gro` (`ZAP_GRO`)? The config-eval tests require it and check
/// nothing without it; `required_programs.rs` is the test that fails there.
pub fn gro_available() -> bool {
    gro().is_some()
}

/// The test `gro` with its pin and no pin cache, for a direct `eval_config`. Panics
/// without a test `gro`: call it only past an [`gro_available`] gate.
pub fn pinned() -> PinnedGro<'static> {
    static PIN: OnceLock<ContentHash> = OnceLock::new();
    PinnedGro {
        path: gro().expect("ZAP_GRO names a gro"),
        pin: PIN.get_or_init(|| ContentHash::new(scratch::gro_pin()).expect("a blake3")),
        pin_cache: None,
    }
}

/// The test `gro`'s toolchain pin, for a lock a test writes itself.
pub fn toolchain() -> Option<zap_types::lock::Toolchain> {
    gro_available().then(|| zap_types::lock::Toolchain {
        gro_blake3: ContentHash::new(scratch::gro_pin()).expect("a blake3"),
    })
}

/// The machine zap runs on, as a fixture names it.
pub fn local_machine() -> Machine {
    Machine::Local(LocalAccount {
        user: "op".to_owned(),
        home: Some("/home/op".to_owned()),
    })
}
