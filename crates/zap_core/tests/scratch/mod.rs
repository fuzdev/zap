//! A scratch project a config can be evaluated from, a config written there, and the
//! `gro` the tests evaluate with.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// `tempfile::tempdir()`, its directory pinned to `0755` and made a project. zap
/// refuses to evaluate a config in a directory every user can write, which a bare temp
/// directory is under `umask 000`, and one with no project `package.json` above it.
// `allow`, not `expect`: each suite compiles this module, and the lint fires only in
// a suite that doesn't call it.
#[allow(dead_code, reason = "not every suite evaluates from a scratch dir")]
pub fn tempdir() -> std::io::Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))?;
    write_file(
        dir.path().join("package.json"),
        r#"{"name": "zap-scratch", "private": true}"#,
    )?;
    Ok(dir)
}

/// `std::fs::write` of a config, the file pinned to `0644` (zap refuses a config file
/// every user can write, which a written file is under `umask 000`), and, when there is
/// a test `gro` and the config has no lock yet, a lock pinning it ([`pin_lock`]).
// `allow`, not `expect`: as for `tempdir`.
#[allow(
    dead_code,
    reason = "not every suite that evaluates from a scratch dir writes there"
)]
pub fn write_config(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> std::io::Result<()> {
    write_file(&path, contents)?;
    pin_lock(path.as_ref())
}

/// `std::fs::write`, the file pinned to `0644`.
fn write_file(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> std::io::Result<()> {
    std::fs::write(&path, contents)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))
}

/// The `gro` the tests evaluate with: `ZAP_GRO`, when it names a file by an absolute
/// path. A test that evaluates a config checks nothing without it; the crate's
/// `tests/required_programs.rs` is the test that fails there.
pub fn gro() -> Option<&'static Path> {
    static PATH: OnceLock<Option<PathBuf>> = OnceLock::new();
    PATH.get_or_init(|| {
        std::env::var_os("ZAP_GRO")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute() && path.is_file())
    })
    .as_deref()
}

/// The test `gro`'s blake3, hashed once per test binary (on a thread of its own, so a
/// caller inside a runtime can ask). Panics without a test `gro`.
#[expect(
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]
pub fn gro_pin() -> &'static str {
    static PIN: OnceLock<String> = OnceLock::new();
    PIN.get_or_init(|| {
        let gro = gro().expect("ZAP_GRO names a gro");
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("a runtime")
                .block_on(zap_core::config::gro::current_pin(gro, None))
                .expect("hash the test gro")
                .as_str()
                .to_owned()
        })
        .join()
        .expect("the hashing thread")
    })
}

/// Write a lock beside `config_path` that pins the test `gro` and holds no entry, when
/// there is a test `gro` and no lock stands there yet.
pub fn pin_lock(config_path: &Path) -> std::io::Result<()> {
    if gro().is_none() {
        return Ok(());
    }
    let lock = zap_core::lock::lock_path_for(config_path);
    if std::fs::symlink_metadata(&lock).is_ok() {
        return Ok(());
    }
    write_file(
        lock,
        format!(
            "{{\"version\": {}, \"toolchain\": {{\"gro_blake3\": \"{}\"}}, \"entries\": {{}}}}\n",
            zap_types::lock::LOCK_VERSION,
            gro_pin()
        ),
    )
}
