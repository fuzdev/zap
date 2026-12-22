//! A scratch directory for the tests that read what a write keeps or a directory made
//! inherits.
//!
//! Below a directory anyone may put an entry in (`/tmp`, a temp directory's usual
//! home), a write keeps nothing and a directory made takes no owner, so a test of what
//! is kept can't run under one. [`tempdir`] makes its directories in the build's target
//! directory, whatever `TMPDIR` says.

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// `tempfile::tempdir()`, under `<target>/zap-test-scratch` (both made `0755`, the mode
/// pinned so the process umask can't open either). The build directory is found from the
/// test binary's own path, `<build-dir>/<profile>/build/<pkg>/<hash>/out/`, so a build
/// directory elsewhere is followed and the source tree is never written. Panics when a directory above it
/// has its sticky bit set or is writable by every account: a target directory in one
/// can't run these tests.
pub fn tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir_in(base()).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// `tempfile::tempdir_in` at `0755`, as [`create_dir`].
pub fn tempdir_in(parent: impl AsRef<Path>) -> std::io::Result<tempfile::TempDir> {
    let dir = tempfile::tempdir_in(parent)?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))?;
    Ok(dir)
}

/// `std::fs::create_dir` at `0755`. Under an open umask a plain one is writable by every
/// account, and nothing below it is kept.
pub fn create_dir(path: impl AsRef<Path>) -> std::io::Result<()> {
    std::fs::create_dir(&path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
}

fn base() -> &'static Path {
    static BASE: OnceLock<PathBuf> = OnceLock::new();
    BASE.get_or_init(|| {
        let exe = std::env::current_exe().unwrap();
        // `<build-dir>/<profile>/build/<pkg>/<hash>/out/<exe>`
        let mut up = exe.ancestors();
        let out = up.nth(1);
        let build = up.nth(2);
        let base = match (out, build, up.nth(1)) {
            (Some(out), Some(build), Some(build_dir))
                if out.file_name() == Some("out".as_ref())
                    && build.file_name() == Some("build".as_ref()) =>
            {
                build_dir.join("zap-test-scratch")
            }
            _ => panic!(
                "{} is not in a `<profile>/build/<pkg>/<hash>/out` directory, so no build \
                 directory to make scratch in was found",
                exe.display()
            ),
        };
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let base = base.canonicalize().unwrap();
        for dir in base.ancestors() {
            let mode = std::fs::metadata(dir).unwrap().mode();
            assert!(
                mode & 0o1002 == 0,
                "{} has its sticky bit set or is writable by every account, so nothing \
                 below it is kept; build with a target directory elsewhere",
                dir.display()
            );
        }
        base
    })
}
