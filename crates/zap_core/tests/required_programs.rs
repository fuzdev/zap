//! The programs this crate's tests run. A test that needs one checks nothing where it
//! is absent, so `cargo test` runs on a machine without it — and this test fails there,
//! so a suite that skipped those tests can't pass unnoticed. Setting a program's
//! variable to `1` accepts its absence.
//!
//! `gro` is not looked up on `PATH`: the tests that evaluate a config run the build
//! `ZAP_GRO` names, as `zap` itself does, so that is what is checked.

use std::path::Path;
use std::process::{Command, Stdio};

/// A program, an argument it runs with, and the variable that accepts its absence.
const PROGRAMS: &[(&str, &str, &str)] = &[
    ("busybox", "true", "ZAP_TEST_ALLOW_NO_BUSYBOX"),
    ("git", "--version", "ZAP_TEST_ALLOW_NO_GIT"),
    ("setfacl", "--version", "ZAP_TEST_ALLOW_NO_SETFACL"),
    ("getfacl", "--version", "ZAP_TEST_ALLOW_NO_GETFACL"),
];

#[test]
fn the_programs_the_gated_tests_run_are_installed() {
    let missing: Vec<String> = PROGRAMS
        .iter()
        .filter(|(program, argument, allow)| {
            let found = Command::new(program)
                .arg(argument)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok();
            !found && std::env::var_os(allow).is_none_or(|value| value != "1")
        })
        .map(|(program, _, allow)| format!("`{program}` (or set {allow}=1)"))
        .collect();
    assert!(
        missing.is_empty(),
        "not on PATH, so the tests that run them checked nothing — install: {}",
        missing.join(", ")
    );
}

/// The tests' stand-in commands reach the `BusyBox` shell through `PATH`, which a
/// build that prefers its own applets never looks at (Ubuntu's `busybox-static`).
#[test]
fn the_busybox_shell_looks_commands_up_on_path() {
    let ran_its_own = Command::new("busybox")
        .args(["sh", "-c", "PATH=/nonexistent; mktemp -u"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    assert!(
        !ran_its_own,
        "this `busybox` runs its own applets whatever PATH holds, so the tests' stand-in \
         commands never run — install Debian's or Ubuntu's `busybox` package, not \
         `busybox-static`"
    );
}

#[test]
fn the_gro_the_eval_tests_run_is_named() {
    // `fuz_eval` refuses a symlink, so one that runs here would fail each eval test instead
    let named = std::env::var_os("ZAP_GRO")
        .filter(|path| Path::new(path).is_absolute() && !Path::new(path).is_symlink());
    let runs = named.as_ref().is_some_and(|gro| {
        Command::new(gro)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    });
    let allowed = std::env::var_os("ZAP_TEST_ALLOW_NO_GRO").is_some_and(|value| value == "1");
    assert!(
        runs || allowed,
        "ZAP_GRO doesn't name a gro by an absolute path that isn't a symlink, so the tests \
         that evaluate a config checked nothing, or failed on the link — set it (or ZAP_TEST_ALLOW_NO_GRO=1)"
    );
}
