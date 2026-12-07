//! End-to-end CLI parity checks (approved decisions D5 and B4): the binary
//! ignores command-line arguments, exits 0 for normal completion regardless
//! of findings, brackets its output with the reference's banners, and keeps
//! the additive privilege warning (D4) on stderr only.
//!
//! Runs one full scan (~seconds); it is the only test that exercises
//! `main`.

use std::process::Command;

use unhide_tcp::compat;

#[test]
fn binary_ignores_arguments_and_exits_zero() {
    let output = Command::new(env!("CARGO_BIN_EXE_unhide-tcp"))
        .arg("--some-unknown-flag")
        .arg("extra-argument")
        .output()
        .expect("failed to run the binary");

    // B4: normal completion exits 0 whether or not findings were reported.
    assert!(
        output.status.success(),
        "exit code must be 0, got {:?}",
        output.status.code()
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with("==== Scanning Hidden TCP/UDP Network Socket(s) ====\n"),
        "stdout must open with the reference banner"
    );
    assert!(
        stdout
            .trim_end()
            .ends_with("==== Hidden TCP/UDP Network Socket(s) Scan Finished ===="),
        "stdout must close with the reference banner"
    );

    // D4 discipline: the privilege warning never appears on stdout.
    assert!(
        !stdout.contains("not running as root"),
        "the D4 warning must stay on stderr"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !compat::is_root() {
        assert!(
            stderr.contains("not running as root"),
            "an unprivileged run must warn on stderr"
        );
    } else {
        assert!(
            !stderr.contains("not running as root"),
            "a root run must not warn"
        );
    }
}
