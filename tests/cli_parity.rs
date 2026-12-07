//! End-to-end CLI checks: help, argument errors, family selection, exit
//! status, reference banners, and stderr-only privilege warnings.

use std::process::Command;

use unhide_tcp::compat;

#[test]
fn binary_defaults_to_ipv4_and_exits_zero() {
    let output = Command::new(env!("CARGO_BIN_EXE_unhide-tcp"))
        .output()
        .expect("failed to run the binary");

    // B4: normal completion exits 0 whether or not findings were reported.
    assert!(
        output.status.success(),
        "exit code must be 0, got {:?}",
        output.status.code()
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_family_headers(&stdout, true, false);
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

fn assert_family_headers(stdout: &str, ipv4: bool, ipv6: bool) {
    let actual: Vec<_> = stdout
        .lines()
        .filter(|line| line.starts_with("Scanning for "))
        .collect();
    let mut expected = Vec::new();
    for tool in ["netstat", "ss"] {
        for (family, enabled) in [("v4", ipv4), ("v6", ipv6)] {
            if enabled {
                for protocol in ["TCP", "UDP"] {
                    expected.push(format!(
                        "Scanning for {protocol}{family} connections not found in {tool}..."
                    ));
                }
            }
        }
    }
    assert_eq!(actual, expected);
}

#[test]
fn explicit_family_flags_select_only_requested_phases() {
    for (args, ipv4, ipv6) in [
        (vec!["-4"], true, false),
        (vec!["-6"], false, true),
        (vec!["-4", "-6"], true, true),
        (vec!["-6", "-4", "-6"], true, true),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_unhide-tcp"))
            .args(&args)
            .output()
            .expect("failed to run the binary");
        assert!(output.status.success(), "arguments: {args:?}");
        assert_family_headers(&String::from_utf8_lossy(&output.stdout), ipv4, ipv6);
    }
}

#[test]
fn help_exits_without_scanning_or_privilege_warning() {
    for flag in ["-h", "--help"] {
        let output = Command::new(env!("CARGO_BIN_EXE_unhide-tcp"))
            .arg(flag)
            .output()
            .expect("failed to run help");
        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("Usage: unhide-tcp [-4] [-6]"));
        assert!(stdout.contains("default"));
        assert!(!stdout.contains("Scanning for "));
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn unknown_arguments_fail_without_scanning() {
    for arg in ["--some-unknown-flag", "extra-argument"] {
        let output = Command::new(env!("CARGO_BIN_EXE_unhide-tcp"))
            .arg(arg)
            .output()
            .expect("failed to run the binary");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("unknown argument"));
    }
}
