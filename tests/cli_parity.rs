//! End-to-end CLI checks: help, argument errors, family and tool
//! selection, exact phase order, escape-free piped output, exit status,
//! reference banners, and stderr-only privilege warnings.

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
    assert_phase_headers(&stdout, true, false, true, true);
    assert!(
        !stdout.contains('\u{1b}'),
        "piped stdout must stay byte-plain (deviation D8)"
    );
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

/// Assert the exact sequence of phase headers for the selected dimensions.
fn assert_phase_headers(stdout: &str, ipv4: bool, ipv6: bool, netstat: bool, ss: bool) {
    let actual: Vec<_> = stdout
        .lines()
        .filter(|line| line.starts_with("Scanning for "))
        .collect();
    let mut expected = Vec::new();
    for (tool, tool_enabled) in [("netstat", netstat), ("ss", ss)] {
        for (family, family_enabled) in [("v4", ipv4), ("v6", ipv6)] {
            if tool_enabled && family_enabled {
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
fn flags_select_exact_phases_and_piped_output_stays_plain() {
    for (args, ipv4, ipv6, netstat, ss) in [
        (vec!["-4"], true, false, true, true),
        (vec!["-6"], false, true, true, true),
        (vec!["-4", "-6"], true, true, true, true),
        (vec!["-6", "-4", "-6"], true, true, true, true),
        (vec!["--netstat-only"], true, false, true, false),
        (vec!["--ss-only"], true, false, false, true),
        (vec!["-4", "--netstat-only"], true, false, true, false),
        (vec!["-6", "--ss-only"], false, true, false, true),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_unhide-tcp"))
            .args(&args)
            .output()
            .expect("failed to run the binary");
        assert!(output.status.success(), "arguments: {args:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_phase_headers(&stdout, ipv4, ipv6, netstat, ss);
        assert!(
            !stdout.contains('\u{1b}'),
            "piped stdout must stay byte-plain (D8); arguments: {args:?}"
        );
    }
}

#[test]
fn no_colour_flags_are_accepted() {
    for flag in ["--no-colour", "--no-color"] {
        let output = Command::new(env!("CARGO_BIN_EXE_unhide-tcp"))
            .args([flag, "-4"])
            .output()
            .expect("failed to run the binary");
        assert!(output.status.success(), "flag: {flag}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.starts_with("==== Scanning Hidden TCP/UDP Network Socket(s) ====\n"));
        assert_phase_headers(&stdout, true, false, true, true);
        assert!(!stdout.contains('\u{1b}'));
    }
}

#[test]
fn tool_flags_are_mutually_exclusive() {
    let output = Command::new(env!("CARGO_BIN_EXE_unhide-tcp"))
        .args(["--ss-only", "--netstat-only"])
        .output()
        .expect("failed to run the binary");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("mutually exclusive"));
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
        assert!(stdout.contains("Usage: unhide-tcp"));
        assert!(stdout.contains("--ss-only"));
        assert!(stdout.contains("--netstat-only"));
        assert!(stdout.contains("--no-colour"));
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
