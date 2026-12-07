//! Byte-exact message formatting for the scan.
//!
//! Every stdout string reproduces a `printf` format string from the
//! reference, including the literal `detectsocket.c:` prefixes on
//! diagnostics (approved decision D3, for regression diffability) and
//! quirks such as the missing pluralisation in the tool summaries
//! (`1 ports are found hidden`) and the IPv4/IPv6 punctuation difference in
//! the UDP bind diagnostic (`. errno =` vs `, errno =`).
//!
//! Formatters return the complete text including trailing newlines where
//! the reference has them; callers must emit them with `print!`/`write!`,
//! never `println!` — [`pipeline_error`] has *no* trailing newline, exactly
//! like the reference's `printf`.
//!
//! [`non_root_warning`] is the one additive message (approved decision D4):
//! it goes to **stderr** only and never appears in the reference.

use std::borrow::Cow;

use crate::scanner::{Family, Proto, Tool};

/// Socket-kind label used by phase headers and finding messages.
fn kind(proto: Proto, family: Family) -> &'static str {
    match (proto, family) {
        (Proto::Tcp, Family::V4) => "TCPv4",
        (Proto::Tcp, Family::V6) => "TCPv6",
        (Proto::Udp, Family::V4) => "UDPv4",
        (Proto::Udp, Family::V6) => "UDPv6",
    }
}

/// Lowercase protocol name used in socket-creation diagnostics.
fn proto_name(proto: Proto) -> &'static str {
    match proto {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    }
}

/// Opening banner, printed once at startup (reference line 406; no leading
/// newline).
pub fn banner_open() -> &'static str {
    "==== Scanning Hidden TCP/UDP Network Socket(s) ====\n"
}

/// Per-phase header, e.g. `\nScanning for TCPv4 connections not found in
/// netstat...\n` (reference lines 410–434).
pub fn phase_header(proto: Proto, family: Family, tool: Tool) -> String {
    format!(
        "\nScanning for {} connections not found in {}...\n",
        kind(proto, family),
        tool.name()
    )
}

/// One finding: a port in use that the current tool's output does not list
/// (reference lines 66–79; no leading newline).
pub fn hidden_finding(proto: Proto, family: Family, tool: Tool, port: u16) -> String {
    format!(
        "[*] WARNING: Found hidden source {} port that did not appear in {} command: {}\n",
        kind(proto, family),
        tool.name(),
        port
    )
}

/// Per-tool summary printed after that tool's phases, e.g.
/// `\n[*] WARNING: 3 ports are found hidden in netstat output\n` (reference
/// lines 422, 438). The reference does not pluralise ("1 ports"); reproduced
/// as-is.
pub fn tool_summary(tool: Tool, count: u32) -> String {
    format!(
        "\n[*] WARNING: {} ports are found hidden in {} output\n",
        count,
        tool.name()
    )
}

/// Final verdict when at least one finding was reported (reference line
/// 441).
pub fn rootkit_verdict() -> &'static str {
    "\n[*] WARNING: There may be a rootkit currently hiding the above tcp/udp network ports.\n"
}

/// Final verdict when nothing was reported (reference line 444).
pub fn clean_verdict() -> &'static str {
    "\nPossible rootkits are currently not hiding any tcp/udp network ports.\n"
}

/// Closing banner, printed once at the end (reference line 446).
pub fn banner_close() -> &'static str {
    "\n==== Hidden TCP/UDP Network Socket(s) Scan Finished ====\n"
}

/// Diagnostic when `socket()` itself fails for a probed port (reference
/// lines 170, 206, 279, 325). The reference prints no errno for this case.
pub fn socket_create_failed(proto: Proto, port: u16) -> String {
    format!(
        "detectsocket.c: can't create socket while checking port {}/{}\n",
        port,
        proto_name(proto)
    )
}

/// Diagnostic for a UDP bind failing with an errno other than `EADDRINUSE`
/// (reference lines 163, 199). IPv4 and IPv6 differ only in punctuation
/// (`. errno =` vs `, errno =`), exactly as in the reference.
pub fn udp_bind_failed(port: u16, errno: i32, family: Family) -> String {
    let separator = match family {
        Family::V4 => '.',
        Family::V6 => ',',
    };
    format!(
        "detectsocket.c: can't bind to socket while checking port {port}{separator} errno = {errno}\n"
    )
}

/// Diagnostic for the IPv6 TCP confirmatory rebind failing with an errno
/// other than `EADDRINUSE` (reference line 315); the reference prints no
/// errno for this case.
pub fn tcp6_rebind_failed(port: u16) -> String {
    format!("detectsocket.c: can't bind to socket while checking port {port}\n")
}

/// Diagnostic when a comparison pipeline cannot be started (reference line
/// 396). Printed **without** a trailing newline, reproducing the reference's
/// `printf`; callers must not add one.
pub fn pipeline_error() -> &'static str {
    "detectsocket.c: error in setcomparisonarray()"
}

/// Additive privilege warning (approved decision D4), emitted to **stderr**
/// once at startup when the process is not running as root. Probing ports
/// below 1024 *may* fail with `EACCES`: the kernel enforces privileged-port
/// binds unless `net.ipv4.ip_unprivileged_port_start` is lowered (common in
/// containers) or the process holds `CAP_NET_BIND_SERVICE`; the reference
/// degrades silently here. Wording revised at M2 closeout (user-approved)
/// from the earlier blanket "cannot be probed" claim.
pub fn non_root_warning() -> &'static str {
    "[*] WARNING: not running as root; ports below 1024 may not be probeable (bind may return EACCES), possibly reducing scan coverage.\n"
}

/// Terminal-colour layer (deviation D8): wrap a known message shape in ANSI
/// SGR escapes. The scanner applies this only when the target stream is an
/// interactive terminal and `--no-colour` was not given; piped, redirected,
/// or harness-captured output never contains these bytes, so the D3
/// byte-exact stdout contract is unaffected.
///
/// Classification is a pure function of the fixed, golden-tested message
/// set; unrecognised text is returned unchanged. The reset is placed before
/// a trailing newline so colour never bleeds past the end of a line.
pub fn colourise(text: &str, enabled: bool) -> Cow<'_, str> {
    if !enabled {
        return Cow::Borrowed(text);
    }
    let codes = match text.trim_start_matches('\n') {
        body if body.starts_with("==== ") => "\u{1b}[1m",
        body if body.starts_with("Scanning for ") => "\u{1b}[36m",
        body if body.starts_with("[*] WARNING: Found hidden source ") => "\u{1b}[1;31m",
        body if body.starts_with("[*] WARNING: ") && body.contains("ports are found hidden") => {
            "\u{1b}[31m"
        }
        body if body.starts_with("[*] WARNING: There may be a rootkit") => "\u{1b}[1;31m",
        body if body.starts_with("Possible rootkits are currently not hiding") => "\u{1b}[32m",
        body if body.starts_with("detectsocket.c:") => "\u{1b}[33m",
        body if body.starts_with("[*] WARNING: not running as root") => "\u{1b}[33m",
        _ => return Cow::Borrowed(text),
    };
    match text.strip_suffix('\n') {
        Some(core) => Cow::Owned(format!("{codes}{core}\u{1b}[0m\n")),
        None => Cow::Owned(format!("{codes}{text}\u{1b}[0m")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_banner_is_exact() {
        assert_eq!(
            banner_open(),
            "==== Scanning Hidden TCP/UDP Network Socket(s) ====\n"
        );
    }

    #[test]
    fn closing_banner_is_exact() {
        assert_eq!(
            banner_close(),
            "\n==== Hidden TCP/UDP Network Socket(s) Scan Finished ====\n"
        );
    }

    #[test]
    fn verdicts_are_exact() {
        assert_eq!(
            rootkit_verdict(),
            "\n[*] WARNING: There may be a rootkit currently hiding the above tcp/udp network ports.\n"
        );
        assert_eq!(
            clean_verdict(),
            "\nPossible rootkits are currently not hiding any tcp/udp network ports.\n"
        );
    }

    #[test]
    fn phase_headers_all_eight_variants() {
        // netstat phases (reference lines 410, 412, 416, 418)
        assert_eq!(
            phase_header(Proto::Tcp, Family::V4, Tool::Netstat),
            "\nScanning for TCPv4 connections not found in netstat...\n"
        );
        assert_eq!(
            phase_header(Proto::Udp, Family::V4, Tool::Netstat),
            "\nScanning for UDPv4 connections not found in netstat...\n"
        );
        assert_eq!(
            phase_header(Proto::Tcp, Family::V6, Tool::Netstat),
            "\nScanning for TCPv6 connections not found in netstat...\n"
        );
        assert_eq!(
            phase_header(Proto::Udp, Family::V6, Tool::Netstat),
            "\nScanning for UDPv6 connections not found in netstat...\n"
        );
        // ss phases (reference lines 426, 428, 432, 434)
        assert_eq!(
            phase_header(Proto::Tcp, Family::V4, Tool::Ss),
            "\nScanning for TCPv4 connections not found in ss...\n"
        );
        assert_eq!(
            phase_header(Proto::Udp, Family::V4, Tool::Ss),
            "\nScanning for UDPv4 connections not found in ss...\n"
        );
        assert_eq!(
            phase_header(Proto::Tcp, Family::V6, Tool::Ss),
            "\nScanning for TCPv6 connections not found in ss...\n"
        );
        assert_eq!(
            phase_header(Proto::Udp, Family::V6, Tool::Ss),
            "\nScanning for UDPv6 connections not found in ss...\n"
        );
    }

    #[test]
    fn hidden_findings_all_eight_variants() {
        // Reference lines 66–79: no leading newline, "%s" tool, "%i" port.
        assert_eq!(
            hidden_finding(Proto::Tcp, Family::V4, Tool::Netstat, 22),
            "[*] WARNING: Found hidden source TCPv4 port that did not appear in netstat command: 22\n"
        );
        assert_eq!(
            hidden_finding(Proto::Tcp, Family::V6, Tool::Netstat, 65535),
            "[*] WARNING: Found hidden source TCPv6 port that did not appear in netstat command: 65535\n"
        );
        assert_eq!(
            hidden_finding(Proto::Udp, Family::V4, Tool::Netstat, 53),
            "[*] WARNING: Found hidden source UDPv4 port that did not appear in netstat command: 53\n"
        );
        assert_eq!(
            hidden_finding(Proto::Udp, Family::V6, Tool::Netstat, 5353),
            "[*] WARNING: Found hidden source UDPv6 port that did not appear in netstat command: 5353\n"
        );
        assert_eq!(
            hidden_finding(Proto::Tcp, Family::V4, Tool::Ss, 22),
            "[*] WARNING: Found hidden source TCPv4 port that did not appear in ss command: 22\n"
        );
        assert_eq!(
            hidden_finding(Proto::Tcp, Family::V6, Tool::Ss, 443),
            "[*] WARNING: Found hidden source TCPv6 port that did not appear in ss command: 443\n"
        );
        assert_eq!(
            hidden_finding(Proto::Udp, Family::V4, Tool::Ss, 123),
            "[*] WARNING: Found hidden source UDPv4 port that did not appear in ss command: 123\n"
        );
        assert_eq!(
            hidden_finding(Proto::Udp, Family::V6, Tool::Ss, 161),
            "[*] WARNING: Found hidden source UDPv6 port that did not appear in ss command: 161\n"
        );
    }

    #[test]
    fn tool_summaries_are_exact_and_unpluralised() {
        assert_eq!(
            tool_summary(Tool::Netstat, 3),
            "\n[*] WARNING: 3 ports are found hidden in netstat output\n"
        );
        // The reference prints "ports" even for a count of 1.
        assert_eq!(
            tool_summary(Tool::Ss, 1),
            "\n[*] WARNING: 1 ports are found hidden in ss output\n"
        );
        assert_eq!(
            tool_summary(Tool::Ss, 0),
            "\n[*] WARNING: 0 ports are found hidden in ss output\n"
        );
    }

    #[test]
    fn socket_create_diagnostics_are_exact() {
        assert_eq!(
            socket_create_failed(Proto::Tcp, 80),
            "detectsocket.c: can't create socket while checking port 80/tcp\n"
        );
        assert_eq!(
            socket_create_failed(Proto::Udp, 53),
            "detectsocket.c: can't create socket while checking port 53/udp\n"
        );
    }

    #[test]
    fn udp_bind_diagnostics_differ_only_in_punctuation() {
        // Reference line 163 (IPv4): period before "errno".
        assert_eq!(
            udp_bind_failed(80, 13, Family::V4),
            "detectsocket.c: can't bind to socket while checking port 80. errno = 13\n"
        );
        // Reference line 199 (IPv6): comma before "errno".
        assert_eq!(
            udp_bind_failed(80, 13, Family::V6),
            "detectsocket.c: can't bind to socket while checking port 80, errno = 13\n"
        );
    }

    #[test]
    fn tcp6_rebind_diagnostic_carries_no_errno() {
        // Reference line 315.
        assert_eq!(
            tcp6_rebind_failed(443),
            "detectsocket.c: can't bind to socket while checking port 443\n"
        );
    }

    #[test]
    fn pipeline_error_has_no_trailing_newline() {
        // Reference line 396: printf without "\n".
        assert_eq!(
            pipeline_error(),
            "detectsocket.c: error in setcomparisonarray()"
        );
        assert!(!pipeline_error().ends_with('\n'));
    }

    #[test]
    fn non_root_warning_is_stderr_only_and_new() {
        let warning = non_root_warning();
        assert!(warning.starts_with("[*] WARNING:"));
        assert!(warning.ends_with('\n'));
        assert!(warning.contains("not running as root"));
        assert!(warning.contains("EACCES"));
        // None of the reference's strings carry the D4 warning; "rootkit"
        // in verdicts is unrelated text.
        for reference_string in [
            banner_open(),
            rootkit_verdict(),
            clean_verdict(),
            banner_close(),
            pipeline_error(),
        ] {
            assert!(!reference_string.contains("not running as root"));
        }
    }

    #[test]
    fn all_stdout_formatters_avoid_the_stderr_warning_text() {
        // Guard: the D4 warning must never leak into stdout-formatted text.
        let stdout_strings = [
            banner_open().to_owned(),
            phase_header(Proto::Tcp, Family::V4, Tool::Netstat),
            hidden_finding(Proto::Tcp, Family::V4, Tool::Netstat, 22),
            tool_summary(Tool::Netstat, 1),
            rootkit_verdict().to_owned(),
            clean_verdict().to_owned(),
            banner_close().to_owned(),
            socket_create_failed(Proto::Tcp, 1),
            udp_bind_failed(1, 13, Family::V4),
            tcp6_rebind_failed(1),
            pipeline_error().to_owned(),
        ];
        for text in stdout_strings {
            assert!(!text.contains("not running as root"));
        }
    }

    #[test]
    fn colourise_wraps_every_known_message_class() {
        assert_eq!(
            colourise(banner_open(), true),
            "\u{1b}[1m==== Scanning Hidden TCP/UDP Network Socket(s) ====\u{1b}[0m\n"
        );
        assert_eq!(
            colourise(banner_close(), true),
            "\u{1b}[1m\n==== Hidden TCP/UDP Network Socket(s) Scan Finished ====\u{1b}[0m\n"
        );
        assert_eq!(
            colourise(&phase_header(Proto::Tcp, Family::V4, Tool::Netstat), true),
            "\u{1b}[36m\nScanning for TCPv4 connections not found in netstat...\u{1b}[0m\n"
        );
        assert_eq!(
            colourise(
                &hidden_finding(Proto::Tcp, Family::V4, Tool::Netstat, 6767),
                true
            ),
            "\u{1b}[1;31m[*] WARNING: Found hidden source TCPv4 port that did not appear in netstat command: 6767\u{1b}[0m\n"
        );
        assert_eq!(
            colourise(&tool_summary(Tool::Ss, 1), true),
            "\u{1b}[31m\n[*] WARNING: 1 ports are found hidden in ss output\u{1b}[0m\n"
        );
        assert_eq!(
            colourise(rootkit_verdict(), true),
            "\u{1b}[1;31m\n[*] WARNING: There may be a rootkit currently hiding the above tcp/udp network ports.\u{1b}[0m\n"
        );
        assert_eq!(
            colourise(clean_verdict(), true),
            "\u{1b}[32m\nPossible rootkits are currently not hiding any tcp/udp network ports.\u{1b}[0m\n"
        );
        assert_eq!(
            colourise(&socket_create_failed(Proto::Tcp, 80), true),
            "\u{1b}[33mdetectsocket.c: can't create socket while checking port 80/tcp\u{1b}[0m\n"
        );
        assert_eq!(
            colourise(&udp_bind_failed(80, 13, Family::V6), true),
            "\u{1b}[33mdetectsocket.c: can't bind to socket while checking port 80, errno = 13\u{1b}[0m\n"
        );
        assert_eq!(
            colourise(&tcp6_rebind_failed(443), true),
            "\u{1b}[33mdetectsocket.c: can't bind to socket while checking port 443\u{1b}[0m\n"
        );
        assert_eq!(
            colourise(pipeline_error(), true),
            "\u{1b}[33mdetectsocket.c: error in setcomparisonarray()\u{1b}[0m"
        );
        assert_eq!(
            colourise(non_root_warning(), true),
            "\u{1b}[33m[*] WARNING: not running as root; ports below 1024 may not be probeable (bind may return EACCES), possibly reducing scan coverage.\u{1b}[0m\n"
        );
    }

    #[test]
    fn colourise_is_transparent_when_disabled_or_unrecognised() {
        let banner = banner_open();
        assert!(matches!(colourise(banner, false), Cow::Borrowed(b) if b == banner));
        let unknown = "a message shape the classifier does not know\n";
        assert!(matches!(colourise(unknown, true), Cow::Borrowed(b) if b == unknown));
    }
}
