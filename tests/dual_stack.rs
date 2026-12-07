//! Dual-stack false-positive reproduction (documented reference behaviour,
//! README warning + analysis §4.1): with `net.ipv6.bindv6only=0`, an IPv6
//! listener with `IPV6_V6ONLY=0` also occupies the IPv4 port space, but
//! `netstat -tan4` does not list it — so the bind probe reports it as a
//! hidden TCPv4 port. The reference has this false positive; the Rust port
//! must have it too.
//!
//! Linux-only; skips when the kernel keeps the v6/v4 port spaces separate
//! or when the host's netstat lists dual-stack sockets under `-4`.

#![cfg(target_os = "linux")]

use std::net::TcpListener;
use std::process::Command;

use unhide_tcp::output;
use unhide_tcp::scanner::{self, Family, Proto};
use unhide_tcp::state::ScanState;

#[test]
fn dual_stack_v6_listener_is_reported_as_hidden_tcpv4() {
    // The false positive requires the kernel to share the v4 port space
    // with dual-stack v6 sockets.
    let bindv6only =
        std::fs::read_to_string("/proc/sys/net/ipv6/bindv6only").unwrap_or_else(|_| "0".to_owned());
    if bindv6only.trim() != "0" {
        eprintln!("skipping: net.ipv6.bindv6only is not 0 on this host");
        return;
    }

    // std does not set IPV6_V6ONLY, so with bindv6only=0 this listener is
    // dual-stack: it holds [::]:P *and* the v4 space at P.
    let listener = TcpListener::bind("[::]:0").expect("bind dual-stack v6 listener");
    let port = listener.local_addr().expect("local_addr").port();

    // The mechanism of the false positive: the v4 tool view must not list
    // the port. If this host's netstat does list it, the false positive
    // cannot arise here.
    let netstat_v4 = Command::new("netstat")
        .args(["-tanp4"])
        .output()
        .expect("run netstat -tanp4");
    let netstat_v4 = String::from_utf8_lossy(&netstat_v4.stdout);
    if netstat_v4
        .lines()
        .any(|line| line.contains(&format!(":{port} ")) || line.contains(&format!(":{port}\t")))
    {
        eprintln!("skipping: this host's netstat -4 lists dual-stack port {port}");
        return;
    }

    // Empty baseline: the probe sees the port in use (v4 space) but not in
    // the tool output → the documented false positive fires.
    let mut state = ScanState::new(scanner::Tool::Netstat);
    let mut findings = Vec::new();
    scanner::probe::probe_tcp(Proto::Tcp, Family::V4, &mut state, &mut |text| {
        findings.push(text.to_owned())
    });

    let expected = output::hidden_finding(Proto::Tcp, Family::V4, scanner::Tool::Netstat, port);
    assert!(
        findings.contains(&expected),
        "dual-stack port {port} must be reported as hidden TCPv4 (documented \
         reference false positive); findings: {findings:?}"
    );
}
