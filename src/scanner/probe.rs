//! Bind-probe state machines: the per-port detection logic.
//!
//! Rust analogue of the reference's `print_hidden_TCP_ports_1_by_1` and
//! `print_hidden_UDP_ports_1_by_1`. For each port `1..=65535` a socket is
//! created and bound to the wildcard address; a port that is in use
//! (`EADDRINUSE`, confirmed by a second bind on the same descriptor) but
//! absent from the current phase's baseline list is reported as hidden.
//!
//! Faithfulness notes:
//!
//! - The TCP probe always creates `SOCK_STREAM` sockets and always compares
//!   against the **TCP** baseline list, even when its findings are
//!   *labelled* with a different protocol — the reference's `checkoneport`
//!   calls hardcode `TCP`/`UDP` inside the respective functions, and the
//!   `proto` parameter only reaches the output label. This is what makes
//!   reference defect B1 (netstat-IPv6 UDP phase running the TCP probe)
//!   reproducible: the orchestrator calls [`probe_tcp`] with
//!   `label = Proto::Udp`.
//! - The IPv6 TCP confirmatory rebind prints a diagnostic without errno
//!   (reference line 315); the IPv4 path prints nothing there. Both are
//!   reproduced.
//! - Approved deviation D1: the reference's UDPv6 confirmatory rebind uses
//!   an uninitialised `sockaddr_in` (undefined behaviour; the rebind fails
//!   `EINVAL`, so hidden UDPv6 ports are effectively never reported). Here
//!   the rebind always uses the correct family address, restoring the
//!   intended detection.
//! - Approved deviation D2: the reference leaks the probe descriptor on
//!   several TCP paths (rebind success, rebind other-errno, first-bind
//!   other-errno). [`crate::socket::SocketFd`] closes it on every path;
//!   detection results are unchanged.
//! - Analysis R13 (supersedes the earlier B5 "inert" reading): the
//!   reference's `listen(socket_desc, 1)` after a *successful* TCP bind
//!   (`detectsocket.c:241`, `:292`) is restored here. The `errno ==
//!   EADDRINUSE` test that follows it is unreachable (B5) and is not
//!   ported, but the call itself is *not* observationally inert: while the
//!   descriptor listens it appears as `st=0A` in `/proc/net/tcp`
//!   (verified experimentally), a transient side effect preserved for fidelity. Its
//!   return value is ignored, as in the reference; the descriptor closes on
//!   drop (D2). Detection results and stdout are unchanged.

use crate::output;
use crate::scanner::{Family, Proto};
use crate::socket::{self, BindOutcome};
use crate::state::ScanState;

/// First probed port (reference loops start at 1).
const FIRST_PORT: u16 = 1;
/// Last probed port (reference loops end at 65535).
const LAST_PORT: u16 = 65535;

/// Probe every port with TCP sockets (reference
/// `print_hidden_TCP_ports_1_by_1`), labelling findings with `label`.
///
/// `label` differs from the probe type only for reference defect B1, where
/// the netstat-IPv6 UDP phase calls this function with `Proto::Udp`.
pub fn probe_tcp(label: Proto, family: Family, state: &mut ScanState, emit: &mut dyn FnMut(&str)) {
    for port in FIRST_PORT..=LAST_PORT {
        probe_tcp_port(label, family, state, port, emit);
    }
}

/// The TCP state machine for a single port.
fn probe_tcp_port(
    label: Proto,
    family: Family,
    state: &mut ScanState,
    port: u16,
    emit: &mut dyn FnMut(&str),
) {
    // Socket-creation failure: the reference prints a diagnostic without
    // errno and moves to the next port.
    let fd = match socket::create_socket(Proto::Tcp, family) {
        Ok(fd) => fd,
        Err(_) => {
            emit(&output::socket_create_failed(Proto::Tcp, port));
            return;
        }
    };
    // IPv6 probes force V6ONLY before binding so they do not collide with
    // IPv4 sockets (the reference sets this and ignores the result).
    if family == Family::V6 {
        let _ = socket::set_ipv6_v6only(&fd);
    }
    match socket::bind_wildcard(&fd, family, port) {
        BindOutcome::Bound => {
            // Port free. The reference calls `listen(socket_desc, 1)` here
            // (`detectsocket.c:241` v4, `:292` v6) before its unreachable
            // `errno == EADDRINUSE` test (B5, not ported). The call is not
            // inert (R13, verified experimentally): it transiently puts the socket in
            // LISTEN state (`st=0A` in /proc/net/tcp) until the descriptor
            // closes on drop. The result is ignored, as in the reference.
            let _ = socket::listen(&fd, 1);
        }
        BindOutcome::InUse => {
            if state.list(Proto::Tcp, family).contains(port) {
                // Listed by the tool: a normal, visible socket.
                return;
            }
            // Hidden candidate: confirmatory rebind on the same descriptor.
            match socket::bind_wildcard(&fd, family, port) {
                BindOutcome::InUse => {
                    emit(&output::hidden_finding(label, family, state.tool(), port));
                    state.record_finding();
                }
                BindOutcome::Bound => {
                    // Port released between the binds (race): no report.
                    // The reference leaks the descriptor here (D2).
                }
                BindOutcome::Failed(_) => {
                    // The reference prints a diagnostic without errno on
                    // IPv6 only; IPv4 is silent here. It leaks the
                    // descriptor on both paths (D2).
                    if family == Family::V6 {
                        emit(&output::tcp6_rebind_failed(port));
                    }
                }
            }
        }
        BindOutcome::Failed(_) => {
            // First bind failed with an errno other than `EADDRINUSE` —
            // notably `EACCES` for ports below 1024 when unprivileged. The
            // reference skips the port silently (and leaks the descriptor,
            // D2); we skip silently and the descriptor closes on drop.
        }
    }
}

/// Probe every port with UDP sockets (reference
/// `print_hidden_UDP_ports_1_by_1`), labelling findings with `label`.
pub fn probe_udp(label: Proto, family: Family, state: &mut ScanState, emit: &mut dyn FnMut(&str)) {
    for port in FIRST_PORT..=LAST_PORT {
        probe_udp_port(label, family, state, port, emit);
    }
}

/// The UDP state machine for a single port.
fn probe_udp_port(
    label: Proto,
    family: Family,
    state: &mut ScanState,
    port: u16,
    emit: &mut dyn FnMut(&str),
) {
    // Socket-creation failure: diagnostic without errno, then next port.
    let fd = match socket::create_socket(Proto::Udp, family) {
        Ok(fd) => fd,
        Err(_) => {
            emit(&output::socket_create_failed(Proto::Udp, port));
            return;
        }
    };
    if family == Family::V6 {
        let _ = socket::set_ipv6_v6only(&fd);
    }
    match socket::bind_wildcard(&fd, family, port) {
        BindOutcome::Bound => {
            // Port free; nothing to detect.
        }
        BindOutcome::InUse => {
            if state.list(Proto::Udp, family).contains(port) {
                // Listed by the tool: normal.
                return;
            }
            // Confirmatory rebind. The reference reports only a second
            // `EADDRINUSE`; a rebind that succeeds (race) or fails with
            // another errno produces no output on either path. Deviation
            // D1 applies here: this rebind uses the correct IPv6 address,
            // where the reference's uninitialised `sockaddr_in` made the
            // confirmation unreachable on IPv6.
            if let BindOutcome::InUse = socket::bind_wildcard(&fd, family, port) {
                emit(&output::hidden_finding(label, family, state.tool(), port));
                state.record_finding();
            }
        }
        BindOutcome::Failed(errno) => {
            // The reference prints the errno here on both families
            // (punctuation differs); the descriptor closes on all paths in
            // the UDP probe (no leak — unlike TCP).
            emit(&output::udp_bind_failed(port, errno, family));
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use crate::compat;
    use crate::scanner::Tool;
    use std::net::{TcpListener, UdpSocket};

    /// A wildcard TCP listener holding an ephemeral v4 port. The fixture
    /// must stay alive for the duration of the probe call.
    fn held_tcp_v4_port() -> (TcpListener, u16) {
        let listener = TcpListener::bind("0.0.0.0:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    /// A wildcard UDP socket holding an ephemeral v4 port.
    fn held_udp_v4_port() -> (UdpSocket, u16) {
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        (socket, port)
    }

    fn run_tcp(label: Proto, family: Family, state: &mut ScanState, port: u16) -> Vec<String> {
        let mut out = Vec::new();
        probe_tcp_port(label, family, state, port, &mut |text| {
            out.push(text.to_owned())
        });
        out
    }

    fn run_udp(label: Proto, family: Family, state: &mut ScanState, port: u16) -> Vec<String> {
        let mut out = Vec::new();
        probe_udp_port(label, family, state, port, &mut |text| {
            out.push(text.to_owned())
        });
        out
    }

    #[test]
    fn hidden_tcp_listener_is_reported() {
        let (_fixture, port) = held_tcp_v4_port();
        let mut state = ScanState::new(Tool::Netstat);
        // Empty baseline: the tool "does not see" the listener.
        let out = run_tcp(Proto::Tcp, Family::V4, &mut state, port);
        assert_eq!(
            out,
            vec![output::hidden_finding(
                Proto::Tcp,
                Family::V4,
                Tool::Netstat,
                port
            )]
        );
        assert_eq!(state.findings(Tool::Netstat), 1);
        assert!(state.alerted());
    }

    #[test]
    fn listed_tcp_port_is_not_reported() {
        let (_fixture, port) = held_tcp_v4_port();
        let mut state = ScanState::new(Tool::Netstat);
        state.list_mut(Proto::Tcp, Family::V4).push(i32::from(port));
        let out = run_tcp(Proto::Tcp, Family::V4, &mut state, port);
        assert!(out.is_empty());
        assert_eq!(state.findings(Tool::Netstat), 0);
        assert!(!state.alerted());
    }

    #[test]
    fn hidden_udp_socket_is_reported() {
        let (_fixture, port) = held_udp_v4_port();
        let mut state = ScanState::new(Tool::Ss);
        let out = run_udp(Proto::Udp, Family::V4, &mut state, port);
        assert_eq!(
            out,
            vec![output::hidden_finding(
                Proto::Udp,
                Family::V4,
                Tool::Ss,
                port
            )]
        );
        // Counters route by the active tool.
        assert_eq!(state.findings(Tool::Ss), 1);
        assert_eq!(state.findings(Tool::Netstat), 0);
    }

    #[test]
    fn listed_udp_port_is_not_reported() {
        let (_fixture, port) = held_udp_v4_port();
        let mut state = ScanState::new(Tool::Ss);
        state.list_mut(Proto::Udp, Family::V4).push(i32::from(port));
        let out = run_udp(Proto::Udp, Family::V4, &mut state, port);
        assert!(out.is_empty());
        assert_eq!(state.findings(Tool::Ss), 0);
    }

    #[test]
    fn tcp_probe_under_udp_label_reports_udp_labelled_findings() {
        // Reference defect B1 in miniature: the TCP probe running under a
        // UDP label reports UDPv4 findings while probing with TCP sockets.
        let (_fixture, port) = held_tcp_v4_port();
        let mut state = ScanState::new(Tool::Netstat);
        let out = run_tcp(Proto::Udp, Family::V4, &mut state, port);
        assert_eq!(
            out,
            vec![output::hidden_finding(
                Proto::Udp,
                Family::V4,
                Tool::Netstat,
                port
            )]
        );
        assert!(out[0].contains("UDPv4"));
    }

    #[test]
    fn tcp_probe_consults_the_tcp_list_only() {
        // A port listed under UDP only is still "hidden" for the TCP probe:
        // the reference hardcodes TCP inside checkoneport calls of the TCP
        // function, whatever label it runs under.
        let (_fixture, port) = held_tcp_v4_port();
        let mut state = ScanState::new(Tool::Netstat);
        state.list_mut(Proto::Udp, Family::V4).push(i32::from(port));
        let out = run_tcp(Proto::Tcp, Family::V4, &mut state, port);
        assert_eq!(out.len(), 1, "TCP probe must ignore the UDP list");
    }

    #[test]
    fn udp_probe_consults_the_udp_list_only() {
        let (_fixture, port) = held_udp_v4_port();
        let mut state = ScanState::new(Tool::Netstat);
        state.list_mut(Proto::Tcp, Family::V4).push(i32::from(port));
        let out = run_udp(Proto::Udp, Family::V4, &mut state, port);
        assert_eq!(out.len(), 1, "UDP probe must ignore the TCP list");
    }

    #[test]
    fn tcp_probe_is_silent_on_a_free_tcp_port() {
        // The fixture holds the UDP space only; the TCP bind succeeds and
        // the port is simply free.
        let (_fixture, port) = held_udp_v4_port();
        let mut state = ScanState::new(Tool::Netstat);
        let out = run_tcp(Proto::Tcp, Family::V4, &mut state, port);
        assert!(out.is_empty());
    }

    #[test]
    fn udp_probe_is_silent_on_a_free_udp_port() {
        let (_fixture, port) = held_tcp_v4_port();
        let mut state = ScanState::new(Tool::Netstat);
        let out = run_udp(Proto::Udp, Family::V4, &mut state, port);
        assert!(out.is_empty());
    }

    #[test]
    fn hidden_tcp_v6_listener_is_reported() {
        let listener = match TcpListener::bind("[::]:0") {
            Ok(listener) => listener,
            Err(_) => {
                eprintln!("skipping: IPv6 unavailable on this host");
                return;
            }
        };
        let port = listener.local_addr().unwrap().port();
        let mut state = ScanState::new(Tool::Netstat);
        let out = run_tcp(Proto::Tcp, Family::V6, &mut state, port);
        assert_eq!(
            out,
            vec![output::hidden_finding(
                Proto::Tcp,
                Family::V6,
                Tool::Netstat,
                port
            )]
        );
    }

    #[test]
    fn hidden_udp_v6_socket_is_reported_deviation_d1() {
        // Deviation D1: the reference's uninitialised sockaddr_in made this
        // confirmatory rebind fail with EINVAL, so hidden UDPv6 sockets were
        // effectively never reported. The fix restores the intended report.
        let socket = match UdpSocket::bind("[::]:0") {
            Ok(socket) => socket,
            Err(_) => {
                eprintln!("skipping: IPv6 unavailable on this host");
                return;
            }
        };
        let port = socket.local_addr().unwrap().port();
        let mut state = ScanState::new(Tool::Ss);
        let out = run_udp(Proto::Udp, Family::V6, &mut state, port);
        assert_eq!(
            out,
            vec![output::hidden_finding(
                Proto::Udp,
                Family::V6,
                Tool::Ss,
                port
            )]
        );
    }

    // Privileged-port behaviour is enforced by the Linux kernel only (the
    // macOS/BSD development host lets unprivileged users bind any port),
    // and port 88 is assumed free — true in CI containers.
    #[cfg(target_os = "linux")]
    #[test]
    fn privileged_udp_port_prints_errno_diagnostic_when_unprivileged() {
        if compat::is_root() {
            return; // root binds fine; the diagnostic path needs EACCES
        }
        let mut state = ScanState::new(Tool::Netstat);
        let out = run_udp(Proto::Udp, Family::V4, &mut state, 88);
        assert_eq!(
            out,
            vec![output::udp_bind_failed(88, libc::EACCES, Family::V4)]
        );
        assert_eq!(state.findings(Tool::Netstat), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn privileged_tcp_port_is_skipped_silently_when_unprivileged() {
        // The TCP path prints nothing for a non-EADDRINUSE first-bind
        // failure — the reference's silent degradation for ports < 1024.
        if compat::is_root() {
            return;
        }
        let mut state = ScanState::new(Tool::Netstat);
        let out = run_tcp(Proto::Tcp, Family::V4, &mut state, 88);
        assert!(out.is_empty());
    }

    /// R13 structural pin: the TCP probe must call `listen(&fd, 1)` on the
    /// bind-success path (reference `detectsocket.c:241`/`:292`). The LISTEN
    /// window is microseconds and no public seam observes it from the probe,
    /// so removing the call would silently pass every other test; this pins
    /// the call site. If you refactor this line, re-verify R13
    /// (`docs/DETECTION_METHODS.md` B5/R13) and update the pin.
    #[test]
    fn r13_listen_call_site_is_pinned_in_tcp_probe() {
        let src = include_str!("probe.rs");
        assert!(
            src.contains("let _ = socket::listen(&fd, 1);"),
            "R13 regression: the TCP probe's bind-success path must call \
             `socket::listen(&fd, 1)` (docs/DETECTION_METHODS.md B5/R13)"
        );
    }
}
