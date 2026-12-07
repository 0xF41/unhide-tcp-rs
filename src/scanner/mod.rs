//! Shared scan vocabulary and phase orchestration.
//!
//! The vocabulary ([`Proto`], [`Family`], [`Tool`]) mirrors the reference's
//! `enum Proto` and `enum L3_Proto` from `detectsocket.h`, plus the
//! `checker` name string that selects between `netstat` and `ss`. The
//! reference's `use_ss` / `use_netstat` globals are dead state (never read)
//! and are deliberately not represented; the `checker[10]` string becomes
//! the [`Tool`] enum, making the invalid-tool state unrepresentable
//! (reference analysis, deviation B5).
//!
//! [`run`] is the Rust analogue of the reference's `detectsocket()`: it
//! executes the eight phases in the exact reference order (netstat IPv4,
//! netstat IPv6, ss IPv4, ss IPv6; TCP then UDP within each), prints the
//! banners, per-tool summaries and final verdict, and returns whether any
//! finding was reported. The binary exits 0 regardless (B4).

pub mod command_ports;
pub mod comparison;
pub mod probe;

use crate::compat;
use crate::output;
use crate::state::ScanState;

/// Transport protocol of a probed socket (reference `enum Proto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// L3 address family of a probe (reference `enum L3_Proto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// Which external tool's output forms the comparison baseline (reference
/// `checker`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tool {
    /// `netstat` (net-tools).
    Netstat,
    /// `ss` (iproute2).
    Ss,
}

impl Tool {
    /// The tool's command name, exactly as it appears in reference messages
    /// and as the pipeline selector.
    pub fn name(self) -> &'static str {
        match self {
            Tool::Netstat => "netstat",
            Tool::Ss => "ss",
        }
    }
}

/// Signature shared by the two probe state machines.
type ProbeFn = fn(Proto, Family, &mut ScanState, &mut dyn FnMut(&str));

/// Which phases a scan covers: address families and comparison tools
/// (deviation D5). Each dimension is independent; unselected dimensions
/// are neither snapshotted nor probed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanScope {
    /// Include the IPv4 phases.
    pub ipv4: bool,
    /// Include the IPv6 phases.
    pub ipv6: bool,
    /// Include the netstat tool phases.
    pub netstat: bool,
    /// Include the ss tool phases.
    pub ss: bool,
}

impl ScanScope {
    /// The reference's full scan: both families, both tools (eight phases).
    pub const FULL: ScanScope = ScanScope {
        ipv4: true,
        ipv6: true,
        netstat: true,
        ss: true,
    };
}

/// Run the full eight-phase scan (reference `detectsocket`), colouring
/// output when the terminal allows it.
///
/// Returns whether any finding was reported (the reference's `ret_code`).
/// The binary exits 0 regardless of the result (approved deviation B4: the
/// reference's `main` discards `detectsocket()`'s return value).
///
/// stdout and stderr writes ignore errors, as the reference's `printf` does:
/// a failed write must not change the scan or its exit status.
pub fn run() -> bool {
    run_with_scope(ScanScope::FULL, true)
}

/// Run the phases selected by `scope`, preserving the reference phase order
/// within the selected dimensions. Emitted messages are colourised
/// (deviation D8) only when `allow_colour` and the target stream is an
/// interactive terminal; piped, redirected, or harness-captured output
/// never contains escape sequences, so the byte-exact stdout contract
/// (D3) is unaffected.
pub fn run_with_scope(scope: ScanScope, allow_colour: bool) -> bool {
    use std::io::{IsTerminal, Write};
    let stdout = std::io::stdout();
    let colour_stdout = allow_colour && stdout.is_terminal();
    let mut out = stdout.lock();
    let stderr = std::io::stderr();
    let colour_stderr = allow_colour && stderr.is_terminal();
    let mut err = stderr.lock();
    let detected = run_in(
        scope,
        &mut |text: &str| {
            let _ = out.write_all(output::colourise(text, colour_stdout).as_bytes());
        },
        &mut |text: &str| {
            let _ = err.write_all(output::colourise(text, colour_stderr).as_bytes());
        },
    );
    let _ = out.flush();
    detected
}

/// The orchestration core, with injectable emitters so tests can capture
/// the exact stdout/stderr sequences without touching the real streams.
#[cfg(test)]
fn run_with(emit: &mut dyn FnMut(&str), emit_err: &mut dyn FnMut(&str)) -> bool {
    run_in(ScanScope::FULL, emit, emit_err)
}

fn run_in(scope: ScanScope, emit: &mut dyn FnMut(&str), emit_err: &mut dyn FnMut(&str)) -> bool {
    // Reference: priority bump first ("reduce risk of race condition").
    compat::reduce_scan_priority_best_effort();

    // D4 (additive, stderr only): privilege warning when unprivileged. The
    // reference degrades silently here.
    if !compat::is_root() {
        emit_err(output::non_root_warning());
    }

    emit(output::banner_open());

    let mut state = ScanState::new(Tool::Netstat);

    // ---- netstat, IPv4 ----
    if scope.netstat && scope.ipv4 {
        switch_cmd(&mut state, Tool::Netstat, Family::V4, emit);
        run_phase(
            &mut state,
            probe::probe_tcp,
            Proto::Tcp,
            Family::V4,
            Tool::Netstat,
            emit,
        );
        run_phase(
            &mut state,
            probe::probe_udp,
            Proto::Udp,
            Family::V4,
            Tool::Netstat,
            emit,
        );
    }
    // ---- netstat, IPv6 ----
    if scope.netstat && scope.ipv6 {
        switch_cmd(&mut state, Tool::Netstat, Family::V6, emit);
        run_phase(
            &mut state,
            probe::probe_tcp,
            Proto::Tcp,
            Family::V6,
            Tool::Netstat,
            emit,
        );
        // Reference defect B1, reproduced deliberately: the netstat-IPv6 UDP
        // phase runs the TCP probe — SOCK_STREAM sockets compared against the
        // TCPv6 list — under the UDP label, so hidden UDPv6 ports are
        // effectively undetectable in this phase. The ss-IPv6 phase below is
        // correct.
        run_phase(
            &mut state,
            probe::probe_tcp,
            Proto::Udp,
            Family::V6,
            Tool::Netstat,
            emit,
        );
    }
    if state.findings(Tool::Netstat) > 0 {
        emit(&output::tool_summary(
            Tool::Netstat,
            state.findings(Tool::Netstat),
        ));
    }

    // ---- ss, IPv4 ----
    if scope.ss && scope.ipv4 {
        switch_cmd(&mut state, Tool::Ss, Family::V4, emit);
        run_phase(
            &mut state,
            probe::probe_tcp,
            Proto::Tcp,
            Family::V4,
            Tool::Ss,
            emit,
        );
        run_phase(
            &mut state,
            probe::probe_udp,
            Proto::Udp,
            Family::V4,
            Tool::Ss,
            emit,
        );
    }
    // ---- ss, IPv6 ----
    if scope.ss && scope.ipv6 {
        switch_cmd(&mut state, Tool::Ss, Family::V6, emit);
        run_phase(
            &mut state,
            probe::probe_tcp,
            Proto::Tcp,
            Family::V6,
            Tool::Ss,
            emit,
        );
        run_phase(
            &mut state,
            probe::probe_udp,
            Proto::Udp,
            Family::V6,
            Tool::Ss,
            emit,
        );
    }
    if state.findings(Tool::Ss) > 0 {
        emit(&output::tool_summary(Tool::Ss, state.findings(Tool::Ss)));
    }

    // ---- verdict ----
    let detected = state.alerted();
    if detected {
        emit(output::rootkit_verdict());
    } else {
        emit(output::clean_verdict());
    }
    emit(output::banner_close());
    detected
}

/// Reference `switch_cmd`: select the tool, clear all four baselines, and
/// fill the selected family's two lists. A pipeline that cannot be started
/// emits the reference's diagnostic (no trailing newline) and leaves that
/// baseline empty; the scan continues, exactly as when `popen` returns NULL.
fn switch_cmd(state: &mut ScanState, tool: Tool, family: Family, emit: &mut dyn FnMut(&str)) {
    state.reset_for_tool(tool);
    for proto in [Proto::Tcp, Proto::Udp] {
        match command_ports::snapshot(tool, family, proto) {
            Ok(list) => *state.list_mut(proto, family) = list,
            Err(_) => emit(output::pipeline_error()),
        }
    }
}

/// One phase: emit the header, then run the probe state machine.
fn run_phase(
    state: &mut ScanState,
    probe: ProbeFn,
    label: Proto,
    family: Family,
    tool: Tool,
    emit: &mut dyn FnMut(&str),
) {
    emit(&output::phase_header(label, family, tool));
    probe(label, family, state, emit);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_names_match_reference_messages() {
        assert_eq!(Tool::Netstat.name(), "netstat");
        assert_eq!(Tool::Ss.name(), "ss");
    }

    /// Structural check of the full eight-phase run against the reference
    /// output contract. Findings and summaries depend on the host
    /// environment, so only the environment-independent skeleton is
    /// asserted: banners, the exact phase-header order (including the B1
    /// UDPv6-netstat header), verdict placement, and D4 stderr discipline.
    /// This runs the real 8 × 65535-port scan (seconds).
    #[test]
    fn run_with_preserves_reference_output_structure() {
        let mut stdout: Vec<String> = Vec::new();
        let mut stderr: Vec<String> = Vec::new();
        let detected = run_with(&mut |text| stdout.push(text.to_owned()), &mut |text| {
            stderr.push(text.to_owned())
        });

        // Banners bracket the run.
        assert_eq!(
            stdout.first().map(String::as_str),
            Some(output::banner_open())
        );
        assert_eq!(
            stdout.last().map(String::as_str),
            Some(output::banner_close())
        );

        // The eight phase headers appear in exact reference order, and
        // nothing else in stdout contains the header fragment.
        let expected_headers = [
            output::phase_header(Proto::Tcp, Family::V4, Tool::Netstat),
            output::phase_header(Proto::Udp, Family::V4, Tool::Netstat),
            output::phase_header(Proto::Tcp, Family::V6, Tool::Netstat),
            output::phase_header(Proto::Udp, Family::V6, Tool::Netstat),
            output::phase_header(Proto::Tcp, Family::V4, Tool::Ss),
            output::phase_header(Proto::Udp, Family::V4, Tool::Ss),
            output::phase_header(Proto::Tcp, Family::V6, Tool::Ss),
            output::phase_header(Proto::Udp, Family::V6, Tool::Ss),
        ];
        let emitted_headers: Vec<&str> = stdout
            .iter()
            .map(String::as_str)
            .filter(|text| text.contains("connections not found in"))
            .collect();
        assert_eq!(
            emitted_headers,
            expected_headers
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        );

        // The verdict sits immediately before the closing banner and
        // matches the returned flag.
        let expected_verdict = if detected {
            output::rootkit_verdict()
        } else {
            output::clean_verdict()
        };
        assert_eq!(stdout[stdout.len() - 2], expected_verdict);

        // D4 discipline: stderr carries only the privilege warning, and
        // only when unprivileged; stdout never carries it.
        for text in &stderr {
            assert_eq!(text, output::non_root_warning());
        }
        assert_eq!(stderr.is_empty(), compat::is_root());
        assert!(stdout.iter().all(|text| text != output::non_root_warning()));
    }
}
