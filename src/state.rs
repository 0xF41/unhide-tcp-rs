//! Per-run scan state: the Rust replacement for the reference's file-scope
//! globals (`checker`, the four `ports_listed_in_*_cmd` arrays with their
//! indices, `alert`, `netstat_ctr`, `ss_ctr`). Single-threaded, like the
//! reference. The dead `use_ss` / `use_netstat` flags are not represented.

use crate::scanner::comparison::PortList;
use crate::scanner::{Family, Proto, Tool};

/// Mutable state accumulated across the eight scan phases.
#[derive(Debug)]
pub struct ScanState {
    tool: Tool,
    tcp_v4: PortList,
    tcp_v6: PortList,
    udp_v4: PortList,
    udp_v6: PortList,
    netstat_findings: u32,
    ss_findings: u32,
    alert: bool,
}

impl ScanState {
    /// State for a scan whose first phase compares against `tool`. The
    /// orchestrator calls [`ScanState::reset_for_tool`] at the start of every
    /// phase, so this initial tool is never observed in use.
    pub fn new(tool: Tool) -> Self {
        Self {
            tool,
            tcp_v4: PortList::new(),
            tcp_v6: PortList::new(),
            udp_v4: PortList::new(),
            udp_v6: PortList::new(),
            netstat_findings: 0,
            ss_findings: 0,
            alert: false,
        }
    }

    /// The comparison tool active for the current phase.
    pub fn tool(&self) -> Tool {
        self.tool
    }

    /// Reference `switch_cmd` (state half): select the tool and clear all
    /// four baselines. Filling the selected family's two lists is the job of
    /// the pipeline snapshot (later milestone, `scanner::command_ports`).
    pub fn reset_for_tool(&mut self, tool: Tool) {
        self.tool = tool;
        self.tcp_v4.clear();
        self.tcp_v6.clear();
        self.udp_v4.clear();
        self.udp_v6.clear();
    }

    /// The baseline list for one (protocol, family) pair — the array
    /// `checkoneport` selects.
    pub fn list(&self, proto: Proto, family: Family) -> &PortList {
        match (proto, family) {
            (Proto::Tcp, Family::V4) => &self.tcp_v4,
            (Proto::Tcp, Family::V6) => &self.tcp_v6,
            (Proto::Udp, Family::V4) => &self.udp_v4,
            (Proto::Udp, Family::V6) => &self.udp_v6,
        }
    }

    /// Mutable access to the baseline list for one (protocol, family) pair.
    pub fn list_mut(&mut self, proto: Proto, family: Family) -> &mut PortList {
        match (proto, family) {
            (Proto::Tcp, Family::V4) => &mut self.tcp_v4,
            (Proto::Tcp, Family::V6) => &mut self.tcp_v6,
            (Proto::Udp, Family::V4) => &mut self.udp_v4,
            (Proto::Udp, Family::V6) => &mut self.udp_v6,
        }
    }

    /// Bookkeeping for one reported finding — the counter and `alert`
    /// updates inside the reference's `print_port`, routed by the active
    /// tool. A port hidden from both tools is recorded once per tool, as in
    /// the reference.
    pub fn record_finding(&mut self) {
        match self.tool {
            Tool::Netstat => self.netstat_findings += 1,
            Tool::Ss => self.ss_findings += 1,
        }
        self.alert = true;
    }

    /// Findings reported so far for one tool (reference `netstat_ctr` /
    /// `ss_ctr`).
    pub fn findings(&self, tool: Tool) -> u32 {
        match tool {
            Tool::Netstat => self.netstat_findings,
            Tool::Ss => self.ss_findings,
        }
    }

    /// Whether any finding has been reported (reference `alert`); drives the
    /// final verdict.
    pub fn alerted(&self) -> bool {
        self.alert
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[(Proto, Family)] = &[
        (Proto::Tcp, Family::V4),
        (Proto::Tcp, Family::V6),
        (Proto::Udp, Family::V4),
        (Proto::Udp, Family::V6),
    ];

    #[test]
    fn fresh_state_is_clean() {
        let state = ScanState::new(Tool::Netstat);
        assert_eq!(state.tool(), Tool::Netstat);
        assert_eq!(state.findings(Tool::Netstat), 0);
        assert_eq!(state.findings(Tool::Ss), 0);
        assert!(!state.alerted());
        for &(proto, family) in ALL {
            assert!(state.list(proto, family).is_empty());
        }
    }

    #[test]
    fn list_selection_is_independent_per_proto_family() {
        let mut state = ScanState::new(Tool::Netstat);
        state.list_mut(Proto::Udp, Family::V6).push(5353);
        assert!(state.list(Proto::Udp, Family::V6).contains(5353));
        for &(proto, family) in ALL {
            if (proto, family) != (Proto::Udp, Family::V6) {
                assert!(state.list(proto, family).is_empty());
            }
        }
    }

    #[test]
    fn reset_clears_all_four_lists_and_sets_tool() {
        let mut state = ScanState::new(Tool::Netstat);
        for &(proto, family) in ALL {
            state.list_mut(proto, family).push(1);
        }
        state.reset_for_tool(Tool::Ss);
        assert_eq!(state.tool(), Tool::Ss);
        for &(proto, family) in ALL {
            assert!(state.list(proto, family).is_empty());
        }
    }

    #[test]
    fn record_finding_routes_by_active_tool() {
        let mut state = ScanState::new(Tool::Netstat);
        state.record_finding();
        state.record_finding();
        assert_eq!(state.findings(Tool::Netstat), 2);
        assert_eq!(state.findings(Tool::Ss), 0);
        assert!(state.alerted());

        state.reset_for_tool(Tool::Ss);
        state.record_finding();
        assert_eq!(state.findings(Tool::Ss), 1);
        assert_eq!(state.findings(Tool::Netstat), 2);
    }

    #[test]
    fn counters_survive_phase_switches() {
        let mut state = ScanState::new(Tool::Netstat);
        state.record_finding();
        state.reset_for_tool(Tool::Ss);
        state.reset_for_tool(Tool::Netstat);
        assert_eq!(state.findings(Tool::Netstat), 1);
        assert!(state.alerted());
    }
}
