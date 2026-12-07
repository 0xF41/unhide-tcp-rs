//! Comparison-baseline snapshots: the eight `netstat`/`ss` pipelines and
//! their parsing.
//!
//! Rust analogue of the reference's `switch_cmd` command selection and
//! `setcomparisonarray`. The pipeline strings are reproduced byte-for-byte
//! from the reference (`detectsocket.c` lines 347–354) and run through
//! `/bin/sh -c` exactly as `popen` would, so the awk field-extraction
//! behaviour that is part of the reference's visible-port set is preserved
//! by running the same tools, not re-implemented.
//!
//! Fidelity notes:
//!
//! - The child's stderr is inherited (as with `popen`): tool errors reach
//!   the terminal, never the baseline.
//! - The child's exit status is ignored (`pclose`'s result is discarded by
//!   the reference): a missing `netstat`/`ss` yields an empty baseline and
//!   the scan continues — including the reference's false-alarm behaviour
//!   when a tool is absent.
//! - A read error mid-stream truncates the baseline and keeps what was
//!   parsed, mirroring `fgets` returning NULL on error or EOF alike.
//! - Each output line goes through [`crate::compat::c_atoi`], reproducing
//!   `atoi` exactly — including inert junk values (awk's numeric coercion
//!   can pass address fragments through, which parse to `0` or other
//!   non-matching values).
//! - The reference reads at most 29 characters per `fgets` call, so a
//!   longer line would be split into several parsed values. Real
//!   `netstat`/`ss` output cannot produce such lines (fields are ports or
//!   short address fragments), so whole lines are parsed here; see the
//!   reference analysis, note B6.

use std::io::BufRead;
use std::process::{Command, Stdio};

use crate::compat::c_atoi;
use crate::error::{Error, Result};
use crate::scanner::comparison::PortList;
use crate::scanner::{Family, Proto, Tool};

/// The shell `popen` — and therefore the reference — runs pipelines
/// through.
const SH: &str = "/bin/sh";

// The eight comparison pipelines below are byte-identical to the
// reference's `switch_cmd` command strings.

/// `netstat`, TCP, IPv4 (all states, with PID column).
pub const NETSTAT_TCP_V4: &str = "netstat -tanp4 | awk -F' +|:' '{ if ($5 == ($5+0)) print $5 }'";
/// `netstat`, UDP, IPv4 (all states, with PID column).
pub const NETSTAT_UDP_V4: &str = "netstat -uanp4 | awk -F' +|:' '{ if ($5 == ($5+0)) print $5 }'";
/// `netstat`, TCP, IPv6 (all states, with PID column; port is field 7).
pub const NETSTAT_TCP_V6: &str = "netstat -tanp6 | awk -F' +|:' '{ if ($7 == ($7+0)) print $7 }'";
/// `netstat`, UDP, IPv6 (all states, with PID column; port is field 7).
pub const NETSTAT_UDP_V6: &str = "netstat -uanp6 | awk -F' +|:' '{ if ($7 == ($7+0)) print $7 }'";
/// `ss`, TCP, IPv4 (all states).
pub const SS_TCP_V4: &str = "ss -tan4 | awk -F' +|:' '{ if ($5 == ($5+0)) print $5 }'";
/// `ss`, UDP, IPv4 (all states).
pub const SS_UDP_V4: &str = "ss -uan4 | awk -F' +|:' '{ if ($5 == ($5+0)) print $5 }'";
/// `ss`, TCP, IPv6 (all states; port is field 7).
pub const SS_TCP_V6: &str = "ss -tan6 | awk -F' +|:' '{ if ($7 == ($7+0)) print $7 }'";
/// `ss`, UDP, IPv6 (all states; port is field 7).
pub const SS_UDP_V6: &str = "ss -uan6 | awk -F' +|:' '{ if ($7 == ($7+0)) print $7 }'";

/// Select the pipeline for one (tool, family, protocol) phase.
pub fn pipeline(tool: Tool, family: Family, proto: Proto) -> &'static str {
    match (tool, family, proto) {
        (Tool::Netstat, Family::V4, Proto::Tcp) => NETSTAT_TCP_V4,
        (Tool::Netstat, Family::V4, Proto::Udp) => NETSTAT_UDP_V4,
        (Tool::Netstat, Family::V6, Proto::Tcp) => NETSTAT_TCP_V6,
        (Tool::Netstat, Family::V6, Proto::Udp) => NETSTAT_UDP_V6,
        (Tool::Ss, Family::V4, Proto::Tcp) => SS_TCP_V4,
        (Tool::Ss, Family::V4, Proto::Udp) => SS_UDP_V4,
        (Tool::Ss, Family::V6, Proto::Tcp) => SS_TCP_V6,
        (Tool::Ss, Family::V6, Proto::Udp) => SS_UDP_V6,
    }
}

/// Run one pipeline and parse its output into a port baseline.
///
/// `Err` means the pipeline could not be started (the reference's `popen`
/// returning NULL); the orchestrator prints
/// [`crate::output::pipeline_error`] and continues with an empty baseline,
/// exactly as the reference does.
pub fn snapshot(tool: Tool, family: Family, proto: Proto) -> Result<PortList> {
    run_pipeline_with(SH, pipeline(tool, family, proto))
}

/// The `popen` equivalent: run `cmd` through `shell -c`, capture stdout,
/// inherit stdin/stderr, and parse each stdout line with [`c_atoi`].
fn run_pipeline_with(shell: &str, cmd: &str) -> Result<PortList> {
    let mut child = Command::new(shell)
        .arg("-c")
        .arg(cmd)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|source| Error::PipelineSpawn { source })?;

    let mut list = PortList::new();
    if let Some(stdout) = child.stdout.as_mut() {
        let mut reader = std::io::BufReader::new(stdout);
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                // EOF.
                Ok(0) => break,
                // A chunk, newline included; the trailing newline is inert
                // to `c_atoi` exactly as it is to `atoi` on the `fgets`
                // buffer. An empty line parses to 0, which the reference
                // also stores.
                Ok(_) => list.push(c_atoi(&line)),
                // Read error: `fgets` returns NULL and the loop ends; keep
                // the partial baseline.
                Err(_) => break,
            }
        }
    }
    // Close the read end before waiting, as `pclose` does, so a child still
    // writing to a full pipe cannot deadlock the wait. The exit status is
    // ignored, as `pclose`'s result is.
    drop(child.stdout.take());
    let _ = child.wait();
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipeline_strings_are_byte_identical_to_the_reference() {
        assert_eq!(
            NETSTAT_TCP_V4,
            "netstat -tanp4 | awk -F' +|:' '{ if ($5 == ($5+0)) print $5 }'"
        );
        assert_eq!(
            NETSTAT_UDP_V4,
            "netstat -uanp4 | awk -F' +|:' '{ if ($5 == ($5+0)) print $5 }'"
        );
        assert_eq!(
            NETSTAT_TCP_V6,
            "netstat -tanp6 | awk -F' +|:' '{ if ($7 == ($7+0)) print $7 }'"
        );
        assert_eq!(
            NETSTAT_UDP_V6,
            "netstat -uanp6 | awk -F' +|:' '{ if ($7 == ($7+0)) print $7 }'"
        );
        assert_eq!(
            SS_TCP_V4,
            "ss -tan4 | awk -F' +|:' '{ if ($5 == ($5+0)) print $5 }'"
        );
        assert_eq!(
            SS_UDP_V4,
            "ss -uan4 | awk -F' +|:' '{ if ($5 == ($5+0)) print $5 }'"
        );
        assert_eq!(
            SS_TCP_V6,
            "ss -tan6 | awk -F' +|:' '{ if ($7 == ($7+0)) print $7 }'"
        );
        assert_eq!(
            SS_UDP_V6,
            "ss -uan6 | awk -F' +|:' '{ if ($7 == ($7+0)) print $7 }'"
        );
    }

    #[test]
    fn pipeline_selection_covers_every_phase() {
        for tool in [Tool::Netstat, Tool::Ss] {
            for family in [Family::V4, Family::V6] {
                for proto in [Proto::Tcp, Proto::Udp] {
                    let selected = pipeline(tool, family, proto);
                    let expected = match (tool, family, proto) {
                        (Tool::Netstat, Family::V4, Proto::Tcp) => NETSTAT_TCP_V4,
                        (Tool::Netstat, Family::V4, Proto::Udp) => NETSTAT_UDP_V4,
                        (Tool::Netstat, Family::V6, Proto::Tcp) => NETSTAT_TCP_V6,
                        (Tool::Netstat, Family::V6, Proto::Udp) => NETSTAT_UDP_V6,
                        (Tool::Ss, Family::V4, Proto::Tcp) => SS_TCP_V4,
                        (Tool::Ss, Family::V4, Proto::Udp) => SS_UDP_V4,
                        (Tool::Ss, Family::V6, Proto::Tcp) => SS_TCP_V6,
                        (Tool::Ss, Family::V6, Proto::Udp) => SS_UDP_V6,
                    };
                    assert_eq!(selected, expected);
                    // Every pipeline names its tool and flags correctly.
                    assert!(selected.starts_with(tool.name()));
                }
            }
        }
    }

    #[test]
    fn parses_simple_port_list() {
        let list = run_pipeline_with(SH, "printf '22\\n443\\n'").unwrap();
        assert_eq!(list.as_slice(), &[22, 443]);
    }

    #[test]
    fn empty_output_yields_empty_list() {
        let list = run_pipeline_with(SH, "printf ''").unwrap();
        assert!(list.is_empty());
    }

    #[test]
    fn final_line_without_newline_is_parsed() {
        let list = run_pipeline_with(SH, "printf '22\\n443'").unwrap();
        assert_eq!(list.as_slice(), &[22, 443]);
    }

    #[test]
    fn blank_lines_parse_to_inert_zero() {
        // The reference stores `atoi("\n") == 0` for blank lines too.
        let list = run_pipeline_with(SH, "printf '22\\n\\n443\\n'").unwrap();
        assert_eq!(list.as_slice(), &[22, 0, 443]);
    }

    #[test]
    fn junk_fields_parse_like_atoi() {
        let list = run_pipeline_with(SH, "printf 'ffff\\n1e3\\n'").unwrap();
        assert_eq!(list.as_slice(), &[0, 1]);
    }

    #[test]
    fn exit_status_is_ignored() {
        let list = run_pipeline_with(SH, "printf '22\\n'; exit 3").unwrap();
        assert_eq!(list.as_slice(), &[22]);
    }

    #[test]
    fn signal_death_after_output_is_ignored() {
        let list = run_pipeline_with(SH, "printf '22\\n'; kill -9 $$").unwrap();
        assert_eq!(list.as_slice(), &[22]);
    }

    #[test]
    fn child_stderr_does_not_enter_the_baseline() {
        let list = run_pipeline_with(SH, "printf 'noise\\n' >&2; printf '22\\n'").unwrap();
        assert_eq!(list.as_slice(), &[22]);
    }

    #[test]
    fn missing_shell_is_a_spawn_error() {
        // x86_64 Linux under Rosetta/QEMU user-mode emulation does not
        // propagate the child's exec failure through `Command::spawn`: a
        // nonexistent interpreter is reported as a successful spawn (the
        // child then exits 127), so the PipelineSpawn mapping cannot be
        // exercised. Detect that and skip with a reason — the same pattern
        // the Linux-gated tests use for root. On a real kernel the probe
        // errors and the mapping below is asserted.
        if let Ok(mut child) = Command::new("/nonexistent-shell-xyz").spawn() {
            let _ = child.wait();
            eprintln!(
                "skipping: environment reports exec failure as a successful \
                 spawn (user-mode emulation?); PipelineSpawn mapping not exercised"
            );
            return;
        }
        let err = run_pipeline_with("/nonexistent-shell-xyz", "true").unwrap_err();
        assert!(matches!(err, Error::PipelineSpawn { .. }));
    }
}
