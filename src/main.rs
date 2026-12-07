//! Binary entry point.
//!
//! The reference's `main` discards `detectsocket()`'s return value and
//! always returns 0 (reference analysis, B4): normal scan completion exits
//! 0 regardless of findings. This binary does the same.

const HELP: &str = "unhide-tcp — Linux hidden TCP/UDP port detector

Usage: unhide-tcp [-4] [-6] [--ss-only] [--netstat-only] [--no-colour]
       unhide-tcp -h

Options:
  -4            Scan IPv4 (default when neither -4 nor -6 is supplied)
  -6            Scan IPv6
  --ss-only     Scan only the ss phases (default: netstat and ss)
  --netstat-only
                Scan only the netstat phases (default: netstat and ss)
  --no-colour   Disable terminal colours (alias: --no-color)
  -h, --help    Show this help and exit without scanning

Use -4 -6 to scan both IPv4 and IPv6. Both TCP and UDP are scanned.
Supplying neither tool flag scans both tools; the two tool flags are
mutually exclusive. Colours appear only on an interactive terminal unless
--no-colour is given; piped or redirected output is always plain. Run as
root for full privileged-port coverage. Normal scan completion exits 0,
whether or not findings are reported.
";

fn main() -> std::process::ExitCode {
    let mut ipv4 = false;
    let mut ipv6 = false;
    let mut ss_only = false;
    let mut netstat_only = false;
    let mut no_colour = false;
    for arg in std::env::args_os().skip(1) {
        match arg.to_str() {
            Some("-h" | "--help") => {
                print!("{HELP}");
                return std::process::ExitCode::SUCCESS;
            }
            Some("-4") => ipv4 = true,
            Some("-6") => ipv6 = true,
            Some("--ss-only") => ss_only = true,
            Some("--netstat-only") => netstat_only = true,
            Some("--no-colour" | "--no-color") => no_colour = true,
            _ => {
                eprintln!(
                    "unhide-tcp: unknown argument {:?}\nTry 'unhide-tcp -h' for usage.",
                    arg
                );
                return std::process::ExitCode::from(2);
            }
        }
    }
    if ss_only && netstat_only {
        eprintln!("unhide-tcp: --ss-only and --netstat-only are mutually exclusive");
        return std::process::ExitCode::from(2);
    }
    if !ipv4 && !ipv6 {
        ipv4 = true;
    }
    unhide_tcp::scanner::run_with_scope(
        unhide_tcp::scanner::ScanScope {
            ipv4,
            ipv6,
            netstat: !ss_only,
            ss: !netstat_only,
        },
        !no_colour,
    );
    std::process::ExitCode::SUCCESS
}
