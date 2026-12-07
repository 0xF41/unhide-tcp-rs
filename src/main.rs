//! Binary entry point.
//!
//! The reference's `main` discards `detectsocket()`'s return value and
//! always returns 0 (reference analysis, B4): normal scan completion exits
//! 0 regardless of findings. This binary does the same.

const HELP: &str = "unhide-tcp — Linux hidden TCP/UDP port detector

Usage: unhide-tcp [-4] [-6]
       unhide-tcp -h

Options:
  -4          Scan IPv4 (default when neither -4 nor -6 is supplied)
  -6          Scan IPv6
  -h, --help  Show this help and exit without scanning

Use -4 -6 to scan both IPv4 and IPv6. Both TCP and UDP are scanned.
Run as root for full privileged-port coverage.
Normal scan completion exits 0, whether or not findings are reported.
";

fn main() -> std::process::ExitCode {
    let mut ipv4 = false;
    let mut ipv6 = false;
    for arg in std::env::args_os().skip(1) {
        match arg.to_str() {
            Some("-h" | "--help") => {
                print!("{HELP}");
                return std::process::ExitCode::SUCCESS;
            }
            Some("-4") => ipv4 = true,
            Some("-6") => ipv6 = true,
            _ => {
                eprintln!(
                    "unhide-tcp: unknown argument {:?}\nTry 'unhide-tcp -h' for usage.",
                    arg
                );
                return std::process::ExitCode::from(2);
            }
        }
    }
    if !ipv4 && !ipv6 {
        ipv4 = true;
    }
    unhide_tcp::scanner::run_for_families(ipv4, ipv6);
    std::process::ExitCode::SUCCESS
}
