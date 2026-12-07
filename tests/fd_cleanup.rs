//! Deviation D2 integration check: the bind-probe scan must not leak file
//! descriptors.
//!
//! Linux-only (`/proc/self/fd`) and meaningful as an unprivileged user,
//! where the reference's TCP path leaks one descriptor per port below 1024
//! (`EACCES` first-bind failures are closed nowhere in the C original); the
//! leak-free Rust build retains none. As root the reference's leak path is
//! unreachable, so the test skips.
//!
//! A leak would add roughly one descriptor per skipped privileged port per
//! phase; the tolerance only absorbs unrelated activity from parallel
//! tests.

#![cfg(target_os = "linux")]

use std::fs;

use unhide_tcp::compat;
use unhide_tcp::scanner::{self, Family, Proto};
use unhide_tcp::state::ScanState;

fn fd_count() -> usize {
    fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .count()
}

#[test]
fn full_tcp_v4_probe_retains_no_descriptors() {
    if compat::is_root() {
        eprintln!("skipping: as root the reference's EACCES leak path is unreachable");
        return;
    }
    let before = fd_count();
    let mut state = ScanState::new(scanner::Tool::Netstat);
    // Empty baseline: every in-use port is a "hidden" candidate, maximising
    // the exercised probe paths. Findings themselves are irrelevant here.
    scanner::probe::probe_tcp(Proto::Tcp, Family::V4, &mut state, &mut |_| {});
    let after = fd_count();
    assert!(
        after <= before + 8,
        "descriptor count grew across the probe: {before} -> {after} (D2 leak?)"
    );
}

#[test]
fn full_udp_v4_probe_retains_no_descriptors() {
    if compat::is_root() {
        eprintln!("skipping: as root the reference's EACCES path is unreachable");
        return;
    }
    let before = fd_count();
    let mut state = ScanState::new(scanner::Tool::Netstat);
    scanner::probe::probe_udp(Proto::Udp, Family::V4, &mut state, &mut |_| {});
    let after = fd_count();
    assert!(
        after <= before + 8,
        "descriptor count grew across the probe: {before} -> {after} (D2 leak?)"
    );
}
