//! # unhide-tcp
//!
//! Linux-only rootkit detector: finds TCP/UDP ports that are in use but
//! hidden from the `netstat` and `ss` tools — the classic signature of a
//! socket-hiding rootkit.
//!
//! This crate is a Rust reimplementation of the detection *behaviour* of
//! the UnHide "unhide-tcp" C lineage — a derivative work published under
//! GPL-3.0-or-later (attribution and change notices: `NOTICE` at the
//! repository root). No upstream C code is copied verbatim. The
//! behavioural analysis is maintained privately; the deviation log lives
//! in `docs/DETECTION_METHODS.md`.
//!
//! ## Detection model (preserved from the reference)
//!
//! The CLI defaults to IPv4 and both tools; use `-4 -6` for all eight
//! phases described below, `--ss-only`/`--netstat-only` to restrict the
//! tool, `--no-colour` for plain terminal output, or `-h` for usage. The
//! library's [`scanner::run`] still scans the full scope.
//!
//! The tool enumerates ports `1..=65535` for each of eight phases
//! (`netstat`/`ss` × IPv4/IPv6 × TCP/UDP, in a fixed order). For each port
//! it attempts a `bind()` to the wildcard address. A port that is in use
//! (`EADDRINUSE`, confirmed by a second bind) but absent from the current
//! phase's `netstat`/`ss`-derived port list is reported as hidden.
//!
//! ## Output contract
//!
//! stdout messages reproduce the reference's `printf` strings byte-for-byte,
//! including the literal `detectsocket.c:` diagnostic prefixes (approved
//! decision D3) and quirks such as the unpluralised tool summaries.
//! Formatters in [`output`] return the complete text including trailing
//! newlines where the reference has them; emit them with `print!`/`write!`,
//! never `println!` — one reference message has *no* trailing newline. The
//! single additive message ([`output::non_root_warning`], approved decision
//! D4) goes to **stderr** only. The scan always exits 0, as the reference
//! does.
//!
//! ## Modules
//!
//! - [`scanner`]: the eight-phase orchestration ([`scanner::run`]), the
//!   shared vocabulary ([`scanner::Proto`], [`scanner::Family`],
//!   [`scanner::Tool`]), the `netstat`/`ss` pipeline snapshots
//!   ([`scanner::command_ports`]), the parsed baseline lists
//!   ([`scanner::comparison::PortList`]) and the bind-probe state machines
//!   ([`scanner::probe`]).
//! - [`socket`]: thin, safe wrappers over the socket syscalls the reference
//!   uses, with RAII descriptor ownership.
//! - [`state`]: [`state::ScanState`], the run-scoped replacement for the
//!   reference's file-scope globals.
//! - [`compat`]: glibc-semantics helpers ([`compat::c_atoi`]) and the
//!   startup syscalls (priority bump, privilege check).
//! - [`error`]: orchestration-level error types ([`error::Error`]).
//! - [`output`]: byte-exact message formatting.

#![warn(missing_docs)]

pub mod compat;
pub mod error;
pub mod output;
pub mod scanner;
pub mod socket;
pub mod state;
