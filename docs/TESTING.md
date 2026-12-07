# TESTING

Testing methodology, how to run everything, and the honest validation
status of this reimplementation.

## 1. Test taxonomy

### Unit tests (in-module, cross-platform)

`cargo test` on any host. Coverage:

- `compat::c_atoi` — glibc `atoi` semantics: plain ports, `fgets`-style
  trailing newlines, C-locale whitespace (including `\v`, which Rust's
  `is_ascii_whitespace` lacks), signs, stop-at-first-non-digit (`"1e3"` → 1,
  the awk-pollution case), junk/empty → 0, leading zeros, `i32` overflow
  truncation (`2147483648` → `i32::MIN`), `ERANGE` saturation matching
  glibc `strtol` (`LONG_MAX` → `-1`, `LONG_MIN` → `0`), non-ASCII bytes.
- `scanner::comparison::PortList` — membership, duplicates, inert values
  (`i32::MIN/MAX`, negative, 65536) preserved but never matching, clear.
- `state::ScanState` — list selection independence, reset semantics,
  counter routing by active tool, alert flag.
- `output` — golden-string tests for every formatter against the reference
  `printf` strings (all eight phase-header and finding variants, unpluralised
  summaries, IPv4/IPv6 punctuation difference, the no-trailing-newline
  pipeline diagnostic, D4 warning discipline).
- `scanner::command_ports` — the eight pipeline strings byte-identical to
  the reference source; pipeline selection; parsing of fake command output
  (blank lines → inert 0, missing trailing newline, exit-status ignored,
  signal death ignored, child stderr kept out of the baseline, spawn error
  typed).
- `socket` — creation of all four (proto, family) variants; wildcard bind
  outcomes (`Bound`, `InUse`, confirmatory rebind, rebind-after-release);
  `IPV6_V6ONLY` round-trip and v4/v6 port-space isolation; `SO_REUSEADDR`
  confirmed unset (parity); drop closes the descriptor (`fcntl` → `EBADF`);
  **R13**: `listen()` on a bound socket transitions it to LISTEN state,
  observed as `st=0A` in `/proc/net/tcp` (Linux-gated) and gone after close.
- `scanner::probe` — per-port state machines against `std::net` fixtures:
  hidden/listed TCP and UDP v4 sockets, free ports silent, B1 labelling
  (TCP probe under UDP label), TCP/UDP list consultation independence,
  IPv6 fixtures (D1: hidden UDPv6 *is* reported), Linux-only privileged-port
  behaviour (`EACCES` diagnostic for UDP, silent skip for TCP).
- `scanner` orchestration — full eight-phase `run_with` structural test:
  banners bracket the run, the eight phase headers appear in exact
  reference order (including the B1 UDPv6-netstat header), verdict placement
  matches the returned flag, D4 warning only on stderr and only when
  unprivileged.

### Integration tests (`tests/`)

- `cli_parity.rs` (cross-platform) — runs the built binary with bogus
  arguments (D5): exit 0 (B4), banner-bracketed stdout, D4 warning on
  stderr exactly when unprivileged.
- `dual_stack.rs` (Linux only) — the documented dual-stack false positive:
  a `V6ONLY=0` v6 listener is reported as hidden TCPv4 when
  `net.ipv6.bindv6only=0` and the host's netstat does not list the port
  under `-4`. Skips gracefully otherwise.
- `fd_cleanup.rs` (Linux only, non-root) — deviation D2: full TCP and UDP
  v4 probe scans retain no file descriptors (the reference leaks ~1 per
  privileged port). **Precondition caveat:** the EACCES-skip path (the
  reference's leak path) is only exercised when the kernel enforces
  privileged ports — `net.ipv4.ip_unprivileged_port_start` above the tested
  ports (default 1024) and no `CAP_NET_BIND_SERVICE`. Containers that relax
  this sysctl (e.g. to 0, as the validation container does) let unprivileged
  binds to <1024 succeed, so the test still passes there but verifies
  full-scan fd stability only — **not** the EACCES path.

### Regression harness (`scripts/regression-test.sh`) — Linux

Byte-compares the Rust binary's stdout against the C reference built from
an externally supplied source checkout (`UNHIDE_TCP_REF_SRC`; the reference
is never bundled — upstream is unlicensed, risk R1). Method:

- Fixture servers (`scripts/regression-fixtures.py`) hold controlled sockets
  on fixed high ports (20001–20031, outside the ephemeral range).
- Fake `netstat`/`ss` wrappers hide most fixture ports from the baseline,
  so **both** implementations must detect and report them identically —
  exercising the hidden-port path end to end. Port 20031 stays visible
  (UDPv6 normal path).
- Root mode: strict diff. Non-root mode: raises the descriptor limit and
  applies whitelists W1/W3 for the reference's `D2` leak-driven degraded
  mode. W2 (both modes) whitelists the D1/B2 UDPv6-ss output region; D1
  itself is verified by unit tests.
- Up to 3 attempts (snapshot-race tolerance, analysis R6); failure artifacts
  are copied to `regression-failures/`.

## 2. Validation commands (per milestone)

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
cargo build --release
```

## 3. How to run the regression harness

On any Linux system with `net-tools`, `iproute2`, `awk`, `python3`, a C
compiler and a Rust toolchain:

```sh
git clone [redacted-private-reference-url] /tmp/unhide-tcp-ref
UNHIDE_TCP_REF_SRC=/tmp/unhide-tcp-ref scripts/regression-test.sh          # non-root
sudo env UNHIDE_TCP_REF_SRC=/tmp/unhide-tcp-ref PATH="$PATH" scripts/regression-test.sh  # strict
```

The reference checkout stays outside this repository; the harness compiles
it into a temporary directory and deletes nothing of yours.

## 4. Validation status (honest)

**M2 status: CLOSED** (closeout review approved, 2026-12-07). Precise
language: *the M2 implementation requirements are satisfied under the tested
conditions below; C-reference behavioural parity and the native Linux /
cross-distribution matrix remain pending (M4/M5).*

**M3 status: CLOSED** (2026-12-07). M3 = AGENTS.md Phase 6 (output and
usability), formally adopted as a verification-focused milestone by user
decision (the original M3 spec was unrecoverable; this is a new scope
decision, not a reconstruction). All acceptance criteria verified against
the M2-CLOSED baseline (git `0f100b1`): reference output contract,
message-class test coverage, error reporting + D4 stderr, CLI compatibility
(D5/B4), and all gates green — with **zero code changes** (the M3-close
commit is documentation-only). No verbosity, structured output, packaging,
or new CLI options were added. Behavioural parity remains **not claimed**
(M4).

| Layer | Status |
|---|---|
| Unit + structural tests (cross-platform subset) | **Passing** on the development host (macOS, Rust 1.99): 71 lib + 1 integration = **72 asserted, 0 skipped** |
| Linux-only tests (`dual_stack`, `fd_cleanup`, privileged-port probe, **R13 `listen`**, call-site pin) | **Passing** in the validation container (Ubuntu 24.04, amd64 under Rosetta in an aarch64 Colima VM): **79 passed, 0 failed** = 73 asserted + 6 environment early-returns (`missing_shell` skips under user-mode emulation — exec-failure not propagated by `Command::spawn`; passes on real kernels/macOS; `fd_cleanup`×2 and `privileged_*`×3 skip as root) |
| Non-root Linux, **standard** `ip_unprivileged_port_start=1024` | **Passing** (disposable container, uid 65534): `privileged_*`×3 and `fd_cleanup`×2 all **asserted**, with the EACCES-skip path genuinely exercised — D2 cleanup verified on the reference's leak path |
| `c_atoi` vs host libc `atoi` | **Verified identical** on 39 edge cases incl. saturation/truncation |
| Regression harness vs C reference | **Written and syntax-checked, NOT executed** — no behavioural validation claimed |
| Behavioural parity claim | **Not made.** Per AGENTS.md §13, parity requires the regression evidence above; pending an M4 run |

When the harness runs clean (root mode, quiet environment), the parity
claim can be made in this document with the run log attached; until then,
the implementation is *designed* for byte-parity and *tested* for internal
consistency, not yet *proven* equivalent against the reference.

## 5. Known flakiness sources

- The snapshot race (analysis R6): sockets opening/closing between a
  baseline snapshot and a probe, or between the two tools' runs, can cause
  transient finding differences. The harness retries up to 3 times; runs
  should be on quiet hosts.
- `dual_stack.rs` and the privileged-port tests skip (not fail) when their
  kernel preconditions do not hold (`bindv6only=1`, running as root).
- `missing_shell_is_a_spawn_error` skips (not fail) on user-mode-emulated
  hosts (Rosetta/QEMU), where `Command::spawn` does not propagate a child's
  exec failure; it runs fully on real kernels and macOS.
- The optional `ip_unprivileged_port_start` precondition guards for the
  privileged/`fd_cleanup` tests were **deferred** at M2 closeout. If
  implemented later, the preferred approach (per review) is to verify the
  actual bind permissions of the tested port (e.g. attempt the bind and skip
  with a visible reason when it unexpectedly succeeds) rather than relying on
  a hardcoded sysctl threshold.
- Full-scan tests take ~7–9 s each on modest hardware (8 × 65535 probe
  iterations plus pipeline executions).
