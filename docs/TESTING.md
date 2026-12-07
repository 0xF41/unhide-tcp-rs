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
  pipeline diagnostic, D4 warning discipline), plus the D8 colour
  classifier: every message class wrapped with its SGR codes when enabled,
  and text left byte-identical when disabled or unrecognised.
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

- `cli_parity.rs` (cross-platform) — checks the default scan, every flag
  combination that restricts families (`-4`, `-6`, both, reordered) or
  tools (`--netstat-only`, `--ss-only`, and their mutual-exclusion
  error), exact selected-phase order, escape-free piped stdout (D8),
  `--no-colour`/`--no-color` acceptance, exit 0 on scan completion,
  banners, and stderr-only privilege warnings.
  Help exits without scanning; unknown arguments exit 2 without scanning.
  This supersedes the earlier ignored-arguments D5 test.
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
is never bundled; the upstream C lineage is GPL-3.0+ — see `NOTICE`). Method:

- Fixture servers (`scripts/regression-fixtures.py`) hold controlled sockets
  on fixed high ports (20001–20041, outside the ephemeral range): TCP/UDP
  v4, TCPv6-only, dual-stack (`V6ONLY=0`), a visible UDPv6 socket, and a
  deliberately hidden UDPv6 socket (20041).
- Fake `netstat`/`ss` wrappers hide most fixture ports from the baseline,
  so **both** implementations must detect and report them identically —
  exercising the hidden-port path end to end. Port 20031 stays visible
  (UDPv6 normal path); port 20041 exercises the D1/B2 region end to end.
- Root mode: strict diff. Non-root mode: raises the descriptor limit and
  applies whitelists W1/W3 for the reference's `D2` leak-driven degraded
  mode. W2 (both modes) whitelists the D1/B2 UDPv6-ss finding lines and —
  because the ss summary counter derives from that region — corrects it by
  exactly the W2-removed finding count on each side; counter sensitivity
  outside the approved D1 region is preserved. D1 is also verified by unit
  tests. **Accounting scope (post-M4-review clarification):** the correction
  can only cancel the D1 region's own contribution — it subtracts the exact
  number of UDPv6-ss finding lines W2 actually removed from that side's
  output (each removed line was counted in the raw ss counter when printed),
  the **ref side is never adjusted** (B2 makes such lines structurally
  impossible for the reference), the netstat summary is never touched, and
  any unrelated counter difference — including one merely offset by a W2
  removal — still fails the diff.
- The release binary is resolved via `CARGO_TARGET_DIR` when set (the
  validation image sets it), else the in-repo `target/`.
- Up to 3 attempts (snapshot-race tolerance); failure artifacts
  are copied to `regression-failures/`. Setting `REGRESSION_EVIDENCE_DIR`
  additionally preserves, per attempt, the raw stdout/stderr, the
  normalized copies, the diff, and both exit codes.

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
git clone <private-reference-repo-url> /tmp/unhide-tcp-ref  # the C reference is a private repository
UNHIDE_TCP_REF_SRC=/tmp/unhide-tcp-ref scripts/regression-test.sh          # non-root
sudo env UNHIDE_TCP_REF_SRC=/tmp/unhide-tcp-ref PATH="$PATH" scripts/regression-test.sh  # strict
# optional: preserve raw artifacts + exit codes per attempt
REGRESSION_EVIDENCE_DIR=/tmp/m4-evidence UNHIDE_TCP_REF_SRC=/tmp/unhide-tcp-ref scripts/regression-test.sh
```

The reference checkout stays outside this repository; the harness compiles
it into a temporary directory and deletes nothing of yours.

## 4. Validation status (honest)

**M2 status: CLOSED** (closeout review approved, 2026-12-07). Precise
language: *the M2 implementation requirements are satisfied under the tested
conditions below; C-reference behavioural parity and the native Linux /
cross-distribution matrix remain pending (M4/M5).*

**M3 status: CLOSED** (2026-12-07). M3 = the project brief's Phase 6 (output and
usability), formally adopted as a verification-focused milestone by user
decision (the original M3 spec was unrecoverable; this is a new scope
decision, not a reconstruction). All acceptance criteria verified against
the M2-CLOSED baseline: reference output contract,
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
| Regression harness vs C reference | **Executed (M4, 2026-12-07)** — root strict mode and non-root mode (standard `ip_unprivileged_port_start=1024`, uid 65534), both **PARITY OK on attempt 1**: stdout byte-identical after whitelists, exit codes 0/0, findings reference=16 / rust raw=17 (the +1 is the D1 UDPv6-ss region, proven in raw artifacts). The W3-whitelisted EACCES region was verified byte-identical pre-whitelist (3,069 lines/side). Artifacts: retained in a private development archive (not published) |
| R13 scanner-level behavioural evidence | **Verified at runtime (M4):** an LD_PRELOAD listen-counter shim recorded exactly **327,675 `listen()` calls, all backlog=1, for BOTH the reference and the Rust binary** (= 5 TCP-probe passes × 65,535 free ports, quiet environment). `strace` is unusable under Rosetta (translated syscalls appear as opaque `syscall_0xNNN`; filters captured 0) — the structural source-pin test remains a code-level guard, distinct from this runtime evidence. **Clarification (post-M4 review):** the shim runs were **fixture-free** (the harness had exited and its cleanup trap killed the fixtures; the container's listener tables were confirmed empty). Reconciliation: 327,675 = 5 TCP-probe passes × 65,535 **successful binds** — exactly one `listen()` per successful bind, zero per failed bind; the exact count also proves no dead-branch double-`listen` fired. Identical counts on both sides ⇒ a stable environment across the two runs; the shim counted the main process only (popen children never call `listen()`) |
| Behavioural parity claim | **Made within the M4+M5-verified scope:** supplementary emulated x86_64 (M4) and **native arm64** (M5: Ubuntu 24.04, Debian 13, Fedora 45 containers on an Apple-virtualization VM without syscall translation; root+non-root on Ubuntu; gawk/mawk/busybox awk), fixture-driven, documented whitelists W1–W3. Explicit platform matrix and limitations: **`docs/VALIDATION_MATRIX.md`** |

**M4 status: CLOSED** (2026-12-07, approved within the documented regression
scope; artifacts retained in a private development archive).

**M5 (native & cross-distribution validation, 2026-12-07):** executed on
**native arm64** (Colima `vz` VM — Apple hardware virtualization, no syscall
translation): Ubuntu 24.04 / Debian 13 / Fedora 45 containers — gates green
on all three (79 passed each; `missing_shell` asserted natively), root
regressions **PARITY OK** on all three (findings 16/17). Ubuntu additionally
verified: full root+non-root regression, awk comparison (gawk 5.2.1 /
5.4.1 / mawk 1.3.4 / busybox 1.36.1 — all PARITY OK), native strace R13
confirmation (327,675 `listen()` calls, both binaries), and the W1
exhaustion exercise (deliberately not whitelisted). Arch Linux untested (no
arm64 image published). gcc ≥ 14 hard-errors on the reference's B5
void-with-return quirk; handled via an operator-supplied compiler flag
without modifying the reference. **Explicit supported-platform matrix and
scoped conclusion: `docs/VALIDATION_MATRIX.md`;** no "complete parity"
claim is made. **M5 status: CLOSED** (2026-12-07 — approved within the
documented validation scope; qualified per-platform assertion coverage in
the matrix §3).

## 5. Known flakiness sources

- The snapshot race: sockets opening/closing between a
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
- `strace`-based syscall tracing is **unusable under Rosetta/QEMU
  emulation** (translated syscalls appear as opaque `syscall_0xNNN` and
  syscall filters silently capture nothing). The M4 R13 evidence therefore
  used a one-off `LD_PRELOAD` interposer (userspace interposition works
  under translation); this is an experiment technique, not a test-suite
  dependency.
- Full-scan tests take ~7–9 s each on modest hardware (8 × 65535 probe
  iterations plus pipeline executions).
