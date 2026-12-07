# DETECTION_METHODS

Detection algorithms of the reimplementation, and the complete log of
deviations from the C reference (private upstream; commit identification
withheld). Line numbers refer to the reference's `detectsocket.c` at the
analysed commit; the behavioural analysis is maintained in a private
development archive (not published).

## 1. Detection principle

A rootkit that hides sockets typically hooks the data sources `netstat` and
`ss` read (e.g. `/proc/net/tcp` iteration inside the tools, or their netlink
consumers) but cannot hide a port from the kernel's `bind()` conflict
checks. The tool exploits that asymmetry:

- **Observation A**: attempt to `bind()` a probe socket to the wildcard
  address of each port `1..=65535`. `EADDRINUSE` means *some* socket holds
  the port, whatever the tools say.
- **Observation B**: parse the ports the tools list (via the reference's
  exact `netstat`/`ss` + `awk` pipelines).
- **Finding**: A says in-use, B says not-listed → the port is hidden.

The differential is per (tool, family) snapshot: `netstat` and `ss` are
compared separately, so a port hidden from only one tool is still caught by
the other.

## 2. Phase sequence (exact reference order)

| # | Snapshot | Phase header | Probe function | Label |
|---|---|---|---|---|
| 1 | netstat IPv4 | TCPv4 | `probe_tcp` | Tcp |
| 2 | netstat IPv4 | UDPv4 | `probe_udp` | Udp |
| 3 | netstat IPv6 | TCPv6 | `probe_tcp` | Tcp |
| 4 | netstat IPv6 | UDPv6 | **`probe_tcp`** (defect B1) | **Udp** |
| 5 | ss IPv4 | TCPv4 | `probe_tcp` | Tcp |
| 6 | ss IPv4 | UDPv4 | `probe_udp` | Udp |
| 7 | ss IPv6 | TCPv6 | `probe_tcp` | Tcp |
| 8 | ss IPv6 | UDPv6 | `probe_udp` | Udp |

Each snapshot clears all four baselines, then fills the selected family's
TCP and UDP lists. Per-tool summaries print after each tool's four phases
(only when the count > 0); the final verdict is the rootkit warning when
any finding was reported, else the clean message. Exit status is always 0
(B4).

## 3. TCP probe state machine (per port)

Reference: `print_hidden_TCP_ports_1_by_1` (lines 213–329).

1. `socket(AF_INET|AF_INET6, SOCK_STREAM, IPPROTO_TCP|0)` — failure prints
   `detectsocket.c: can't create socket while checking port N/{tcp|udp}`
   (no errno) and moves on.
2. IPv6 only: `IPV6_V6ONLY=1` before binding (result ignored) — keeps v6
   probes out of the v4 port space.
3. `bind()` to `INADDR_ANY`/`in6addr_any`, no `SO_REUSEADDR`:
   - **success** → port free. The reference then calls `listen(socket_desc,
     1)` and tests `errno == EADDRINUSE` — that test is unreachable (a
     successful bind leaves `errno` at the 0 set beforehand, B5). The
     `listen()` **call is restored** in this build (R13): it is not inert —
     it transiently puts the socket in LISTEN state (`st=0A` in
     `/proc/net/tcp`). Its result is ignored, as in the reference; detection
     and stdout are unchanged. See the B5/R13 entry in §6.
   - **`EADDRINUSE`** → port in use. If the baseline lists it: normal, move
     on. If not: **confirmatory rebind on the same descriptor**; a second
     `EADDRINUSE` reports the finding. A rebind that succeeds (port released
     between binds — race) or fails with another errno reports nothing.
   - **other errno** (notably `EACCES` for ports < 1024 when unprivileged)
     → silent skip. The reference is silent here too.
4. IPv6-only quirk preserved: a confirmatory rebind failing with an errno
   other than `EADDRINUSE` prints
   `detectsocket.c: can't bind to socket while checking port N` (no errno,
   line 315); the IPv4 path prints nothing in that position.

The comparison list is always the **TCP** list for this function, whatever
protocol label it runs under (the reference hardcodes `TCP` inside its
`checkoneport` calls) — this is what makes defect B1 reproducible.

## 4. UDP probe state machine (per port)

Reference: `print_hidden_UDP_ports_1_by_1` (lines 131–210).

Same skeleton with `SOCK_DGRAM`, no `listen()` anywhere, and two
differences:

- **other errno on first bind** → prints
  `detectsocket.c: can't bind to socket while checking port N. errno = E`
  (IPv4, period) or `..., errno = E` (IPv6, comma — line 199 quirk,
  preserved), then moves on.
- The UDP probe leaks no descriptors in the reference (all paths close);
  the Rust version closes on every path via RAII regardless (D2).

UDP connectionless semantics are preserved as-is: absence of a response is
never interpreted — detection rests solely on `bind()` conflicts, exactly as
in the reference. No new heuristics were introduced.

## 5. Baseline snapshots

The eight pipelines are byte-identical to the reference (lines 347–354) and
run through `/bin/sh -c` like `popen`:

```text
netstat -tanp4 | awk -F' +|:' '{ if ($5 == ($5+0)) print $5 }'   (and 7 variants)
```

Faithfulness properties:

- Child stderr is inherited (tool errors reach the terminal, never the
  baseline); child exit status is ignored (`pclose`'s result is discarded by
  the reference): a missing tool yields an empty baseline and the scan
  continues — including the resulting false-alarm storm.
- Each line is parsed with `compat::c_atoi`, a verified-exact reimplementation
  of glibc `atoi` (`(int)strtol(s, NULL, 10)`: C-locale whitespace skipping,
  sign, digit-run, `ERANGE` saturation, 32-bit truncation). Cross-checked
  against the host libc on 39 edge cases.
- The reference reads at most 29 characters per `fgets`; whole lines are
  parsed here instead (B6 note — realistic tool output cannot produce
  longer lines: fields are ports or short address fragments).

## 6. Deviation log

Approved deviations (decisions D1–D5 and D8, user-approved) and reference
defects (B1–B6). Nothing else deviates. For completeness, two further
recorded items are *not* approved deviations: (a) the whole-line-vs-29-
character-`fgets` parsing-mechanics difference is disclosed in §5 and argued
equivalent for realistic tool output under B6; (b) stdout buffering/
interleaving under redirection (Rust line-buffered vs C stdio block-buffered;
stdout *content* stays byte-identical) is open decision **D6** in the
private decision log — the regression harness neutralises it by
comparing separated stdout/stderr streams, never merged ones. Open decision
**D7** (empty-baseline warning) is not implemented (default off for strict
parity).

### D1 — UDPv6 confirmatory rebind fixed (defect B2 repaired)

**Reference**: the UDPv6 confirmatory rebind (line 187) passes an
*uninitialised* `struct sockaddr_in` — undefined behaviour; on Linux the
rebind fails `EINVAL`, so hidden UDPv6 sockets are effectively never
reported through that path. **This build**: the rebind always uses the
correct family address, restoring the intended detection. **Impact**: this
build can report hidden UDPv6 sockets (ss-IPv6 phase) that the reference
cannot. UB cannot be reproduced in safe Rust; the fix was user-approved.
The regression harness whitelists this output region (W2).

### D2 — No descriptor leaks

**Reference**: leaks the probe descriptor on three TCP paths (rebind
success — lines 264–272/310–318; rebind other-errno; first-bind other-errno
— the `EACCES` path for ports < 1024 when unprivileged). Unprivileged runs
exhaust the descriptor table (~1023 leaks) and degrade into
"can't create socket" storms for the remainder of the scan. **This build**:
`SocketFd` closes on every path. **Impact**: detection results are
identical; only the reference's degraded mode differs. The regression
harness whitelists the storm region (W1) and raises the descriptor limit in
non-root mode.

### D3 — Diagnostic prefixes preserved

**Decision**: keep the literal `detectsocket.c:` prefixes in diagnostics
verbatim, for byte-comparable regression output, even though this is a Rust
binary. Cosmetic only.

### D4 — Non-root privilege warning (additive, stderr)

**Reference**: degrades silently when unprivileged. **This build**: one
warning on **stderr** at startup; stdout is untouched. Wording (revised at
M2 closeout, user-approved):
`[*] WARNING: not running as root; ports below 1024 may not be probeable (bind
may return EACCES), possibly reducing scan coverage.`

> **Wording history:** the original M2 text claimed blanket "ports below 1024
> cannot be probed (bind returns EACCES)", which is inexact when the kernel
> permits unprivileged low-port binds (`net.ipv4.ip_unprivileged_port_start`
> < 1024 — common in containers; the validation container sets 0) or the
> process holds `CAP_NET_BIND_SERVICE`. Flagged at the M2 closeout review and
> reworded with user approval. The revised text keeps the "not running as
> root" phrase asserted by `cli_parity.rs` and the regression harness, so no
> test changes were required.

### D5 — CLI extension and IPv4-only default (supersedes ignored arguments)

**Reference**: no CLI; `main` ignores `argc`/`argv` (dead `argp.h`/
`getopt.h` includes), and scans both families with both tools. **Earlier
builds** ignored arguments for parity. **This build**, by explicit user
request, supports `-h`/`--help` (usage only, exit 0), `-4` (IPv4), `-6`
(IPv6), `--ss-only` / `--netstat-only` (tool restriction), and
`--no-colour` (alias `--no-color`; see D8). Family flags combine in
either order; duplicates are harmless; no family flag defaults to IPv4.
Tool flags: neither selects both tools; each restricts the scan to one
tool's phases, and supplying both is a usage error (exit 2), as unknown
arguments are.

Every selected tool × family pair contributes its TCP and UDP phases in
the original order; unselected dimensions are neither snapshotted nor
probed, so a restricted scan provides no coverage for what it skips. The
full `-4 -6` scan retains the original eight-phase order, probe semantics,
and output formats, including B1. Normal scan completion still exits 0
(B4). The regression harness explicitly passes `-4 -6` (the full
reference scope); earlier M4/M5 evidence predates this CLI extension and
is not validation of the new CLI. Regression coverage:
`tests/cli_parity.rs` checks the default scan, every flag combination
that restricts families or tools (exact selected-phase order asserted per
run), escape-free piped stdout, help without scanning, and argument
errors without scanning.

### D8 — Terminal colour (user-requested)

**Reference**: plain stdout and stderr in every context. **This build**:
when the target stream is an interactive terminal and `--no-colour` was
not given, emitted messages are wrapped in ANSI SGR escapes — banners
bold, phase headers cyan, findings and the rootkit verdict bold red, tool
summaries red, the clean verdict green, and `detectsocket.c:` diagnostics
plus the D4 warning yellow. The colour layer is a pure classifier over
the fixed, golden-tested message set (`output::colourise`); unrecognised
text is emitted plain, and the reset is placed before a trailing newline
so colour never bleeds. Piped, redirected, or harness-captured output
contains no escape bytes, so D3 byte-exactness and all regression
evidence are unaffected; `cli_parity.rs` asserts escape-free piped stdout
for every flag combination. Colour is never forced onto a non-terminal.

### B1 — Reproduced reference defect: netstat-IPv6 UDP phase runs the TCP probe

**Reference** (line 419): that phase calls `print_hidden_TCP_ports_1_by_1`
with `proto=UDP` — SOCK_STREAM sockets, TCPv6 comparison list, UDPv6
output labels. Hidden UDPv6 ports are effectively undetectable in that
phase (D1 repairs the *ss* phase only). **This build**: reproduced exactly
(`run_phase(&mut state, probe::probe_tcp, Proto::Udp, Family::V6, …)`), so
regression output stays comparable. User-approved: documented as a known
reference defect, not silently corrected.

### B4 — Exit status always 0

**Reference**: `main` discards `detectsocket()`'s ret_code. **This build**:
same; `run()` returns the alert flag, `main` ignores it.

### B5 — Dead branches not ported; `listen()` call restored (R13)

The `listen()`+errno *test* after a successful bind is unreachable (verified:
`listen()` leaves errno 0 and has no `EADDRINUSE` path), as are the
`switch_cmd` "command not found" branch (the `Tool` enum makes it
unrepresentable) and the dead `use_ss`/`use_netstat` flags. Those dead
*branches* and flags are not ported.

**The `listen()` *call* is restored, not omitted (approved decision R13).**
It is not observationally inert: verified experimentally, a bound+LISTEN
socket appears transiently as `st=0A` in `/proc/net/tcp` while a bind-only
socket does not. This build calls `listen(socket_desc, 1)` on the TCP
free-port path for both families (`probe.rs` → `socket::listen`, backlog 1,
result ignored exactly as the reference ignores it), preserving that transient
LISTEN footprint at one extra syscall per free TCP port. The eight-phase
order, detection results and stdout are unchanged — `listen()` neither prints
nor affects the bind-probe differential. Covered by the Linux integration
test `socket::tests::listen_puts_a_bound_socket_in_listen_state`, which
observes the `st=0A` transition in `/proc/net/tcp`. The
`r13_listen_call_site_is_pinned_in_tcp_probe` source-level test guards the
probe's call site *structurally* — it is not scanner-level behavioural
verification; behavioural evidence at the scanner level (the LISTEN window is
microseconds) is deferred to M4.

### B6 — Unbounded baselines

**Reference**: fixed `int[65535]` arrays with unchecked indices. Overflow
requires >65535 pipeline lines; if reached it is **undefined behaviour**
(reachable in principle), not a clean failure. **This build**:
growable `Vec`; removes the UB, with no behavioural difference for any
realistic input.

## 7. Preserved false positives and limitations

These are reference behaviours, deliberately **not** fixed:

1. **Dual-stack IPv4 findings**: with `net.ipv6.bindv6only=0`, a v6 listener
   with `V6ONLY=0` occupies the v4 port space but is not listed by
   `netstat -tan4`/`ss -tan4` → reported as hidden TCPv4. (README warning;
   covered by an integration test on Linux.)
2. **awk field drift / pollution**: the `$N == ($N+0)` guard rejects
   hex-like and symbolic fragments (verified: `ffff`, `db8`, `*`, `Address`
   are all rejected), so the earlier "arbitrary `ffff`
   coerces via 0" claim was wrong. Two real effects remain. (a) A
   numeric-looking address fragment can still pass the guard and `atoi` it to
   a coincidental value. (b) More importantly, IPv6 rendering shifts *which*
   column holds the port: `ss -tan6` prints the dual-stack wildcard as
   `*:PORT` (port in `$5`, not `$7`), and a complex address such as
   `2001:1e3::1:PORT` drifts the real port to `$8` while a fragment lands in
   `$7`. Together these can cause false *positives* (the real port is missed
   → reported hidden) **and** false *negatives* (a polluted/coincidental value
   suppresses a genuinely hidden port) — not false negatives alone. Preserved
   by running the same pipelines; parity holds even when the visible set
   shifts. Covered by the dual-stack integration tests.
3. **Snapshot race**: baselines precede the scan; socket churn during a
   phase can cause transient findings. Mitigations (confirmatory rebind,
   priority bump) match the reference; no concurrency was added.
4. **Missing-tool storm**: absent `netstat`/`ss` → empty baseline → every
   in-use port reported. The reference behaves identically; no availability
   check was added.

## 8. Verification status

**M2 status: CLOSED** (closeout review approved, 2026-12-07). Precise
language: *the M2 implementation requirements are satisfied under the tested
conditions below; C-reference behavioural parity and the native Linux /
cross-distribution matrix remain pending (M4/M5).*

**M3 status: CLOSED** (2026-12-07): Phase 6 (output and usability) adopted
as a verification-focused M3 by user decision. All acceptance criteria were
verified against the M2-CLOSED baseline with **zero code
changes** — output contract, message coverage, error reporting/D4, CLI
compatibility (D5/B4) and gates; evidence in `TESTING.md` §4 and the M3
closeout report. No detection, stdout, CLI or deviation changes.

Unit, integration and structural tests pass on the development host (macOS:
**72 asserted, 0 skipped**) and in the Linux validation container
(`scripts/validation/Dockerfile`, Ubuntu 24.04: **79 passed, 0 failed** = 73
asserted + 6 environment early-returns, including the R13 `listen` test, the
call-site pin, the dual-stack false positive and the fd-cleanup checks). A
non-root run under the **standard** `ip_unprivileged_port_start=1024`
additionally asserted the privileged-port EACCES paths and the `fd_cleanup`
leak check on the reference's leak path. Environment caveats:
`missing_shell_is_a_spawn_error` skips under x86_64 Rosetta/QEMU user-mode
emulation (passes on real kernels and macOS); `fd_cleanup` and the
`privileged_*` tests skip as root. **M4 regression (2026-12-07):** the harness was executed against the
pinned C reference (private upstream; commit and source-file
identification withheld, pin verified in-container) in root strict mode and non-root mode (standard
`ip_unprivileged_port_start=1024`); both reached **PARITY OK on attempt 1**
— stdout byte-identical after the documented whitelists, exit codes 0/0,
D4 stderr discipline verified, and the W3-whitelisted EACCES diagnostic
region confirmed byte-identical pre-whitelist (3,069 lines per side). The
only raw delta is the approved D1 region (rust +1 UDPv6-ss finding, port
20041), whitelisted by W2 with derived-counter accounting (the correction cancels
only the actual W2-removed UDPv6-ss finding lines — the ref side is never
adjusted and unrelated counter differences still fail); B1's
UDPv6-netstat findings are compared unwhitelisted and byte-identical. R13
is verified at runtime: both binaries recorded 327,675 `listen()` calls
(backlog 1) via an LD_PRELOAD counter in a **fixture-free** quiet
environment — exactly 5 TCP-probe passes × 65,535 successful binds, i.e.
one `listen()` per successful bind (strace unusable under Rosetta).
**Behavioural parity is
therefore claimed within the M4-verified scope
only** (single emulated environment, fixture-driven); the cross-distro /
native-hardware matrix (M5) remains pending, and no "complete parity"
claim is made. Full detail: `TESTING.md` §4; raw artifacts are retained
in a private development archive (not published).

**M5 (2026-12-07):** validation extended to **native arm64**
(Apple-virtualization VM, no syscall translation) — Ubuntu 24.04, Debian 13
and Fedora 45 containers: gates green on all three, root regressions
**PARITY OK** on all three (findings 16/17). Ubuntu additionally verified
the non-root regression (W3 region byte-identical pre-whitelist), three
awk implementations (gawk 5.2.1/5.4.1, mawk 1.3.4, busybox 1.36.1 — all
PARITY OK), native strace R13 confirmation (327,675 `listen()` calls for
both binaries), and the W1 exhaustion regime (reference degrades, Rust
completes; mismatch deliberately not whitelisted). gcc ≥ 14 hard-errors on
the reference's B5 void-with-return quirk; addressed via an operator-supplied
compiler flag (`UNHIDE_TCP_REF_CFLAGS`) without modifying the reference.
Explicit matrix: `docs/VALIDATION_MATRIX.md`. **M5 status: CLOSED**
(2026-12-07, approved within the documented scope).
