# ARCHITECTURE

Rust module structure and data flow of the `unhide-tcp` reimplementation.
The binary parses `-h`/`--help`, `-4`, `-6`, `--ss-only`, `--netstat-only`,
and `--no-colour` in `main.rs` and calls `scanner::run_with_scope` with a
`ScanScope` (IPv4 by default; both tools unless restricted). The full scan
described below is selected with `-4 -6`; the library's `scanner::run()`
retains that scope. `run_with_scope` colourises emitted messages (D8) only
when the target stream is an interactive terminal.
The behavioural authority is the C reference implementation (its behavioural
analysis is maintained privately, not published); this document maps the Rust
side onto it.

## Module map

```text
src/
├── main.rs                  binary entry: run the scan; exit 0 (B4)
├── lib.rs                   module declarations; crate-level docs
├── compat.rs                glibc/C-semantics helpers: c_atoi, setpriority
│                            bump, euid check
├── error.rs                 Error enum + Result alias (pipeline spawn only)
├── output.rs                byte-exact message formatters (pure functions)
├── state.rs                 ScanState: tool, four baselines, counters, alert
├── scanner/
│   ├── mod.rs               Proto/Family/Tool vocabulary; run() orchestration
│   ├── command_ports.rs     the eight pipelines + snapshot parsing
│   ├── comparison.rs        PortList (baseline membership = checkoneport)
│   └── probe.rs             TCP/UDP bind-probe state machines
└── socket.rs                SocketFd (RAII) + socket/bind/listen/setsockopt wrappers
```

The reference is a single 467-line C file with file-scope globals; the Rust
crate splits it by responsibility while keeping a 1:1 function mapping.
No module exists merely to match a template:
every module owns one concern the reference separates (vocabulary, baselines,
probing, formatting, state, syscalls).

## Data flow

```text
main
 └─ scanner::run()
     ├─ compat::reduce_scan_priority_best_effort()      setpriority(-20)
     ├─ [non-root] output::non_root_warning() → stderr   (D4)
     ├─ output::banner_open()
     │
     ├─ ×4 phases groups (netstat v4/v6, ss v4/v6):
     │   ├─ switch_cmd(state, tool, family)
     │   │   ├─ state.reset_for_tool(tool)               clear all baselines
     │   │   └─ command_ports::snapshot(tool, family, proto) ×2 (TCP, UDP)
     │   │       └─ /bin/sh -c "<pipeline>" → lines → compat::c_atoi
     │   │          → PortList (stdout captured; stderr inherited;
     │   │          exit status ignored; spawn error → pipeline_error())
     │   └─ run_phase ×2 (TCP then UDP; netstat-v6-UDP runs the TCP
     │       probe under the UDP label — reference defect B1):
     │           ├─ output::phase_header()
     │           └─ probe::probe_tcp / probe_udp
     │               per port 1..=65535:
     │               socket → [V6ONLY] → bind_wildcard
      │                 ├─ Bound            → socket::listen(&fd, 1) (R13; transient
      │                 │                      LISTEN state, result ignored) → next port
      │                 │                      (fd closed on drop)
     │                 ├─ InUse + listed   → next port
     │                 ├─ InUse + unlisted → rebind:
     │                 │    ├─ InUse       → finding + state.record_finding()
     │                 │    └─ other       → (IPv6 TCP: diagnostic)
     │                 └─ Failed(errno)    → UDP: diagnostic; TCP: silent
     ├─ tool summaries (count > 0)
     ├─ verdict (alerted → rootkit warning, else clean message)
     └─ output::banner_close()
```

`run()` writes through injectable emitters (`run_with`), so tests capture
the exact stdout/stderr sequences without touching the real streams. Write
errors are ignored, as the reference's `printf` ignores them.

## Design decisions

### libc over nix for the syscall layer

The reference branches on raw `errno` integers (its UDP diagnostic prints
`errno = %d`), rebinds the same descriptor, passes protocol `0` for IPv6 TCP
and UDP, and deliberately sets no `SO_REUSEADDR`. Thin `libc` wrappers map
1:1 onto those semantics and expose errno integers directly; the project
brief endorses libc "when direct system calls are necessary". The unsafe surface
is five functions in `socket.rs`, each with a safety comment.

### RAII descriptor ownership (deviation D2)

`SocketFd` owns one descriptor and closes it on drop. The reference leaks
descriptors on three TCP paths (rebind success, rebind other-errno,
first-bind other-errno); unprivileged runs exhaust the descriptor table and
degrade into "can't create socket" storms. Detection results are unchanged
by the fix — only the degraded mode differs.

### `listen()` restoration on free TCP ports (R13)

After a successful TCP bind, `probe_tcp_port` calls `socket::listen(&fd, 1)`
for both families, mirroring the reference (`detectsocket.c:241`/`:292`).
The call is not inert (verified experimentally): the descriptor transiently appears as
`st=0A` (LISTEN) in `/proc/net/tcp` until it closes on drop. Detection
results and stdout are unchanged; the result is ignored, as in the reference.
The dead `errno == EADDRINUSE` branch after `listen()` is not ported (B5).
Covered by the Linux test `listen_puts_a_bound_socket_in_listen_state`
(helper-level `st=0A` observation); the source-level pin
`r13_listen_call_site_is_pinned_in_tcp_probe` is a *structural* call-site
guard, not scanner-level behavioural verification (deferred to M4).

### `i32` baseline values, `u16` probe ports

Baselines store `c_atoi` results (`i32`): awk's numeric guard can pass
address fragments through, and C stores them unaltered. Equality against
probe ports (`u16`, `1..=65535`) makes such values inert — identical to the
C original. No information is discarded during normalisation.

### Same pipelines, not re-implemented parsing

The eight `netstat`/`ss` + `awk` command strings are reproduced
byte-for-byte and run through `/bin/sh -c`, exactly as `popen` would. The
awk field-extraction quirks that are part of the reference's visible-port
set are therefore preserved by running the same tools, not by
re-implementing their semantics in Rust.

### State instead of globals

`ScanState` replaces the reference's globals (`checker`, four arrays,
`alert`, two counters). Single-threaded, like the reference. The dead
`use_ss`/`use_netstat` flags are not represented (B5); the `Tool` enum makes
the invalid-tool state unrepresentable.

### Error surface

The reference treats almost everything as recoverable: per-port problems
are printed and skipped; an unreadable pipeline yields a truncated baseline
(`fgets` returns NULL on EOF and error alike). Only pipeline-startup failure
crosses a module boundary as a typed `Error`; per-port diagnostics live in
`output.rs` formatters, matching the reference's print-and-continue design.

## C-to-Rust function map

| Reference | Rust |
|---|---|
| `main` | `main.rs` |
| `detectsocket` | `scanner::run` / `scanner::run_with` |
| `switch_cmd` | `scanner::switch_cmd` + `state::ScanState::reset_for_tool` |
| `setcomparisonarray` | `scanner::command_ports::{snapshot, run_pipeline_with}` |
| `checkoneport` | `scanner::comparison::PortList::contains` |
| `print_port` | `output::hidden_finding` + `state::ScanState::record_finding` |
| `print_hidden_TCP_ports_1_by_1` | `scanner::probe::probe_tcp` / `probe_tcp_port` |
| `print_hidden_UDP_ports_1_by_1` | `scanner::probe::probe_udp` / `probe_udp_port` |
| `enum Proto` / `enum L3_Proto` / `checker` | `scanner::{Proto, Family, Tool}` |
| globals | `state::ScanState` |
| `socket`/`bind`/`listen`/`setsockopt`/`close` | `socket::{create_socket, bind_wildcard, listen, set_ipv6_v6only, SocketFd}` |
| `listen(socket_desc, 1)` after a successful TCP bind | `socket::listen`, called from `probe_tcp_port`'s `Bound` path (R13) |
| `atoi` | `compat::c_atoi` |
| `setpriority` | `compat::reduce_scan_priority_best_effort` |
