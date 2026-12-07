# unhide-tcp (Rust)

Linux-only rootkit detector: finds TCP/UDP ports that are in use but hidden
from the `netstat` and `ss` tools — the classic signature of a socket-hiding
rootkit (e.g. LKM rootkits that hook the tools' data sources but not the
kernel socket layer).

This is a clean-room Rust reimplementation of the detection behaviour of the
C reference [`[redacted-private-reference]`]([redacted-private-reference-url]),
built from a documented behavioural analysis (`docs/REFERENCE_ANALYSIS.md`).
It shares no code with the reference; short output strings are reproduced
byte-for-byte for compatibility (approved decision D3).

## How detection works

For each port `1..=65535` and each of eight phases (`netstat`/`ss` ×
IPv4/IPv6 × TCP/UDP, in a fixed order), the tool:

1. snapshots the reference tool's output into a port baseline (the same
   `netstat`/`ss` + `awk` pipelines the reference runs), then
2. creates a probe socket and `bind()`s it to the wildcard address,
3. reports a port as **hidden** when the bind fails with `EADDRINUSE` (the
   port is in use), a confirmatory second bind also fails with `EADDRINUSE`,
   and the port is absent from the baseline.

Full algorithm details, including the preserved false positives and the
deviation log: `docs/DETECTION_METHODS.md`.

## Features

- TCP and UDP, IPv4 and IPv6, both tools (`netstat` and `ss`), all eight
  reference phases in exact reference order.
- Byte-exact stdout compatibility with the reference, including its
  diagnostics and verdicts; exit status 0 for normal completion (as the
  reference does).
- No file-descriptor leaks (the reference leaks on several TCP paths; fixed
  per approved deviation D2) and no undefined behaviour (the reference's
  uninitialised-address rebind bug is fixed per approved deviation D1).
- Additive non-root privilege warning on stderr (approved deviation D4) —
  stdout stays byte-identical to the reference.

## Linux requirements

- A modern Linux distribution (Ubuntu, Debian, Kali, Fedora, Arch …). The
  detection semantics (privileged-port `EACCES`, dual-stack `bind()`
  collisions, `EADDRINUSE` confirmation) are Linux kernel behaviour.
- `netstat` (net-tools package) and `ss` (iproute2 package) installed. If a
  tool is missing, its pipelines yield an empty baseline and every in-use
  port is reported as hidden — the reference exhibits the same behaviour.
- `awk` with POSIX regex field support (mawk/gawk/busybox awk all work).
- `/bin/sh` (the pipelines run through it, as `popen` does).

Validated natively (arm64, no syscall translation): Ubuntu 24.04, Debian 13,
Fedora 45 — see `docs/VALIDATION_MATRIX.md` for the full supported-platform
matrix, scoped validation conclusion and limitations.

## Build

Requires a stable Rust toolchain (1.85+, edition 2024):

```sh
cargo build --release
# binary: target/release/unhide-tcp
```

## Usage

```sh
sudo ./target/release/unhide-tcp
```

Command-line arguments are ignored (approved decision D5: the reference has
no CLI). Run as root for full coverage; for unprivileged runs, probing of
ports below 1024 may fail (`bind()` returns `EACCES` where the kernel
enforces privileged-port binds), and a stderr warning notes the possibly
reduced coverage.

Exit status is 0 for normal scan completion, whether or not findings were
reported (parity with the reference, deviation B4).

## Permissions

| Operation | Root | Non-root |
|---|---|---|
| Probe ports ≥ 1024 | ✓ | ✓ |
| Probe ports < 1024 | ✓ | ✗ — `bind()` fails `EACCES`; ports skipped silently (TCP) / with a diagnostic (UDP), as in the reference |
| Raise scheduling priority (race mitigation) | ✓ | ✗ — `EACCES` (verified), ignored (as in the reference); needs `CAP_SYS_NICE` to raise at all |

A stderr warning is emitted when running unprivileged (deviation D4); the
reference has no such warning.

## Limitations

- **Dual-stack false positive** (preserved from the reference): with
  `net.ipv6.bindv6only=0`, an IPv6 listener with `IPV6_V6ONLY=0` also
  occupies the IPv4 port space but is not listed by `netstat -tan4`/`ss -tan4`
  — it is reported as a hidden TCPv4 port.
- **Snapshot race**: baselines are taken once per phase, before the
  65535-port scan; sockets opened/closed during the scan can cause transient
  false positives. The confirmatory rebind and the priority bump mitigate
  but do not eliminate this (same as the reference).
- **Reference defect B1 preserved**: the netstat-IPv6 UDP phase runs the TCP
  probe under the UDP label (as the C original does), so hidden UDPv6 ports
  are not detected in that phase; the ss-IPv6 phase is correct.
- **Missing tools produce false alarms**: absent `netstat`/`ss` yields an
  empty baseline and every in-use port is reported (reference behaviour).
- The UDPv6 phase difference noted in deviation D1 means this build can
  report hidden UDPv6 sockets that the C reference effectively cannot.

## Documentation

- `docs/REFERENCE_ANALYSIS.md` — behavioural analysis of the C reference
- `docs/ARCHITECTURE.md` — Rust module structure and data flow
- `docs/DETECTION_METHODS.md` — detection algorithms + deviation log
- `docs/TESTING.md` — testing methodology and validation status
- `docs/VALIDATION_MATRIX.md` — supported-platform matrix and scoped
  validation conclusion
- `scripts/regression-test.sh` — stdout-comparison harness against the C
  reference (reference source supplied externally; never bundled)

## License

Not yet decided. The upstream C reference carries no licence, and this
crate is a clean-room reimplementation from behavioural analysis — decide
the project licence before any distribution (see
`docs/REFERENCE_ANALYSIS.md`, risk R1).
