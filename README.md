# unhide-tcp (Rust)

Linux-only rootkit detector: finds TCP/UDP ports that are in use but hidden
from the `netstat` and `ss` tools — the classic signature of a socket-hiding
rootkit (e.g. LKM rootkits that hook the tools' data sources but not the
kernel socket layer).

The tool's behaviour and stdout are defined by compatibility with its C
reference — the `unhide-tcp` hidden-port detector of the [UnHide
forensic toolkit](https://www.unhide-forensics.info) (GPL-3.0-or-later);
"the reference" below means that C implementation. It is never bundled
or redistributed (see `NOTICE`).

## How detection works

For each port `1..=65535` and each selected phase (`netstat`/`ss` ×
address family × TCP/UDP, in a fixed order), the tool:

1. snapshots the reference tool's output into a port baseline (the same
   `netstat`/`ss` + `awk` pipelines the reference runs), then
2. creates a probe socket and `bind()`s it to the wildcard address,
3. reports a port as **hidden** when the bind fails with `EADDRINUSE` (the
   port is in use), a confirmatory second bind also fails with `EADDRINUSE`,
   and the port is absent from the baseline.

```mermaid
flowchart TD
    S["Snapshot the baseline for the current phase — the ports the tool<br/>reports, via the reference's netstat/ss + awk pipelines.<br/>Eight phases, fixed order: (netstat or ss) × (IPv4 or IPv6) × (TCP or UDP)"]
    S --> P["For every port 1–65535: create a probe socket<br/>and bind() it to the wildcard address"]
    P --> B{"bind() result?"}
    B -- "succeeds — port free" --> F["TCP probes: listen(fd, 1), then close<br/>(transient LISTEN state — reference fidelity)"]
    B -- "EADDRINUSE — port in use" --> L{"port listed in baseline?"}
    B -- "other errno (e.g. EACCES binding<br/>ports below 1024 when unprivileged)" --> E["UDP: print errno diagnostic<br/>TCP: skip silently"]
    L -- yes --> V["normal, visible socket"]
    L -- no --> R{"confirmatory rebind on<br/>the same descriptor?"}
    R -- "EADDRINUSE again" --> H["REPORT hidden port: in use per the kernel,<br/>absent from the tool's output — rootkit signature"]
    R -- "succeeds / other errno" --> N["no report (port released between binds,<br/>or transient error)"]
    F --> M{"more work?"}
    V --> M
    E --> M
    H --> M
    N --> M
    M -- "next port" --> P
    M -- "phase done, more phases" --> S
    M -- "all eight phases done" --> O["per-tool summaries (when count > 0),<br/>final verdict line, exit status always 0"]
```

The diagram shows `-4 -6` (both families); the default skips IPv6 phases.

Full algorithm details, including the preserved false positives and the
deviation log: `docs/DETECTION_METHODS.md`.

## Features

- TCP and UDP, IPv4 and IPv6, both tools (`netstat` and `ss`), all eight
  reference phases in exact reference order with `-4 -6` (IPv4 by default).
- Byte-exact stdout compatibility with the reference within the documented
  deviation regions (whitelists W1–W3; see `docs/VALIDATION_MATRIX.md`),
  including its diagnostics and verdicts; exit status 0 for normal
  completion (as the reference does).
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
./target/release/unhide-tcp -h       # usage; no scan
sudo ./target/release/unhide-tcp    # IPv4 only (default)
sudo ./target/release/unhide-tcp -4 # IPv4 only
sudo ./target/release/unhide-tcp -6 # IPv6 only
sudo ./target/release/unhide-tcp -4 -6 # both families; all eight phases
sudo ./target/release/unhide-tcp --netstat-only # netstat phases only
sudo ./target/release/unhide-tcp --ss-only      # ss phases only
```

`-h` and `--help` print usage and exit without scanning. Family flags are
additive and may appear in either order: `-6 -4` also scans both families.
Neither flag means `-4`, not both. `--netstat-only` and `--ss-only`
restrict the scan to one tool's phases; with neither, both tools are
scanned, and supplying both is an error (status 2). Every selected tool ×
family pair contributes its TCP and UDP phases (`-4 -6` executes the
original eight-phase sequence). Unknown arguments exit with status 2
without scanning. This CLI extension
supersedes the earlier ignored-arguments behaviour (D5).

On an interactive terminal the output is coloured (findings and warnings
red, clean verdict green, diagnostics yellow; deviation D8). Piped or
redirected output is always plain and byte-identical to the reference;
`--no-colour` (alias `--no-color`) disables terminal colour.

Run as root for full coverage of the selected families; for unprivileged runs, probing of
ports below 1024 may fail (`bind()` returns `EACCES` where the kernel
enforces privileged-port binds), and a stderr warning notes the possibly
reduced coverage.

Exit status is 0 for normal scan completion, whether or not findings were
reported (parity with the reference, deviation B4).

## Example output

These are illustrative examples, not captured infection evidence. They
assume a root run with `-4 -6` on Linux with working `netstat`, `ss`, and `awk`, no
tool errors, and a stable socket population during the scan. The examples
are shown plain, as piped output is; interactive terminals add colour (D8).

### Expected clean-system output — no discrepancies found

Ordinary listening services can be present: if the tools list their
ports correctly, they produce no hidden-port warnings.

```text
==== Scanning Hidden TCP/UDP Network Socket(s) ====

Scanning for TCPv4 connections not found in netstat...

Scanning for UDPv4 connections not found in netstat...

Scanning for TCPv6 connections not found in netstat...

Scanning for UDPv6 connections not found in netstat...

Scanning for TCPv4 connections not found in ss...

Scanning for UDPv4 connections not found in ss...

Scanning for TCPv6 connections not found in ss...

Scanning for UDPv6 connections not found in ss...

Possible rootkits are currently not hiding any tcp/udp network ports.

==== Hidden TCP/UDP Network Socket(s) Scan Finished ====
```

A scan with no findings does **not** prove the system is free of rootkits.

### Possible infected-system output — hidden TCP port 6767

This example assumes a single **IPv4-only TCP listener on port 6767**
that remains in use but is absent from both tools' baselines, with no
other discrepancies. The same port is reported once per tool; that does
not mean two different sockets were found. The wording `1 ports` below
is intentionally preserved from the reference.

```text
==== Scanning Hidden TCP/UDP Network Socket(s) ====

Scanning for TCPv4 connections not found in netstat...
[*] WARNING: Found hidden source TCPv4 port that did not appear in netstat command: 6767

Scanning for UDPv4 connections not found in netstat...

Scanning for TCPv6 connections not found in netstat...

Scanning for UDPv6 connections not found in netstat...

[*] WARNING: 1 ports are found hidden in netstat output

Scanning for TCPv4 connections not found in ss...
[*] WARNING: Found hidden source TCPv4 port that did not appear in ss command: 6767

Scanning for UDPv4 connections not found in ss...

Scanning for TCPv6 connections not found in ss...

Scanning for UDPv6 connections not found in ss...

[*] WARNING: 1 ports are found hidden in ss output

[*] WARNING: There may be a rootkit currently hiding the above tcp/udp network ports.

==== Hidden TCP/UDP Network Socket(s) Scan Finished ====
```

These warnings indicate a discrepancy requiring investigation, **not a
confirmed infection**. Missing tools, socket churn, and the documented
dual-stack false positive can also cause findings. Both examples exit
with status **0** on normal completion; findings do not change the exit
status.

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
- **IPv6 baseline-parsing false positives** (inherited from the reference):
  the `netstat`/`ss` pipelines split output on spaces and colons, then
  assume a fixed field contains the local port. Compressed IPv6 addresses,
  interface-scoped addresses such as `[fd00::1]%tailscale0:8443`, and
  `ss` wildcard entries such as `*:3389` can put the port in a different
  field. A listener clearly visible in `sudo ss -lntup` can therefore be
  omitted from the extracted baseline and incorrectly reported as hidden.
  This has been observed with ordinary `xrdp` and `tailscaled` listeners;
  it is not, by itself, evidence of infection. The parser is preserved for
  reference compatibility and has not been corrected. Check the full
  socket listing and the baseline pipelines before interpreting a finding.
- **Snapshot race**: baselines are taken once per phase, before the
  65535-port scan; sockets opened/closed during the scan can cause transient
  false positives. The confirmatory rebind and the priority bump mitigate
  but do not eliminate this (same as the reference).
- **Reference defect B1 preserved**: the netstat-IPv6 UDP phase runs the TCP
  probe under the UDP label (as the C original does), so hidden UDPv6 ports
  are not detected in that phase. TCP false positives from the IPv6 parser
  can also be repeated as UDPv6 warnings; these are not independent UDP
  findings. The ss-IPv6 UDP phase uses the correct UDP probe, but remains
  subject to the baseline-parsing limitation above.
- **Missing tools produce false alarms**: absent `netstat`/`ss` yields an
  empty baseline and every in-use port is reported (reference behaviour).
- The UDPv6 phase difference noted in deviation D1 means this build can
  report hidden UDPv6 sockets that the C reference effectively cannot.
- **Not a guarantee**: this is a forensic aid. A clean result does not
  prove the absence of rootkits or hiding techniques, and a finding
  indicates a discrepancy consistent with socket hiding — not proof of
  any specific rootkit.

## Changes from the original implementation

This project reimplements the C reference described above in Rust. The
authoritative deviation log is [`docs/DETECTION_METHODS.md`](docs/DETECTION_METHODS.md)
§6; formal change notices are in [`NOTICE`](NOTICE). In brief, relative
to the original C implementation:

- **Descriptor-leak fix (D2)** — the C original leaks a file descriptor
  on each TCP failure path; unprivileged runs can exhaust the descriptor
  table and degrade into "can't create socket" storms. This build owns
  descriptors with RAII and leaks none. Detection results are unchanged;
  only the degraded mode differs.
- **Uninitialised-address fix (D1)** — the C original's confirmatory
  rebind for dual-stack UDPv6 sockets uses an uninitialised address
  (reference defect B2: the rebind fails `EINVAL`), so it cannot confirm
  those findings. This build initialises the address, so hidden UDPv6
  sockets can be reported in the `ss`-IPv6 UDP phase.
- **No undefined behaviour on oversized baselines (reference defect B6)**
  — the C original stores baselines in fixed 65,535-entry arrays with
  unchecked indices; this build uses growable lists. No behavioural
  difference for any realistic tool output.
- **Non-root privilege warning (D4)** — an additive warning on **stderr
  only** when not running as root; stdout is untouched.
- **Dead code not ported (reference defect B5)** — the reference's
  unreachable post-`listen()` errno branch and dead tool-selection flags
  are omitted; they cannot affect output.
- **Interactive colour (D8)** — ANSI colours appear only on an interactive
  terminal; piped stdout remains byte-exact (D3), so regression
  comparisons are unaffected. `--no-colour` disables it.

Everything else is preserved for compatibility: the eight-phase scan
order, the bind-probe differential, the `netstat`/`ss` + awk pipelines,
and the reference's stdout message formats (decision D3) — including its
quirks (unpluralised summaries, `detectsocket.c:` diagnostic prefixes).
The exit status remains 0 for normal scan completion (B4). Help,
family-selection, and tool-selection options now supersede the
ignored-arguments behaviour (D5); use `-4 -6` for the original scan scope. The reference's known defects and
false positives remain (see **Limitations**, including the preserved
UDPv6-netstat labelling defect B1). Output differences occur only in the
documented deviation regions (D1/D2; harness whitelists W1–W3 — see
`docs/VALIDATION_MATRIX.md`).

## Documentation

- `docs/ARCHITECTURE.md` — Rust module structure and data flow
- `docs/DETECTION_METHODS.md` — detection algorithms + deviation log
- `docs/TESTING.md` — testing methodology and validation status
- `docs/VALIDATION_MATRIX.md` — supported-platform matrix and scoped
  validation conclusion
- `scripts/regression-test.sh` — stdout-comparison harness against the C
  reference (reference source supplied externally; never bundled)

## License

GPL-3.0-or-later — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
Copyright (c) 2026 0xF41.

This project is a derivative work: a Rust reimplementation of the
`unhide-tcp` hidden-port detection behaviour from the UnHide forensic
toolkit (Copyright © 2010-2024 Yago Jesus & Patrick Gouin), developed
under a byte-for-byte stdout-parity mandate against a C reference that is
itself an adaptation of it. The C reference is not redistributed;
attribution and change notices are in `NOTICE`.
