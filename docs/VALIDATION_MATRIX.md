# Validation Matrix (M5)

**Supported-platform matrix and scoped validation conclusion** for the
`unhide-tcp` Rust reimplementation. Milestone M5 (native Linux &
cross-distribution validation), executed 2026-12-07.

Evidence: `regression-evidence/m5-2026-12-07/` (native) and
`regression-evidence/m4-2026-12-07/` (emulated x86_64, supplementary).
Environment identities: `ENVIRONMENT.txt` in the M5 evidence directory.

## 1. Platform matrix

| Platform | Arch / translation | Kernel | rustc | netstat | ss | awk | Test gates | Regression (root) | Regression (non-root) |
|---|---|---|---|---|---|---|---|---|---|
| **Ubuntu 24.04.5 arm64** (primary) | native aarch64, **no translation** (Colima `vz` VM) | 6.8.0-117-generic | 1.85.1 | 2.10 | 6.1.0 | gawk 5.2.1 · mawk 1.3.4 · busybox 1.36.1 | 79 passed = 74 asserted + 5 root skips; +5 asserted non-root | **PARITY OK** (16/17) | **PARITY OK** (16/17) |
| **Debian 13 arm64** | native aarch64 | (shared VM kernel) | 1.85.1 | 2.10 | 6.15.0 | gawk 5.2.1 | 79 passed = 74 + 5 skips | **PARITY OK** (16/17) | not run (time-box; root+gates cover distro variance) |
| **Fedora 45 arm64** | native aarch64 | (shared VM kernel) | 1.85.1 | 2.0 (2016 git snapshot) | 7.0.0 | gawk 5.4.1 | 79 passed = 74 + 5 skips | **PARITY OK** (16/17) | not run (time-box) |
| **Arch Linux arm64** | — | — | — | — | — | — | **NOT TESTED** | **NOT TESTED** | **NOT TESTED** |
| macOS arm64 (dev host) | native (Linux-gated tests skip) | n/a | 1.99.1 | n/a | n/a | n/a | 72 asserted / 0 skipped | n/a (not a target platform) | n/a |
| Ubuntu 24.04 amd64 (M4, supplementary) | x86_64 under Rosetta | 6.8.0-117-generic | 1.85.1 | 2.10 | 6.1.0 | gawk 5.2.1 | 79 = 73 + 6 skips | PARITY OK (16/17) | PARITY OK (16/17) |

**Arch limitation:** the official `archlinux:base-devel` image publishes no
`linux/arm64` manifest ("no matching manifest for linux/arm64") and no other
native arm64 host was available. Documented per the M5 rule — *not* claimed
as tested.

**"PARITY OK (16/17)"** = harness verdict: stdout byte-identical after the
documented whitelists W1–W3; findings reference=16, Rust raw=17 (the +1 is
the approved D1 UDPv6-ss region, proven in raw artifacts); exit codes 0/0.

## 2. Scenario coverage

| Scenario | Coverage |
|---|---|
| IPv4/IPv6 TCP+UDP fixtures (visible + deliberately hidden) | all native platforms (fixtures 20001–20041) |
| IPv6-only (`V6ONLY=1`) and dual-stack (`V6ONLY=0`) behaviour | all native platforms + `dual_stack` test asserted on each |
| Reference defect **B1** (UDPv6-netstat TCP-probe findings) | compared **unwhitelisted, byte-identical** on every regression run |
| Deviation **D1** (UDPv6-ss reporting; ref defect B2) | rust-only finding in raw artifacts on every run; W2 accounting; unit test asserted everywhere |
| Deviation **D2** (fd-leak fix) | non-root runs: reference exercised its EACCES leak path, Rust retained zero fd growth; `fd_cleanup` asserted non-root (Ubuntu) |
| W1 exhaustion regime | exercised on Ubuntu non-root (soft nofile 1024): reference degraded (523,259 storm lines, pipeline errors, 0 findings); Rust completed with all 17 findings, exits 0/0. Mismatch **deliberately not whitelisted** — see §4 |
| Privileged-port EACCES path (standard sysctl 1024) | Ubuntu non-root: W3 region 3,069 diagnostics/side **byte-identical pre-whitelist**; `privileged_*`×3 asserted |
| R13 `listen()` runtime behaviour | **native strace**: 327,675 `listen()` calls (backlog 1 per M4 shim) for BOTH binaries; structural pin test retained as code-level guard |
| awk implementations | gawk 5.2.1, gawk 5.4.1 (Fedora default), mawk 1.3.4, busybox awk 1.36.1 — **all PARITY OK** with identical finding counts |
| D3/D4/D5, B4 | stderr-only D4 warning, ignored CLI args + exit 0 (incl. bogus-args spot check), prefix-verbatim diagnostics, exit 0 under exhaustion — verified on every run |
| `missing_shell_is_a_spawn_error` | **asserted on native arm64** (the Rosetta skip was an emulation artifact; native kernels propagate exec failures) |

## 3. Accepted-deviation invariance

M5 made **no changes to `src/` or `tests/`** (git-verified). All accepted
deviations (D1–D5) and preserved defects/behaviours (B1, B4, B5-branches,
B6-safe vectors, dual-stack false positive, R13 restoration) are covered by
tests asserted on every platform above, and every regression run reproduced
the identical whitelist accounting. The detection algorithm, eight-phase
order, pipelines, and stdout contract are unchanged since M2-CLOSED.

**Compiler finding (new in M5):** gcc ≥ 14 (Debian 14.2.0, Fedora 16.2.1)
treats the reference's own void-with-return quirk (B5, `detectsocket.c:381/383`)
as a hard error — the pinned 2020 source does not build with default flags on
those distros. Addressed **without modifying the reference** via the harness
knob `UNHIDE_TCP_REF_CFLAGS=-Wno-error=return-mismatch` (commit `94de983`).

## 4. Scoped validation conclusion

**Behavioural parity is established within the tested scope:**

- Platforms: native arm64 Linux containers on Ubuntu 24.04, Debian 13,
  Fedora 45 (shared 6.8.0-117-generic kernel; userspace variance covered:
  netstat 2.0/2.10, ss 6.1/6.15/7.0, gawk 5.2/5.4, mawk 1.3.4, busybox
  1.36.1), plus the supplementary M4 emulated-x86_64 environment.
- Conditions: fixture-driven (real socket bindings, controlled visibility
  wrappers), root strict mode and non-root standard-sysctl mode, quiet
  controlled environments.
- The comparison contract: stdout byte-identical after whitelists W1–W3
  (each narrowly scoped to an approved deviation and, where relevant,
  verified byte-identical pre-whitelist); exit codes 0/0; counters,
  ordering, attribution, diagnostics verified.

**Not claimed:** parity beyond the tested platforms/conditions — in
particular (a) x86_64 **native** hardware (M4's x86 coverage was
Rosetta-emulated), (b) Arch Linux, (c) kernel-version variance (single
shared VM kernel), (d) real-rootkit adversarial behaviour, (e) fd-exhaustion
parity (an inherent D2 regime where the reference degrades by design; the
harness deliberately reports the mismatch instead of whitelisting it).

## 5. Limitations register

1. Single shared VM kernel across distributions — no kernel matrix.
2. No bare-metal Linux hardware in this environment.
3. Arch Linux untested (no arm64 container image published).
4. Debian/Fedora: root regression + gates only (non-root scenario covered
   natively on Ubuntu).
5. busybox awk comparison on Ubuntu only.
6. W1 exhaustion exercise demonstrates the D2 regime; it is not a parity
   target (see §4e).
7. M4 x86_64 evidence remains emulation-based (Rosetta); native x86_64
   hardware validation remains open if ever required.
