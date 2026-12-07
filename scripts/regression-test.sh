#!/bin/sh
# Regression harness: compares the Rust implementation's stdout against the
# C reference, byte for byte, in a controlled Linux environment.
#
# The reference source is NOT bundled with this repository (upstream carries
# no licence — see docs/REFERENCE_ANALYSIS.md, risk R1). Point
# UNHIDE_TCP_REF_SRC at a local checkout containing detectsocket.c:
#
#     UNHIDE_TCP_REF_SRC=/path/to/[redacted-private-reference] scripts/regression-test.sh
#
# The C source is compiled into a temporary directory and never copied into
# the repository.
#
# Requirements: Linux, a C compiler (CC or cc), python3, cargo, netstat
# (net-tools), ss (iproute2), awk, grep, diff.
#
# Modes:
#   root (euid 0)      strict comparison; full probe coverage.
#   non-root           ports below 1024 fail with EACCES in both tools. The
#                      C original leaks one descriptor per such port (deviation
#                      D2) and can exhaust the descriptor table; the harness
#                      raises the soft limit to the hard limit and whitelists
#                      the affected diagnostic region (W1/W3 below).
#
# Method: fixture servers hold controlled sockets on fixed high ports
# (scripts/regression-fixtures.py). Fake `netstat`/`ss` wrappers on PATH hide
# most fixture ports from the baseline, so BOTH implementations must detect
# and report them identically — exercising the hidden-port path end to end.
# Port 20031 stays visible (UDPv6 normal path). Port 20041 is a deliberately
# HIDDEN UDPv6 socket: the reference cannot confirm it (defect B2's
# uninitialised-address rebind fails EINVAL) while the fixed Rust build can
# (deviation D1); W2 whitelists exactly that output region so the diff stays
# comparable, and the raw artifacts preserve the D1 evidence.
#
# Evidence: set REGRESSION_EVIDENCE_DIR to preserve, per attempt, the raw
# stdout/stderr, the normalized copies, the diff, and both exit codes (the
# default failure path alone archives regression-failures/).
#
# Whitelists applied before diffing (each traces to an approved deviation):
#   W1 (ref side):  "can't create socket while checking port ..." storms —
#                   caused by the reference's descriptor leaks (D2), which
#                   the leak-free Rust build cannot reproduce.
#   W2 (both sides): "Found hidden source UDPv6 port ... in ss command"
#                   findings — the reference's uninitialised sockaddr_in
#                   (defect B2) makes that confirmation unreachable, while
#                   the fixed Rust build reports hidden UDPv6 sockets (D1).
#                   D1 behaviour itself is covered by unit tests. The ss
#                   summary counter derives from this region and is
#                   corrected by exactly the W2-removed finding count.
#   W3 (non-root, both sides): privileged-port (<1024) bind diagnostics.
#
# Mismatches are retried up to 3 times (the snapshot race documented in
# docs/REFERENCE_ANALYSIS.md R6 makes transient environment drift possible);
# failure artifacts are copied to regression-failures/ under the repo root.

set -eu

REPO=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

die() {
    echo "regression-test: $*" >&2
    exit 2
}

: "${UNHIDE_TCP_REF_SRC:?set UNHIDE_TCP_REF_SRC to a local checkout of [redacted-private-reference] (containing detectsocket.c); the reference is not bundled with this repository}"
[ -f "$UNHIDE_TCP_REF_SRC/detectsocket.c" ] || die "detectsocket.c not found in UNHIDE_TCP_REF_SRC"
[ -f "$UNHIDE_TCP_REF_SRC/detectsocket.h" ] || die "detectsocket.h not found in UNHIDE_TCP_REF_SRC"

[ "$(uname -s)" = "Linux" ] || die "this harness requires Linux (netstat -tanp4 / ss semantics)"

for tool in python3 cargo awk grep diff; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done
CC_BIN=${CC:-cc}
command -v "$CC_BIN" >/dev/null 2>&1 || die "C compiler not found (set CC)"

REAL_NETSTAT=$(command -v netstat 2>/dev/null || true)
REAL_SS=$(command -v ss 2>/dev/null || true)
if [ -z "$REAL_SS" ]; then
    for candidate in /usr/sbin/ss /sbin/ss /bin/ss; do
        [ -x "$candidate" ] && REAL_SS=$candidate && break
    done
fi
[ -n "$REAL_NETSTAT" ] || die "netstat (net-tools) not found"
[ -n "$REAL_SS" ] || die "ss (iproute2) not found"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/unhide-tcp-regression.XXXXXX")
FIX_PID=""
cleanup() {
    if [ -n "$FIX_PID" ]; then
        kill "$FIX_PID" 2>/dev/null || true
        wait "$FIX_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------- build ----
echo "== building C reference (into $WORK; source stays outside the repo) =="
# UNHIDE_TCP_REF_CFLAGS: optional extra compiler flags, supplied by the operator.
# Newer gcc (14+) treats the reference's own void-with-return quirk (B5,
# detectsocket.c:381/383) as a hard error; e.g. on Debian 13 / Fedora use
#   UNHIDE_TCP_REF_CFLAGS=-Wno-error=return-mismatch
# The reference source is NEVER modified; the flag only relaxes the diagnostic.
# (Unquoted expansion is intentional so flags word-split.)
"$CC_BIN" -w ${UNHIDE_TCP_REF_CFLAGS:-} "$UNHIDE_TCP_REF_SRC/detectsocket.c" -o "$WORK/ref-tool" 2>"$WORK/ref-build.log" || {
    echo "failed to build the C reference:" >&2
    cat "$WORK/ref-build.log" >&2
    exit 1
}

echo "== building Rust release =="
(cd "$REPO" && cargo build --release) >/dev/null

# Release binary path: cargo honours CARGO_TARGET_DIR when set (the
# validation image sets it to /work/target), so resolve it the same way
# instead of assuming the default in-repo target directory.
BIN="${CARGO_TARGET_DIR:-$REPO/target}/release/unhide-tcp"
[ -x "$BIN" ] || die "release binary not found at $BIN after build"

# ------------------------------------------------------------- fixtures ----
echo "== starting fixture sockets =="
python3 "$REPO/scripts/regression-fixtures.py" >"$WORK/fixtures.out" 2>"$WORK/fixtures.err" &
FIX_PID=$!
ready=0
i=0
while [ "$i" -lt 20 ]; do
    if grep -q "^READY$" "$WORK/fixtures.out" 2>/dev/null; then
        ready=1
        break
    fi
    if ! kill -0 "$FIX_PID" 2>/dev/null; then
        break
    fi
    sleep 1
    i=$((i + 1))
done
if [ "$ready" -ne 1 ]; then
    echo "fixtures failed to start (a fixture port may be occupied):" >&2
    cat "$WORK/fixtures.out" >&2 || true
    cat "$WORK/fixtures.err" >&2 || true
    exit 1
fi
cat "$WORK/fixtures.out"

# Sanity (informational): fixtures should be visible in real tool output.
# Both TCP and UDP views are queried (the UDP fixtures never appear in -tan).
for p in 20001 20011 20021 20022 20031 20041; do
    if ! { "$REAL_NETSTAT" -tan 2>/dev/null; "$REAL_NETSTAT" -uan 2>/dev/null; "$REAL_SS" -tan 2>/dev/null; "$REAL_SS" -uan 2>/dev/null; } | grep -q ":$p"; then
        echo "warning: fixture port $p not visible in netstat/ss output" >&2
    fi
done

# ----------------------------------------------------------- fake tools ----
# Hide the fixture ports from the baseline so both implementations must
# report them; 20031 stays visible (UDPv6 normal path); 20041 is the hidden
# UDPv6 fixture exercising the D1/B2 region under W2.
HIDDEN='(20001|20002|20011|20012|20021|20022|20041)'
mkdir -p "$WORK/bin"
cat >"$WORK/bin/netstat" <<EOF
#!/bin/sh
"$REAL_NETSTAT" "\$@" | grep -v -E ':$HIDDEN([^0-9]|\$)'
EOF
cat >"$WORK/bin/ss" <<EOF
#!/bin/sh
"$REAL_SS" "\$@" | grep -v -E ':$HIDDEN([^0-9]|\$)'
EOF
chmod +x "$WORK/bin/netstat" "$WORK/bin/ss"

# ------------------------------------------------------------- mode setup --
if [ "$(id -u)" -eq 0 ]; then
    NONROOT=0
    echo "== mode: root (strict comparison) =="
else
    NONROOT=1
    echo "== mode: non-root (W1/W3 whitelists active) =="
    hard=$(ulimit -Hn 2>/dev/null || echo 0)
    case $hard in
        ''|*[!0-9]*) hard=0 ;;
    esac
    if [ "$hard" -ge 8192 ]; then
        ulimit -n "$hard"
    else
        echo "warning: nofile hard limit is $hard (< 8192); the reference's descriptor leaks (D2) may compromise the comparison" >&2
    fi
fi

# ------------------------------------------------------ normalisation ------
cat >"$WORK/normalize.awk" <<'AWKEOF'
# W1 (deviation D2), reference side only: descriptor-leak storms.
/can.t create socket while checking port/ {
    if (side == "ref") next
}
# W2 (deviation D1 / reference defect B2), both sides: hidden-UDPv6 ss
# findings. The udp-v6-hidden fixture (port 20041) exercises this region
# end to end: the raw artifacts show the Rust-only D1 finding; the
# normalized diff excludes it. D1 behaviour is also verified by unit
# tests. Removed lines are counted because the ss summary counter is a
# derived value of this region (see below).
/Found hidden source UDPv6 port that did not appear in ss command/ {
    w2_removed++
    next
}
# W2 accounting (NOT a new whitelist region): "N ports are found hidden in
# ss output" derives from the findings above, so correct it by exactly the
# number of W2-removed findings on THIS side. Counter sensitivity is
# preserved: any divergence outside the approved D1 region still fails.
/ports are found hidden in ss output/ {
    if (w2_removed > 0) {
        n = $0
        sub(/^.*WARNING: /, "", n)
        sub(/ ports are found hidden in ss output.*$/, "", n)
        printf "[*] WARNING: %d ports are found hidden in ss output\n", n - w2_removed
        next
    }
}
# W3 (non-root only, both sides): privileged-port bind diagnostics.
nonroot == 1 && /bind to socket while checking port/ {
    s = $0
    sub(/^.*bind to socket while checking port /, "", s)
    sub(/[^0-9].*$/, "", s)
    if (s != "" && s + 0 < 1024) next
}
{ print }
AWKEOF

# ---------------------------------------------------------------- runs -----
run_pair() {
    n=$1
    echo "== attempt $n: running reference then Rust binary =="
    ref_code=0
    PATH="$WORK/bin:$PATH" "$WORK/ref-tool" >"$WORK/ref.out" 2>"$WORK/ref.err" || ref_code=$?
    rust_code=0
    PATH="$WORK/bin:$PATH" "$BIN" >"$WORK/rust.out" 2>"$WORK/rust.err" || rust_code=$?

    # B4: both binaries exit 0 for normal completion.
    if [ "$ref_code" -ne 0 ] || [ "$rust_code" -ne 0 ]; then
        echo "exit codes: ref=$ref_code rust=$rust_code (expected 0 and 0)" >&2
        return 1
    fi

    # D4: the additive privilege warning appears on stderr exactly when
    # unprivileged, and never on stdout.
    if [ "$NONROOT" -eq 1 ]; then
        grep -q "not running as root" "$WORK/rust.err" || {
            echo "D4 warning missing from Rust stderr" >&2
            return 1
        }
    else
        grep -q "not running as root" "$WORK/rust.err" && {
            echo "unexpected D4 warning in a root run" >&2
            return 1
        }
    fi
    grep -q "not running as root" "$WORK/rust.out" && {
        echo "D4 warning leaked to Rust stdout" >&2
        return 1
    }

    awk -v side=ref -v nonroot="$NONROOT" -f "$WORK/normalize.awk" "$WORK/ref.out" >"$WORK/ref.norm"
    awk -v side=rust -v nonroot="$NONROOT" -f "$WORK/normalize.awk" "$WORK/rust.out" >"$WORK/rust.norm"

    diff_code=0
    diff -u "$WORK/ref.norm" "$WORK/rust.norm" >"$WORK/diff.txt" || diff_code=$?

    # Optional evidence preservation (M4): keep raw stdout/stderr, normalized
    # copies, the diff, and both exit codes for every attempt.
    if [ -n "${REGRESSION_EVIDENCE_DIR:-}" ] && mkdir -p "$REGRESSION_EVIDENCE_DIR" 2>/dev/null; then
        for f in ref.out rust.out ref.err rust.err ref.norm rust.norm diff.txt; do
            if [ -f "$WORK/$f" ]; then
                cp "$WORK/$f" "$REGRESSION_EVIDENCE_DIR/attempt-$n-$f" 2>/dev/null || true
            fi
        done
        printf 'attempt=%s ref_exit=%s rust_exit=%s nonroot=%s\n' \
            "$n" "$ref_code" "$rust_code" "$NONROOT" \
            >"$REGRESSION_EVIDENCE_DIR/attempt-$n-exitcodes.txt" 2>/dev/null || true
    fi

    if [ "$diff_code" -eq 0 ]; then
        ref_findings=$(grep -c "Found hidden source" "$WORK/ref.out" || true)
        rust_findings=$(grep -c "Found hidden source" "$WORK/rust.out" || true)
        echo "PARITY OK (attempt $n): stdout identical after whitelists"
        echo "  findings: reference=$ref_findings rust=$rust_findings (quiet-environment expectation: reference=16, rust raw=17 — the extra Rust finding is the D1 UDPv6-ss region whitelisted by W2; other deltas indicate environment sockets the tools disagree on)"
        return 0
    fi
    echo "stdout mismatch (attempt $n); first diff lines:" >&2
    head -n 40 "$WORK/diff.txt" >&2
    return 1
}

attempt=1
while :; do
    pair_code=0
    run_pair "$attempt" || pair_code=$?
    if [ "$pair_code" -eq 0 ]; then
        exit 0
    fi
    if [ "$attempt" -ge 3 ]; then
        faildir="$REPO/regression-failures/failure-$(date +%Y%m%d-%H%M%S)"
        mkdir -p "$faildir"
        cp "$WORK/ref.out" "$WORK/rust.out" "$WORK/diff.txt" "$faildir/" 2>/dev/null || true
        cp "$WORK/ref.err" "$WORK/rust.err" "$faildir/" 2>/dev/null || true
        echo "comparison failed after $attempt attempts; artifacts: $faildir" >&2
        exit 1
    fi
    echo "retrying (attempt $((attempt + 1)) of 3) ..."
    attempt=$((attempt + 1))
done
