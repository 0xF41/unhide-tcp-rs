//! Compatibility helpers reproducing glibc/C semantics the reference relies
//! on.

/// Parse a leading decimal integer from `bytes` with glibc `atoi` semantics.
///
/// The reference feeds each pipeline output line through `atoi`; the parsed
/// values populate the comparison port lists, so parsing must match exactly
/// for behavioural parity. `atoi` is `(int)strtol(s, NULL, 10)`, which means:
///
/// - leading C-locale whitespace is skipped (`' '`, `\t`, `\n`, `\v`, `\f`,
///   `\r` — note `\v` is whitespace in C but *not* in Rust's
///   `is_ascii_whitespace`);
/// - an optional `+`/`-` sign follows; whitespace after the sign is *not*
///   skipped, so `"- 5"` parses as 0;
/// - digits accumulate until the first non-digit; at least one digit is
///   required, otherwise the result is 0 (glibc `strtol` sets `EINVAL` and
///   returns 0; `atoi` ignores `errno`);
/// - magnitudes beyond `i64` saturate to `LONG_MAX`/`LONG_MIN` (glibc
///   `ERANGE` behaviour on 64-bit Linux, where `long` is 64 bits), and the
///   64-bit result is then truncated to its low 32 bits — what the C `(int)`
///   cast does on gcc targets, and what Rust's `as i32` reproduces exactly.
///
/// Such extreme inputs cannot arise from realistic `netstat`/`ss` output;
/// the rules are implemented for exactness and covered by tests.
pub fn c_atoi(bytes: &[u8]) -> i32 {
    let mut i = 0;
    while i < bytes.len() && is_c_space(bytes[i]) {
        i += 1;
    }

    let negative = bytes.get(i) == Some(&b'-');
    if negative || bytes.get(i) == Some(&b'+') {
        i += 1;
    }

    let mut magnitude: u64 = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        magnitude = magnitude
            .saturating_mul(10)
            .saturating_add(u64::from(bytes[i] - b'0'));
        i += 1;
    }

    const TWO_POW_63: u64 = 1_u64 << 63;
    let wide: i64 = if negative {
        // Magnitudes >= 2^63 saturate to LONG_MIN (glibc ERANGE).
        if magnitude >= TWO_POW_63 {
            i64::MIN
        } else {
            -(magnitude as i64)
        }
    } else if magnitude >= TWO_POW_63 {
        i64::MAX
    } else {
        magnitude as i64
    };

    // (int) cast: low-32-bit truncation, as gcc defines it.
    wide as i32
}

/// C-locale `isspace`: space, tab, LF, vertical tab, form feed, CR.
fn is_c_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\x0B' | b'\x0C' | b'\r')
}

/// Best-effort scheduling-priority bump — the reference's race-condition
/// mitigation, `setpriority(PRIO_PROCESS, 0, -20)` ("may fail, dont care").
/// `PRIO_PROCESS` with `who == 0` targets the **calling process**, not its
/// process group (verified, `REFERENCE_ANALYSIS.md` Appendix C.1). Raising
/// to negative nice needs `CAP_SYS_NICE`; in a default container it fails
/// `EACCES` even for root. The failure is ignored, exactly as the reference
/// ignores it.
pub fn reduce_scan_priority_best_effort() {
    // SAFETY: plain integer arguments; no pointers or lifetimes involved.
    // The return value is intentionally discarded, as in the reference.
    let _ = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, -20) };
}

/// Whether the process has effective UID 0 (root).
///
/// Drives the additive privilege warning (approved decision D4). The
/// reference has no such check and degrades silently: unprivileged `bind()`
/// probes of ports below 1024 fail with `EACCES` and are skipped.
pub fn is_root() -> bool {
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_port_numbers() {
        assert_eq!(c_atoi(b"1"), 1);
        assert_eq!(c_atoi(b"22"), 22);
        assert_eq!(c_atoi(b"65535"), 65535);
        assert_eq!(c_atoi(b"0"), 0);
    }

    #[test]
    fn fgets_style_trailing_newlines() {
        assert_eq!(c_atoi(b"22\n"), 22);
        assert_eq!(c_atoi(b"443\r\n"), 443);
    }

    #[test]
    fn leading_whitespace_including_vertical_tab() {
        assert_eq!(c_atoi(b" 22"), 22);
        assert_eq!(c_atoi(b"\t42"), 42);
        assert_eq!(c_atoi(b" \t\n\x0B\x0C\r 17"), 17);
    }

    #[test]
    fn stops_at_first_non_digit() {
        assert_eq!(c_atoi(b"22abc"), 22);
        assert_eq!(c_atoi(b"17 \t"), 17);
        // awk's numeric guard can pass scientific-notation-looking fields;
        // atoi stops at the exponent marker.
        assert_eq!(c_atoi(b"1e3"), 1);
    }

    #[test]
    fn signs() {
        assert_eq!(c_atoi(b"+7"), 7);
        assert_eq!(c_atoi(b"-7"), -7);
        assert_eq!(c_atoi(b"-0"), 0);
        assert_eq!(c_atoi(b"  -73 "), -73);
        assert_eq!(c_atoi(b"-"), 0); // sign with no digits
        assert_eq!(c_atoi(b"+"), 0);
        assert_eq!(c_atoi(b"+-5"), 0); // second sign means no digits
        assert_eq!(c_atoi(b"- 5"), 0); // whitespace after sign is not skipped
        assert_eq!(c_atoi(b"-\x0B5"), 0); // vertical tab after sign: same rule
    }

    #[test]
    fn junk_and_empty_yield_zero() {
        assert_eq!(c_atoi(b""), 0);
        assert_eq!(c_atoi(b"abc"), 0);
        assert_eq!(c_atoi(b"\n"), 0);
        assert_eq!(c_atoi(b"   "), 0);
        assert_eq!(c_atoi(b"*"), 0);
        // Non-numeric input yields 0 (glibc atoi ignores errno), and 0 never
        // matches a probed port. Real awk guards reject "ffff" (Appendix C.2),
        // so it would not reach atoi from pipeline output; the test pins
        // c_atoi's exactness for arbitrary input.
        assert_eq!(c_atoi(b"ffff"), 0);
    }

    #[test]
    fn leading_zeros() {
        assert_eq!(c_atoi(b"00022"), 22);
        assert_eq!(c_atoi(b"007"), 7);
    }

    #[test]
    fn values_beyond_i32_truncate_like_gcc_int_cast() {
        assert_eq!(c_atoi(b"2147483647"), i32::MAX);
        assert_eq!(c_atoi(b"2147483648"), i32::MIN); // 0x80000000 low bits
        assert_eq!(c_atoi(b"4294967296"), 0); // 2^32 -> low 32 bits zero
        assert_eq!(c_atoi(b"4294967297"), 1);
        assert_eq!(c_atoi(b"-2147483649"), 2147483647); // 0x7FFFFFFF low bits
    }

    #[test]
    fn erange_saturation_matches_glibc_strtol() {
        // LONG_MAX -> low 32 bits 0xFFFFFFFF
        assert_eq!(c_atoi(b"9223372036854775807"), -1);
        // ERANGE saturates to LONG_MAX -> -1
        assert_eq!(c_atoi(b"99999999999999999999"), -1);
        assert_eq!(c_atoi(b"9223372036854775808"), -1); // LONG_MAX + 1 -> ERANGE
        // LONG_MIN -> low 32 bits zero
        assert_eq!(c_atoi(b"-9223372036854775808"), 0);
        assert_eq!(c_atoi(b"-99999999999999999999"), 0); // ERANGE -> LONG_MIN
        // -(LONG_MAX) = 0x8000000000000001, no ERANGE; low 32 bits = 1.
        assert_eq!(c_atoi(b"-9223372036854775807"), 1);
    }

    #[test]
    fn non_ascii_bytes_terminate_parsing() {
        // C-locale isdigit/isspace are false for bytes >= 0x80.
        assert_eq!(c_atoi(b"\xC3\xA922"), 0);
        assert_eq!(c_atoi(b"22\xC3\xA9"), 22);
    }

    #[test]
    fn root_check_matches_geteuid() {
        assert_eq!(is_root(), unsafe { libc::geteuid() == 0 });
    }

    #[test]
    fn priority_call_is_best_effort_and_never_panics() {
        // Fails `EACCES` in a default container (raising to negative nice
        // needs CAP_SYS_NICE); the reference ignores the result. Either way
        // the call must simply return.
        reduce_scan_priority_best_effort();
    }
}
