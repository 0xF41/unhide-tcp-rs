//! Thin, safe wrappers over the socket syscalls the reference uses.
//!
//! The reference calls `socket()`, `bind()`, `setsockopt()` and `close()`
//! directly and branches on raw `errno` values (its UDP diagnostic prints
//! the errno integer). These wrappers preserve that exactly:
//!
//! - [`SocketFd`] owns one descriptor and closes it on drop, so the file
//!   descriptors the reference leaks on several TCP probe paths (approved
//!   deviation D2) cannot leak here;
//! - [`bind_wildcard`] reproduces the reference's `bind()` to
//!   `INADDR_ANY`/`in6addr_any` without `SO_REUSEADDR` and classifies the
//!   outcome as success / `EADDRINUSE` / other-errno, carrying the errno
//!   integer for the reference's diagnostic;
//! - [`create_socket`] uses the reference's exact argument triples
//!   (`IPPROTO_TCP` for IPv4 TCP, protocol `0` everywhere else).
//!
//! [`listen`] reproduces the reference's `listen(socket_desc, 1)` call made
//! after a *successful* TCP bind (`detectsocket.c:241` IPv4, `:292` IPv6).
//! The reference never checks its return value — the `errno == EADDRINUSE`
//! test that follows it is unreachable (B5) — so callers ignore the result
//! too. The call is *not* observationally inert (R13, verified experimentally):
//! between `listen()` and `close()` the socket appears as `st=0A` (LISTEN) in
//! `/proc/net/tcp`, where a bind-only socket does not. Restoring it preserves
//! that transient side effect; detection results and stdout are unchanged.
//!
//! Where the reference leaves optional sockaddr fields (`sin_zero`,
//! `sin6_flowinfo`, `sin6_scope_id`) uninitialised stack garbage, these
//! wrappers zero them; the kernel ignores those fields for wildcard binds,
//! so behaviour is identical and defined.

use std::io;
use std::mem::size_of;
use std::os::unix::io::RawFd;

use crate::scanner::{Family, Proto};

/// An owned socket descriptor, closed exactly once on drop.
///
/// The reference leaks descriptors on several TCP probe paths (approved
/// deviation D2); ownership makes those leaks unrepresentable. Not
/// `Clone`: one owner per descriptor.
#[derive(Debug)]
pub struct SocketFd(RawFd);

impl Drop for SocketFd {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a descriptor exclusively owned by this value;
        // `close()` runs exactly once per `SocketFd` and no code can observe
        // or use the descriptor afterwards. The return value is ignored, as
        // `close()` fails only on invalid descriptors (excluded by ownership)
        // and the reference ignores it too.
        unsafe {
            libc::close(self.0);
        }
    }
}

/// Outcome of a wildcard `bind()` attempt, mirroring the reference's
/// `errno`-based branching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindOutcome {
    /// `bind()` succeeded — the port was free.
    Bound,
    /// `bind()` failed with `EADDRINUSE` — the port is in use.
    InUse,
    /// `bind()` failed with a different errno; the integer is carried for
    /// the reference's UDP diagnostic (`errno = %d`).
    Failed(i32),
}

/// Create a socket with the reference's exact arguments for the
/// (protocol, family) pair: `IPPROTO_TCP` for IPv4 TCP, protocol `0`
/// everywhere else.
///
/// The reference's socket-creation diagnostic carries no errno; the
/// `io::Error` exists for callers that want it, not for parity.
pub fn create_socket(proto: Proto, family: Family) -> io::Result<SocketFd> {
    let (domain, socket_type, protocol) = match (proto, family) {
        (Proto::Tcp, Family::V4) => (libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_TCP),
        (Proto::Tcp, Family::V6) => (libc::AF_INET6, libc::SOCK_STREAM, 0),
        (Proto::Udp, Family::V4) => (libc::AF_INET, libc::SOCK_DGRAM, 0),
        (Proto::Udp, Family::V6) => (libc::AF_INET6, libc::SOCK_DGRAM, 0),
    };
    // SAFETY: all arguments are valid integer constants from libc; `socket`
    // has no pointer preconditions. On failure it returns -1 and sets
    // `errno`, which `io::Error::last_os_error` reads.
    let fd = unsafe { libc::socket(domain, socket_type, protocol) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(SocketFd(fd))
    }
}

/// Enable `IPV6_V6ONLY` on a socket, as the reference does for both IPv6
/// probe families before binding.
///
/// The reference ignores the `setsockopt` return value; callers do the same
/// for parity (a kernel that cannot honour the option simply yields the
/// reference's dual-stack behaviour).
pub fn set_ipv6_v6only(fd: &SocketFd) -> io::Result<()> {
    const ENABLED: libc::c_int = 1;
    // SAFETY: `fd.0` is a valid descriptor owned by `fd`; `&ENABLED` points
    // at a `c_int` of exactly the size `IPV6_V6ONLY` expects, and the option
    // level/name are valid libc constants.
    let rc = unsafe {
        libc::setsockopt(
            fd.0,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            &ENABLED as *const libc::c_int as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Bind a socket to the wildcard address of `family` on `port` — the
/// reference's probe `bind()`, without `SO_REUSEADDR` (the reference
/// deliberately does not set it).
pub fn bind_wildcard(fd: &SocketFd, family: Family, port: u16) -> BindOutcome {
    let rc = match family {
        Family::V4 => {
            // SAFETY: every field of `sockaddr_in` is an integer type, so
            // the all-zero bit pattern is valid; the family, address and
            // port are set immediately below. (BSD adds a `sin_len` field
            // that the kernel ignores for bind input; the C reference leaves
            // the same fields uninitialised.)
            let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            // `sin_addr` stays zero: INADDR_ANY. (Set explicitly per family
            // below would need platform-specific field names; the zeroed
            // pattern *is* the wildcard address.)
            addr.sin_port = port.to_be(); // htons
            // SAFETY: `addr` is a fully initialised `sockaddr_in`; the cast
            // and length are the standard idiom for `bind`, and `fd.0` is a
            // valid descriptor.
            unsafe {
                libc::bind(
                    fd.0,
                    (&addr as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                    size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        Family::V6 => {
            // SAFETY: as above for `sockaddr_in6`; BSD's extra `sin6_len`
            // field stays zero, which the kernel ignores for bind input.
            let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            // `sin6_addr` stays zero: in6addr_any (the field is named
            // differently per platform; zero is the wildcard either way).
            addr.sin6_port = port.to_be(); // htons
            // SAFETY: as above for the IPv6 address family.
            unsafe {
                libc::bind(
                    fd.0,
                    (&addr as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
                    size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if rc == 0 {
        return BindOutcome::Bound;
    }
    // Single-threaded throughout (like the reference), so `last_os_error`
    // reads this call's errno. `raw_os_error` is always `Some` for OS errors
    // on unix; the default is unreachable.
    let errno = io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or_default();
    if errno == libc::EADDRINUSE {
        BindOutcome::InUse
    } else {
        BindOutcome::Failed(errno)
    }
}

/// Transition a bound socket to the LISTEN state — the reference's
/// `listen(socket_desc, 1)` after a successful TCP bind
/// (`detectsocket.c:241` IPv4, `:292` IPv6).
///
/// The reference does not check the return value (the `errno == EADDRINUSE`
/// test after it is unreachable, B5); callers likewise ignore the result.
/// The observable effect is the transient LISTEN state itself (R13,
/// verified experimentally): while the socket listens it shows as `st=0A` in
/// `/proc/net/tcp`, where a bind-only socket does not. Backlog `1` matches
/// the reference's argument.
pub fn listen(fd: &SocketFd, backlog: libc::c_int) -> io::Result<()> {
    // SAFETY: `fd.0` is a valid descriptor owned by `fd`; `backlog` is a
    // plain integer. `listen` has no pointer preconditions; on failure it
    // returns -1 and sets `errno`, which `io::Error::last_os_error` reads.
    let rc = unsafe { libc::listen(fd.0, backlog) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard, OnceLock};

    /// Serialise the socket tests: run in parallel they could otherwise
    /// reuse a descriptor number between a `drop` and a later `fcntl`
    /// check.
    fn test_lock() -> MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The port the kernel assigned to a descriptor bound to port 0.
    fn assigned_v4_port(raw: RawFd) -> u16 {
        // SAFETY: integer-only POD; the all-zero pattern is valid and
        // `getsockname` overwrites it.
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: `addr`/`len` are valid, initialised out-parameters of the
        // size `getsockname` expects for an IPv4 descriptor.
        let rc = unsafe {
            libc::getsockname(
                raw,
                (&mut addr as *mut libc::sockaddr_in).cast::<libc::sockaddr>(),
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockname failed");
        u16::from_be(addr.sin_port)
    }

    /// The port the kernel assigned to an IPv6 descriptor bound to port 0.
    fn assigned_v6_port(raw: RawFd) -> u16 {
        // SAFETY: integer-only POD; the all-zero pattern is valid and
        // `getsockname` overwrites it.
        let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut len = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        // SAFETY: as above for the IPv6 address family.
        let rc = unsafe {
            libc::getsockname(
                raw,
                (&mut addr as *mut libc::sockaddr_in6).cast::<libc::sockaddr>(),
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockname failed");
        u16::from_be(addr.sin6_port)
    }

    fn getsockopt_int(raw: RawFd, level: libc::c_int, name: libc::c_int) -> libc::c_int {
        let mut value: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: valid out-parameter of the size the option expects.
        let rc = unsafe {
            libc::getsockopt(
                raw,
                level,
                name,
                (&mut value as *mut libc::c_int).cast::<libc::c_void>(),
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt failed");
        value
    }

    #[test]
    fn create_all_four_variants() {
        let _lock = test_lock();
        for proto in [Proto::Tcp, Proto::Udp] {
            for family in [Family::V4, Family::V6] {
                assert!(
                    create_socket(proto, family).is_ok(),
                    "creating {proto:?} socket in {family:?} failed"
                );
            }
        }
    }

    #[test]
    fn bind_port_zero_succeeds() {
        let _lock = test_lock();
        let fd = create_socket(Proto::Tcp, Family::V4).unwrap();
        assert_eq!(bind_wildcard(&fd, Family::V4, 0), BindOutcome::Bound);
    }

    #[test]
    fn second_wildcard_bind_is_eaddrinuse_and_rebind_confirms() {
        let _lock = test_lock();
        let owner = create_socket(Proto::Tcp, Family::V4).unwrap();
        assert_eq!(bind_wildcard(&owner, Family::V4, 0), BindOutcome::Bound);
        let port = assigned_v4_port(owner.0);

        let probe = create_socket(Proto::Tcp, Family::V4).unwrap();
        // No SO_REUSEADDR (parity): a second wildcard bind conflicts.
        assert_eq!(bind_wildcard(&probe, Family::V4, port), BindOutcome::InUse);
        // The reference's confirmatory rebind on the same descriptor.
        assert_eq!(bind_wildcard(&probe, Family::V4, port), BindOutcome::InUse);
    }

    #[test]
    fn rebind_succeeds_once_the_owner_releases() {
        let _lock = test_lock();
        let port;
        {
            let owner = create_socket(Proto::Tcp, Family::V4).unwrap();
            assert_eq!(bind_wildcard(&owner, Family::V4, 0), BindOutcome::Bound);
            port = assigned_v4_port(owner.0);
            // `owner` drops here: the port is released.
        }
        // Same protocol family, so the conflict is real: this is the race
        // path where the reference leaked the descriptor (D2); here the
        // successful rebind is followed by an automatic close.
        let probe = create_socket(Proto::Tcp, Family::V4).unwrap();
        assert_eq!(bind_wildcard(&probe, Family::V4, port), BindOutcome::Bound);
    }

    // Privileged-port enforcement (bind below 1024 -> EACCES without
    // CAP_NET_BIND_SERVICE) is Linux behaviour; the macOS/BSD kernel used
    // for development does not enforce it (a non-root bind to port 88
    // succeeds there), so this check is Linux-gated. The target platform is
    // Linux, where the reference's silent-skip path depends on exactly this
    // errno.
    #[cfg(target_os = "linux")]
    #[test]
    fn privileged_bind_reports_eacces_when_unprivileged() {
        let _lock = test_lock();
        if unsafe { libc::geteuid() } == 0 {
            // As root the bind may succeed; the privilege model is the
            // reference's documented behaviour, not a parity question.
            return;
        }
        let fd = create_socket(Proto::Tcp, Family::V4).unwrap();
        // Port 88 is privileged and rarely occupied; an unprivileged bind
        // fails with EACCES — the errno the reference's UDP diagnostic
        // prints, and the reason its TCP path silently skips these ports.
        assert_eq!(
            bind_wildcard(&fd, Family::V4, 88),
            BindOutcome::Failed(libc::EACCES)
        );
    }

    #[test]
    fn v6only_option_roundtrips() {
        let _lock = test_lock();
        let fd = match create_socket(Proto::Tcp, Family::V6) {
            Ok(fd) => fd,
            Err(_) => {
                eprintln!("skipping: IPv6 unavailable on this host");
                return;
            }
        };
        assert!(set_ipv6_v6only(&fd).is_ok());
        assert_eq!(
            getsockopt_int(fd.0, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY),
            1
        );
    }

    #[test]
    fn v6only_isolates_the_v4_port_space() {
        let _lock = test_lock();
        let v6 = match create_socket(Proto::Tcp, Family::V6) {
            Ok(fd) => fd,
            Err(_) => {
                eprintln!("skipping: IPv6 unavailable on this host");
                return;
            }
        };
        assert!(set_ipv6_v6only(&v6).is_ok());
        assert_eq!(bind_wildcard(&v6, Family::V6, 0), BindOutcome::Bound);
        let port = assigned_v6_port(v6.0);

        // With IPV6_V6ONLY set, the v6 bind does not occupy the v4 port
        // space, so an independent v4 wildcard bind succeeds — the mechanism
        // the reference's IPv6 probes rely on.
        let v4 = create_socket(Proto::Tcp, Family::V4).unwrap();
        assert_eq!(bind_wildcard(&v4, Family::V4, port), BindOutcome::Bound);
    }

    #[test]
    fn reuseaddr_is_not_set() {
        let _lock = test_lock();
        let fd = create_socket(Proto::Tcp, Family::V4).unwrap();
        // The reference deliberately does not set SO_REUSEADDR (the
        // commented-out experiment in its source); probe binds must not
        // either, or EADDRINUSE semantics would change.
        assert_eq!(
            getsockopt_int(fd.0, libc::SOL_SOCKET, libc::SO_REUSEADDR),
            0
        );
    }

    #[test]
    fn drop_closes_the_descriptor() {
        let _lock = test_lock();
        let raw = {
            let fd = create_socket(Proto::Tcp, Family::V4).unwrap();
            fd.0
        }; // `fd` dropped here -> close()
        // SAFETY: `raw` was a valid descriptor; after the drop it must be
        // closed, so `fcntl` reports EBADF. The test lock prevents another
        // test from reusing the number in the meantime.
        let rc = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        assert_eq!(rc, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
    }

    /// Whether `/proc/net/tcp` currently lists `port` in the LISTEN state
    /// (`st == 0A`). Linux-only; an unreadable `/proc` yields `false`.
    /// Columns are whitespace-separated and the state is the 4th field
    /// (`sl local_address rem_address st ...`); the local port is the
    /// uppercase hex suffix after the last `:`.
    #[cfg(target_os = "linux")]
    fn proc_tcp_in_listen(port: u16) -> bool {
        let Ok(contents) = std::fs::read_to_string("/proc/net/tcp") else {
            return false;
        };
        let want = format!("{:04X}", port);
        contents.lines().skip(1).any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.len() > 3
                && fields[3] == "0A"
                && fields[1]
                    .rsplit_once(':')
                    .is_some_and(|(_, p)| p == want.as_str())
        })
    }

    // R13, verified experimentally: `listen()` on a bound socket transitions it to
    // LISTEN state, observable as `st=0A` in /proc/net/tcp, where a
    // bind-only socket does not appear. The TCP probe's free-port path
    // relies on exactly this call. Uses an ephemeral port, so unlike the
    // privileged-port tests it runs with or without root.
    #[cfg(target_os = "linux")]
    #[test]
    fn listen_puts_a_bound_socket_in_listen_state() {
        let _lock = test_lock();
        let fd = create_socket(Proto::Tcp, Family::V4).unwrap();
        assert_eq!(bind_wildcard(&fd, Family::V4, 0), BindOutcome::Bound);
        let port = assigned_v4_port(fd.0);

        // Bind-only: not in LISTEN state.
        assert!(
            !proc_tcp_in_listen(port),
            "bind-only socket must not appear as LISTEN (st=0A)"
        );

        // listen() transitions it to LISTEN. The probe ignores the result;
        // the test asserts it succeeds on a bound socket.
        assert!(
            listen(&fd, 1).is_ok(),
            "listen() on a bound socket must succeed"
        );
        assert!(
            proc_tcp_in_listen(port),
            "listen() must make the socket visible as LISTEN (st=0A) in /proc/net/tcp"
        );

        // Closing (drop) removes it from the LISTEN table again.
        drop(fd);
        assert!(
            !proc_tcp_in_listen(port),
            "closed socket must leave the LISTEN table"
        );
    }
}
