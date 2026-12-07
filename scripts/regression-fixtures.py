#!/usr/bin/env python3
"""Regression fixtures for scripts/regression-test.sh.

Holds controlled sockets on fixed high ports (outside the Linux ephemeral
range) for the duration of the regression run, then sleeps until killed.

The harness's fake-tool filter hides most fixture ports from both
implementations' baselines, exercising the end-to-end detection path;
port 20031 is deliberately left visible so the UDPv6 normal path (and
deviation D1's output region) stays untouched.

Exits non-zero if any bind fails, so the harness can detect a
pre-occupied fixture port.
"""

import socket
import sys
import time

# (name, family, type, IPV6_V6ONLY or None, port)
FIXTURES = [
    ("tcp-v4-a", socket.AF_INET, socket.SOCK_STREAM, None, 20001),
    ("tcp-v4-b", socket.AF_INET, socket.SOCK_STREAM, None, 20002),
    ("udp-v4-a", socket.AF_INET, socket.SOCK_DGRAM, None, 20011),
    ("udp-v4-b", socket.AF_INET, socket.SOCK_DGRAM, None, 20012),
    ("tcp-v6-only", socket.AF_INET6, socket.SOCK_STREAM, 1, 20021),
    # Explicit V6ONLY=0: dual-stack regardless of the bindv6only sysctl,
    # so the documented false positive fires deterministically on Linux.
    ("tcp-v6-dual", socket.AF_INET6, socket.SOCK_STREAM, 0, 20022),
    ("udp-v6-only", socket.AF_INET6, socket.SOCK_DGRAM, 1, 20031),
]


def main() -> int:
    held = []
    try:
        for name, family, kind, v6only, port in FIXTURES:
            sock = socket.socket(family, kind)
            if v6only is not None:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, v6only)
            addr = ("::" if family == socket.AF_INET6 else "0.0.0.0", port)
            sock.bind(addr)
            if kind == socket.SOCK_STREAM:
                sock.listen(1)
            held.append((name, sock))
            print(f"FIXTURE {name} port {port} v6only={v6only}", flush=True)
        print("READY", flush=True)
        while True:
            time.sleep(3600)
    except OSError as exc:
        print(f"FIXTURE-ERROR {exc}", file=sys.stderr, flush=True)
        for _, sock in held:
            sock.close()
        return 1
    finally:
        for _, sock in held:
            try:
                sock.close()
            except OSError:
                pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
