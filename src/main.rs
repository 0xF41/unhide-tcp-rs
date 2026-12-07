//! Binary entry point.
//!
//! The reference's `main` discards `detectsocket()`'s return value and
//! always returns 0 (reference analysis, B4): normal scan completion exits
//! 0 regardless of findings. This binary does the same.

fn main() {
    unhide_tcp::scanner::run();
}
