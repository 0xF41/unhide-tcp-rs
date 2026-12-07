//! Parsed port baselines: the port numbers one `netstat`/`ss` pipeline
//! reported for a single (protocol, family) pair.
//!
//! Rust analogue of the reference's `ports_listed_in_*_cmd` arrays and its
//! `checkoneport()` lookup.

/// Ports listed by one comparison pipeline, in output order.
///
/// Values are `i32` because the reference stores the result of C `atoi`
/// (which can be negative or exceed the valid port range; awk's numeric
/// guard lets some address fragments through). Such values never match a
/// probed port (`1..=65535`) but are preserved exactly, as in the C
/// original — information is not discarded during normalisation. Unlike the
/// reference's fixed `int[65535]` arrays, which would overflow if a pipeline
/// printed more than 65535 lines, this list is growable.
#[derive(Debug, Clone, Default)]
pub struct PortList {
    ports: Vec<i32>,
}

impl PortList {
    /// An empty list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop all entries. The reference `memset`s all four baseline arrays at
    /// the start of every `switch_cmd`.
    pub fn clear(&mut self) {
        self.ports.clear();
    }

    /// Append one parsed pipeline output value.
    pub fn push(&mut self, port: i32) {
        self.ports.push(port);
    }

    /// Number of entries, including duplicates and out-of-range values.
    pub fn len(&self) -> usize {
        self.ports.len()
    }

    /// Whether the list has no entries.
    pub fn is_empty(&self) -> bool {
        self.ports.is_empty()
    }

    /// The entries in pipeline order (tests and diagnostics).
    pub fn as_slice(&self) -> &[i32] {
        &self.ports
    }

    /// Reference `checkoneport`: whether `port` appears in the tool output.
    ///
    /// Linear equality scan with duplicates irrelevant — the same semantics
    /// as the C original's loop. Stored values outside the `u16` range can
    /// never match.
    pub fn contains(&self, port: u16) -> bool {
        self.ports.iter().any(|&listed| listed == i32::from(port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_list_contains_nothing() {
        let list = PortList::new();
        assert!(list.is_empty());
        assert_eq!(list.len(), 0);
        assert!(!list.contains(22));
        assert!(!list.contains(0));
        assert!(!list.contains(65535));
    }

    #[test]
    fn push_and_contains() {
        let mut list = PortList::new();
        list.push(22);
        list.push(80);
        list.push(443);
        assert!(list.contains(22));
        assert!(list.contains(80));
        assert!(list.contains(443));
        assert!(!list.contains(23));
        assert!(!list.contains(65535));
        assert_eq!(list.len(), 3);
    }

    #[test]
    fn out_of_range_and_negative_values_are_preserved_but_never_match() {
        let mut list = PortList::new();
        list.push(i32::MIN);
        list.push(-1);
        list.push(65536);
        list.push(i32::MAX);
        assert_eq!(list.len(), 4);
        assert_eq!(list.as_slice(), &[i32::MIN, -1, 65536, i32::MAX]);
        // No u16 query can equal any of these values:
        for port in [0u16, 1, 22, 65534, 65535] {
            assert!(!list.contains(port), "port {port} must not match");
        }
    }

    #[test]
    fn zero_entry_matches_equality_though_never_probed() {
        // Faithful to C integer equality: a listed 0 matches a 0 query.
        // The probe scan starts at port 1, so this never arises in practice.
        let mut list = PortList::new();
        list.push(0);
        assert!(list.contains(0));
        assert!(!list.contains(1));
    }

    #[test]
    fn duplicates_are_preserved_and_irrelevant_to_membership() {
        let mut list = PortList::new();
        list.push(53);
        list.push(53);
        list.push(53);
        assert_eq!(list.len(), 3);
        assert!(list.contains(53));
    }

    #[test]
    fn clear_empties_the_list() {
        let mut list = PortList::new();
        list.push(22);
        list.push(80);
        list.clear();
        assert!(list.is_empty());
        assert!(!list.contains(22));
        assert_eq!(list.len(), 0);
    }

    #[test]
    fn boundary_port_values_match() {
        let mut list = PortList::new();
        list.push(1);
        list.push(65535);
        assert!(list.contains(1));
        assert!(list.contains(65535));
    }
}
