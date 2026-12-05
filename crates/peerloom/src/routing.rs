//! Kademlia routing table: 160 k-buckets, bucket `i` holding nodes whose id
//! shares exactly `i` leading bits with ours. Each bucket keeps at most `K`
//! contacts, least recently seen first. A node that failed to answer twice is
//! replaced by the next newcomer; a full bucket of nodes that all answer
//! discards the newcomer, so the table fills with long-lived nodes (BEP 5).

use std::net::SocketAddrV4;

pub const K: usize = 8;
pub const ID_BITS: usize = 160;
pub const MAX_FAILS: u8 = 2;

pub type NodeId = [u8; 20];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contact {
    pub id: NodeId,
    pub addr: SocketAddrV4,
}

#[derive(Debug, Clone)]
struct Entry {
    contact: Contact,
    fails: u8,
}

pub fn distance(a: &NodeId, b: &NodeId) -> NodeId {
    let mut d = [0u8; 20];
    for i in 0..20 {
        d[i] = a[i] ^ b[i];
    }
    d
}

/// Number of leading bits two ids share (160 when equal).
pub fn shared_prefix_bits(a: &NodeId, b: &NodeId) -> usize {
    let d = distance(a, b);
    for (i, byte) in d.iter().enumerate() {
        if *byte != 0 {
            return i * 8 + byte.leading_zeros() as usize;
        }
    }
    ID_BITS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insert {
    Added,
    Refreshed,
    Replaced,
    BucketFull,
    OwnId,
}

#[derive(Debug)]
pub struct RoutingTable {
    own: NodeId,
    buckets: Vec<Vec<Entry>>,
}

impl RoutingTable {
    pub fn new(own: NodeId) -> Self {
        RoutingTable {
            own,
            buckets: vec![Vec::new(); ID_BITS],
        }
    }

    pub fn own_id(&self) -> NodeId {
        self.own
    }

    pub fn len(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn bucket_len(&self, index: usize) -> usize {
        self.buckets.get(index).map_or(0, Vec::len)
    }

    pub fn insert(&mut self, c: Contact) -> Insert {
        if c.id == self.own {
            return Insert::OwnId;
        }
        let b = &mut self.buckets[shared_prefix_bits(&self.own, &c.id).min(ID_BITS - 1)];
        if let Some(pos) = b.iter().position(|e| e.contact.id == c.id) {
            let mut e = b.remove(pos);
            e.contact = c;
            e.fails = 0;
            b.push(e);
            return Insert::Refreshed;
        }
        if b.len() < K {
            b.push(Entry {
                contact: c,
                fails: 0,
            });
            return Insert::Added;
        }
        if let Some(pos) = b.iter().position(|e| e.fails >= MAX_FAILS) {
            b.remove(pos);
            b.push(Entry {
                contact: c,
                fails: 0,
            });
            return Insert::Replaced;
        }
        Insert::BucketFull
    }

    /// Record a missing answer from `id`.
    pub fn mark_failed(&mut self, id: &NodeId) {
        if *id == self.own {
            return;
        }
        let b = &mut self.buckets[shared_prefix_bits(&self.own, id).min(ID_BITS - 1)];
        if let Some(e) = b.iter_mut().find(|e| e.contact.id == *id) {
            e.fails = e.fails.saturating_add(1);
        }
    }

    pub fn contains(&self, id: &NodeId) -> bool {
        self.buckets[shared_prefix_bits(&self.own, id).min(ID_BITS - 1)]
            .iter()
            .any(|e| e.contact.id == *id)
    }

    /// Up to `n` known good contacts nearest to `target` by XOR distance.
    pub fn closest(&self, target: &NodeId, n: usize) -> Vec<Contact> {
        let mut all: Vec<Contact> = self
            .buckets
            .iter()
            .flatten()
            .filter(|e| e.fails < MAX_FAILS)
            .map(|e| e.contact)
            .collect();
        all.sort_by_key(|c| distance(&c.id, target));
        all.truncate(n);
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn id(first: u8, last: u8) -> NodeId {
        let mut i = [0u8; 20];
        i[0] = first;
        i[19] = last;
        i
    }

    fn contact(first: u8, last: u8) -> Contact {
        Contact {
            id: id(first, last),
            addr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1000 + last as u16),
        }
    }

    #[test]
    fn prefix_and_distance() {
        let a = id(0b1000_0000, 0);
        assert_eq!(shared_prefix_bits(&a, &a), 160);
        assert_eq!(shared_prefix_bits(&a, &id(0b0000_0000, 0)), 0);
        assert_eq!(shared_prefix_bits(&a, &id(0b1000_0001, 0)), 7);
        assert_eq!(shared_prefix_bits(&a, &id(0b1000_0000, 1)), 159);
        assert_eq!(distance(&a, &id(0b0000_0000, 0))[0], 0b1000_0000);
    }

    #[test]
    fn a_bucket_holds_at_most_k_and_discards_newcomers_when_all_are_good() {
        let mut t = RoutingTable::new(id(0, 0));
        // ids 0x80..0xFF share 0 bits with an all zero id: one bucket
        for i in 0..K as u8 {
            assert_eq!(t.insert(contact(0x80 + i, i)), Insert::Added);
        }
        assert_eq!(t.insert(contact(0xF0, 99)), Insert::BucketFull);
        assert_eq!(t.bucket_len(0), K);
        assert!(!t.contains(&id(0xF0, 99)));
    }

    #[test]
    fn a_node_that_failed_twice_is_replaced() {
        let mut t = RoutingTable::new(id(0, 0));
        for i in 0..K as u8 {
            t.insert(contact(0x80 + i, i));
        }
        let victim = id(0x83, 3);
        t.mark_failed(&victim);
        assert_eq!(
            t.insert(contact(0xF0, 99)),
            Insert::BucketFull,
            "one failure is not enough"
        );
        t.mark_failed(&victim);
        assert_eq!(t.insert(contact(0xF0, 99)), Insert::Replaced);
        assert!(!t.contains(&victim));
        assert!(t.contains(&id(0xF0, 99)));
    }

    #[test]
    fn seeing_a_node_again_refreshes_it_and_clears_failures() {
        let mut t = RoutingTable::new(id(0, 0));
        t.insert(contact(0x80, 1));
        t.mark_failed(&id(0x80, 1));
        assert_eq!(t.insert(contact(0x80, 1)), Insert::Refreshed);
        t.mark_failed(&id(0x80, 1));
        assert_eq!(
            t.closest(&id(0x80, 0), 5).len(),
            1,
            "failure count restarted at zero"
        );
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn own_id_is_never_stored() {
        let mut t = RoutingTable::new(id(5, 5));
        assert_eq!(t.insert(contact(5, 5)), Insert::OwnId);
        assert!(t.is_empty());
    }

    #[test]
    fn closest_is_sorted_by_xor_distance_and_skips_dead_nodes() {
        let mut t = RoutingTable::new(id(0, 0));
        for (f, l) in [(0x10u8, 1u8), (0x11, 2), (0x40, 3), (0x80, 4), (0xC0, 5)] {
            t.insert(contact(f, l));
        }
        let target = id(0x12, 0);
        let got: Vec<u8> = t.closest(&target, 3).iter().map(|c| c.id[0]).collect();
        assert_eq!(got, vec![0x10, 0x11, 0x40]);
        t.mark_failed(&id(0x10, 1));
        t.mark_failed(&id(0x10, 1));
        let got: Vec<u8> = t.closest(&target, 3).iter().map(|c| c.id[0]).collect();
        assert_eq!(got, vec![0x11, 0x40, 0x80]);
    }
}
