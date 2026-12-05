//! Rarest-first piece selection.
//!
//! The picker only knows how many connected peers have each piece. The caller
//! decides which pieces are eligible (not owned, not already being fetched,
//! not blamed on this peer) and passes a rotating offset so equally rare
//! pieces are not all chosen in index order by every peer.

use crate::bitfield::Bitfield;

#[derive(Debug, Clone)]
pub struct Picker {
    availability: Vec<u32>,
}

impl Picker {
    pub fn new(pieces: usize) -> Self {
        Picker {
            availability: vec![0; pieces],
        }
    }

    pub fn add_peer(&mut self, bits: &Bitfield) {
        for (i, a) in self.availability.iter_mut().enumerate() {
            if bits.get(i) {
                *a += 1;
            }
        }
    }

    pub fn remove_peer(&mut self, bits: &Bitfield) {
        for (i, a) in self.availability.iter_mut().enumerate() {
            if bits.get(i) {
                *a = a.saturating_sub(1);
            }
        }
    }

    pub fn peer_got_piece(&mut self, i: usize) {
        if let Some(a) = self.availability.get_mut(i) {
            *a += 1;
        }
    }

    pub fn availability(&self, i: usize) -> u32 {
        self.availability.get(i).copied().unwrap_or(0)
    }

    /// The eligible piece the peer has that the fewest peers have. Ties go to
    /// the first such piece at or after `offset`, wrapping around.
    pub fn pick(
        &self,
        peer_has: &Bitfield,
        eligible: impl Fn(usize) -> bool,
        offset: usize,
    ) -> Option<usize> {
        let n = self.availability.len();
        let mut best: Option<(u32, usize)> = None;
        for step in 0..n {
            let i = (offset + step) % n;
            if !peer_has.get(i) || !eligible(i) {
                continue;
            }
            let a = self.availability[i];
            if best.is_none_or(|(ba, _)| a < ba) {
                best = Some((a, i));
            }
        }
        best.map(|(_, i)| i)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bits(n: usize, set: &[usize]) -> Bitfield {
        let mut b = Bitfield::new(n);
        for &i in set {
            b.set(i);
        }
        b
    }

    #[test]
    fn picks_the_rarest_piece_the_peer_has() {
        let mut p = Picker::new(5);
        p.add_peer(&bits(5, &[0, 1, 2, 3]));
        p.add_peer(&bits(5, &[0, 1, 2]));
        p.add_peer(&bits(5, &[0, 1]));
        // availability: 3,3,2,1,0
        let peer = bits(5, &[0, 1, 2, 3]);
        assert_eq!(p.pick(&peer, |_| true, 0), Some(3));
        assert_eq!(p.pick(&peer, |i| i != 3, 0), Some(2));
    }

    #[test]
    fn skips_pieces_the_peer_lacks_or_the_caller_refuses() {
        let mut p = Picker::new(4);
        p.add_peer(&bits(4, &[0, 1, 2, 3]));
        let peer = bits(4, &[1]);
        assert_eq!(p.pick(&peer, |_| true, 0), Some(1));
        assert_eq!(p.pick(&peer, |i| i != 1, 0), None);
        assert_eq!(p.pick(&bits(4, &[]), |_| true, 0), None);
    }

    #[test]
    fn offset_rotates_ties() {
        let mut p = Picker::new(4);
        p.add_peer(&bits(4, &[0, 1, 2, 3]));
        let peer = bits(4, &[0, 1, 2, 3]);
        assert_eq!(p.pick(&peer, |_| true, 0), Some(0));
        assert_eq!(p.pick(&peer, |_| true, 2), Some(2));
        assert_eq!(p.pick(&peer, |_| true, 3), Some(3));
    }

    #[test]
    fn availability_follows_peers_leaving_and_new_pieces() {
        let mut p = Picker::new(3);
        let a = bits(3, &[0, 1]);
        p.add_peer(&a);
        p.peer_got_piece(2);
        assert_eq!((p.availability(0), p.availability(2)), (1, 1));
        p.remove_peer(&a);
        assert_eq!((p.availability(0), p.availability(1)), (0, 0));
        p.remove_peer(&a);
        assert_eq!(p.availability(0), 0);
    }
}
