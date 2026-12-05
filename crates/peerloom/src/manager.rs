//! Piece manager: decides which blocks to ask which peer for, checks every
//! finished piece against its hash, and keeps the evidence about who sent bad data.
//!
//! It performs no network I/O, so the same code runs under the socket client and
//! under the seeded simulation in the tests.
//!
//! Rules it enforces:
//! * a new piece is chosen rarest first among the pieces the asking peer has;
//! * a piece is fetched from one peer at a time, so bad data has one author;
//! * a block nobody asked that peer for is refused;
//! * a finished piece must hash correctly or all of it is thrown away, the
//!   peer that sent it is excluded from that piece and, after two strikes, banned
//!   (a failure with several authors only makes the retry single-source);
//! * when every missing piece is already in flight (endgame) the remaining
//!   blocks are requested from every peer that has them and cancels go out as
//!   the first copy arrives.

use crate::storage::Storage;
use crate::wire::{PeerId, BLOCK_SIZE};
use peerloom_core::bitfield::Bitfield;
use peerloom_core::metainfo::Info;
use peerloom_core::picker::Picker;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;

pub const MAX_STRIKES: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRequest {
    pub index: u32,
    pub begin: u32,
    pub length: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockKind {
    Stored,
    PieceVerified { index: usize },
    PieceRejected { index: usize, blamed: Vec<PeerId> },
    Duplicate,
    Unrequested,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockResult {
    pub kind: BlockKind,
    /// Other peers that were also asked for this block and should be told to cancel.
    pub cancels: Vec<(PeerId, BlockRequest)>,
}

#[derive(Debug)]
struct Partial {
    buf: Vec<u8>,
    got: Vec<bool>,
    owner: Vec<Option<PeerId>>,
    requested: Vec<Vec<PeerId>>,
    excluded: HashSet<PeerId>,
    /// A piece that failed with blocks from several peers is refetched from one
    /// peer at a time, so the next failure has a single author.
    solo: bool,
}

fn block_count(piece_len: u64) -> usize {
    piece_len.div_ceil(BLOCK_SIZE as u64) as usize
}

fn block_len(piece_len: u64, blk: usize) -> u32 {
    let start = blk as u64 * BLOCK_SIZE as u64;
    (piece_len - start).min(BLOCK_SIZE as u64) as u32
}

impl Partial {
    fn new(piece_len: u64) -> Self {
        let n = block_count(piece_len);
        Partial {
            buf: vec![0; piece_len as usize],
            got: vec![false; n],
            owner: vec![None; n],
            requested: vec![Vec::new(); n],
            excluded: HashSet::new(),
            solo: false,
        }
    }

    fn has_outstanding(&self) -> bool {
        self.requested.iter().any(|r| !r.is_empty())
    }

    fn outstanding_for(&self, peer: &PeerId) -> bool {
        self.requested.iter().any(|r| r.contains(peer))
    }

    fn reset(&mut self) {
        self.buf.iter_mut().for_each(|b| *b = 0);
        self.got.iter_mut().for_each(|g| *g = false);
        self.owner.iter_mut().for_each(|o| *o = None);
        self.requested.iter_mut().for_each(Vec::clear);
    }
}

#[derive(Debug, Default)]
pub struct Stats {
    pub rejected_pieces: u64,
    pub unrequested_blocks: u64,
    pub invalid_blocks: u64,
    pub duplicate_blocks: u64,
    /// Bytes of pieces that verified, credited to whoever sent each block.
    pub verified_bytes: HashMap<PeerId, u64>,
    /// Bytes that arrived in pieces that failed the hash check.
    pub wasted_bytes: HashMap<PeerId, u64>,
}

pub struct Download {
    info: Info,
    info_hash: [u8; 20],
    storage: Storage,
    have: Bitfield,
    picker: Picker,
    peers: HashMap<PeerId, Bitfield>,
    partial: BTreeMap<usize, Partial>,
    strikes: HashMap<PeerId, u32>,
    banned: HashSet<PeerId>,
    rotor: usize,
    pub stats: Stats,
}

impl Download {
    pub fn new(info: Info, info_hash: [u8; 20], storage: Storage, have: Bitfield) -> Download {
        let n = info.num_pieces();
        Download {
            picker: Picker::new(n),
            info,
            info_hash,
            storage,
            have,
            peers: HashMap::new(),
            partial: BTreeMap::new(),
            strikes: HashMap::new(),
            banned: HashSet::new(),
            rotor: 0,
            stats: Stats::default(),
        }
    }

    pub fn info(&self) -> &Info {
        &self.info
    }

    pub fn have(&self) -> &Bitfield {
        &self.have
    }

    pub fn is_complete(&self) -> bool {
        self.have.is_complete()
    }

    pub fn is_banned(&self, peer: &PeerId) -> bool {
        self.banned.contains(peer)
    }

    pub fn strikes(&self, peer: &PeerId) -> u32 {
        self.strikes.get(peer).copied().unwrap_or(0)
    }

    pub fn banned_peers(&self) -> Vec<PeerId> {
        self.banned.iter().copied().collect()
    }

    /// Register a peer and its bitfield. A banned peer is refused.
    pub fn add_peer(&mut self, id: PeerId, bits: Bitfield) -> bool {
        if self.banned.contains(&id) || bits.len() != self.info.num_pieces() {
            return false;
        }
        self.remove_peer(&id);
        self.picker.add_peer(&bits);
        self.peers.insert(id, bits);
        true
    }

    pub fn peer_has(&mut self, id: &PeerId, index: usize) {
        if let Some(bits) = self.peers.get_mut(id) {
            if index < bits.len() && !bits.get(index) {
                bits.set(index);
                self.picker.peer_got_piece(index);
            }
        }
    }

    pub fn peer_has_any_we_need(&self, id: &PeerId) -> bool {
        self.peers
            .get(id)
            .is_some_and(|bits| (0..bits.len()).any(|i| bits.get(i) && !self.have.get(i)))
    }

    /// Forget a peer; blocks it was asked for go back into the pool, blocks it
    /// already delivered stay.
    pub fn remove_peer(&mut self, id: &PeerId) {
        if let Some(bits) = self.peers.remove(id) {
            self.picker.remove_peer(&bits);
        }
        self.release_requests(id);
    }

    /// The peer choked us or went quiet: its outstanding requests are void.
    pub fn release_requests(&mut self, id: &PeerId) {
        for p in self.partial.values_mut() {
            for r in &mut p.requested {
                r.retain(|x| x != id);
            }
        }
    }

    fn endgame(&self) -> bool {
        let missing = self.info.num_pieces() - self.have.count();
        missing > 0 && self.partial.len() == missing
    }

    fn piece_len(&self, index: usize) -> u64 {
        self.info.piece_len_at(index).unwrap_or(0)
    }

    /// Up to `max` new block requests for this peer.
    pub fn next_requests(&mut self, peer: &PeerId, max: usize) -> Vec<BlockRequest> {
        let Some(bits) = self.peers.get(peer).cloned() else {
            return Vec::new();
        };
        if self.banned.contains(peer) || max == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        self.rotor = self.rotor.wrapping_add(7);

        // Continue a piece this peer already works on, or one nobody is working on.
        let continuing: Vec<usize> = self
            .partial
            .iter()
            .filter(|(i, p)| {
                bits.get(**i)
                    && !p.excluded.contains(peer)
                    && (p.outstanding_for(peer) || !p.has_outstanding())
            })
            .map(|(i, _)| *i)
            .collect();
        for i in continuing {
            self.take_blocks(i, peer, max, &mut out, false);
            if out.len() >= max {
                return out;
            }
        }

        // Start new pieces, rarest first.
        while out.len() < max {
            let partial = &self.partial;
            let have = &self.have;
            let pick = self.picker.pick(
                &bits,
                |i| !have.get(i) && !partial.contains_key(&i),
                self.rotor,
            );
            let Some(i) = pick else { break };
            let len = self.piece_len(i);
            self.partial.insert(i, Partial::new(len));
            self.take_blocks(i, peer, max, &mut out, false);
        }
        if out.len() >= max {
            return out;
        }

        // Endgame: ask for blocks other peers are already fetching.
        if self.endgame() {
            let candidates: Vec<usize> = self
                .partial
                .iter()
                .filter(|(i, p)| bits.get(**i) && !p.excluded.contains(peer))
                .map(|(i, _)| *i)
                .collect();
            for i in candidates {
                self.take_blocks(i, peer, max, &mut out, true);
                if out.len() >= max {
                    break;
                }
            }
        }
        out
    }

    fn take_blocks(
        &mut self,
        index: usize,
        peer: &PeerId,
        max: usize,
        out: &mut Vec<BlockRequest>,
        duplicates: bool,
    ) {
        let plen = self.piece_len(index);
        let Some(p) = self.partial.get_mut(&index) else {
            return;
        };
        for blk in 0..p.got.len() {
            if out.len() >= max {
                return;
            }
            if p.got[blk] || p.requested[blk].contains(peer) {
                continue;
            }
            if !p.requested[blk].is_empty() && (!duplicates || p.solo) {
                continue;
            }
            p.requested[blk].push(*peer);
            out.push(BlockRequest {
                index: index as u32,
                begin: blk as u32 * BLOCK_SIZE,
                length: block_len(plen, blk),
            });
        }
    }

    /// Handle a block that arrived from `peer`.
    pub fn on_block(
        &mut self,
        peer: &PeerId,
        index: u32,
        begin: u32,
        data: &[u8],
    ) -> io::Result<BlockResult> {
        let result = |kind| {
            Ok(BlockResult {
                kind,
                cancels: Vec::new(),
            })
        };
        let idx = index as usize;
        if idx >= self.info.num_pieces() {
            self.stats.invalid_blocks += 1;
            return result(BlockKind::Invalid);
        }
        if self.have.get(idx) {
            self.stats.duplicate_blocks += 1;
            return result(BlockKind::Duplicate);
        }
        let plen = self.piece_len(idx);
        let Some(p) = self.partial.get_mut(&idx) else {
            self.stats.unrequested_blocks += 1;
            return result(BlockKind::Unrequested);
        };
        if begin % BLOCK_SIZE != 0 {
            self.stats.invalid_blocks += 1;
            return result(BlockKind::Invalid);
        }
        let blk = (begin / BLOCK_SIZE) as usize;
        if blk >= p.got.len() || data.len() != block_len(plen, blk) as usize {
            self.stats.invalid_blocks += 1;
            return result(BlockKind::Invalid);
        }
        if !p.requested[blk].contains(peer) {
            if p.got[blk] {
                self.stats.duplicate_blocks += 1;
                return result(BlockKind::Duplicate);
            }
            self.stats.unrequested_blocks += 1;
            return result(BlockKind::Unrequested);
        }
        p.requested[blk].retain(|x| x != peer);
        if p.got[blk] {
            self.stats.duplicate_blocks += 1;
            return result(BlockKind::Duplicate);
        }
        let start = blk * BLOCK_SIZE as usize;
        p.buf[start..start + data.len()].copy_from_slice(data);
        p.got[blk] = true;
        p.owner[blk] = Some(*peer);
        let cancels: Vec<(PeerId, BlockRequest)> = p.requested[blk]
            .drain(..)
            .map(|other| {
                (
                    other,
                    BlockRequest {
                        index,
                        begin,
                        length: data.len() as u32,
                    },
                )
            })
            .collect();

        if !p.got.iter().all(|g| *g) {
            return Ok(BlockResult {
                kind: BlockKind::Stored,
                cancels,
            });
        }

        // The piece is whole: verify it.
        let ok = self.info.verify_piece(idx, &p.buf);
        let owners: Vec<(PeerId, u64)> = p
            .owner
            .iter()
            .enumerate()
            .filter_map(|(b, o)| o.map(|o| (o, block_len(plen, b) as u64)))
            .collect();
        if ok {
            let buf = std::mem::take(&mut p.buf);
            self.storage.write_piece(idx, &buf)?;
            self.partial.remove(&idx);
            self.have.set(idx);
            for (o, n) in owners {
                *self.stats.verified_bytes.entry(o).or_default() += n;
            }
            self.storage.save_state(&self.info_hash, &self.have)?;
            return Ok(BlockResult {
                kind: BlockKind::PieceVerified { index: idx },
                cancels,
            });
        }

        let mut blamed: Vec<PeerId> = owners.iter().map(|(o, _)| *o).collect();
        blamed.sort();
        blamed.dedup();
        for (o, n) in &owners {
            *self.stats.wasted_bytes.entry(*o).or_default() += *n;
        }
        self.stats.rejected_pieces += 1;
        if blamed.len() == 1 {
            p.excluded.insert(blamed[0]);
        } else {
            p.solo = true;
        }
        p.reset();
        if blamed.len() == 1 {
            let s = self.strikes.entry(blamed[0]).or_default();
            *s += 1;
            if *s >= MAX_STRIKES {
                self.banned.insert(blamed[0]);
            }
        }
        Ok(BlockResult {
            kind: BlockKind::PieceRejected { index: idx, blamed },
            cancels,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{fixture, Fixture};

    const PL: u64 = 4 * BLOCK_SIZE as u64; // four blocks per piece

    fn pid(n: u8) -> PeerId {
        [n; 20]
    }

    fn full(n: usize) -> Bitfield {
        Bitfield::full(n)
    }

    fn setup(name: &str, total: u64) -> (Fixture, Download) {
        let fx = fixture(name, 11, total, PL);
        let dl = fx.leech_download(Bitfield::new(fx.info().num_pieces()));
        (fx, dl)
    }

    fn feed_all(
        dl: &mut Download,
        fx: &Fixture,
        peer: &PeerId,
        reqs: &[BlockRequest],
    ) -> Vec<BlockResult> {
        reqs.iter()
            .map(|r| {
                let data = fx.block(r.index as usize, r.begin, r.length);
                dl.on_block(peer, r.index, r.begin, &data).unwrap()
            })
            .collect()
    }

    #[test]
    fn a_new_piece_is_the_rarest_one_the_peer_has() {
        let (fx, mut dl) = setup("rarest", 5 * PL);
        let n = fx.info().num_pieces();
        let mut common = Bitfield::new(n);
        (0..4).for_each(|i| common.set(i));
        let (a, b, c) = (pid(1), pid(2), pid(3));
        dl.add_peer(a, common.clone());
        dl.add_peer(b, common);
        dl.add_peer(c, full(n)); // only c has piece 4
        let reqs = dl.next_requests(&c, 1);
        assert_eq!(
            reqs[0].index, 4,
            "piece 4 is held by one peer, the others by three"
        );
    }

    #[test]
    fn requests_cover_one_piece_before_starting_another() {
        let (_fx, mut dl) = setup("onepiece", 3 * PL);
        let a = pid(1);
        dl.add_peer(a, full(3));
        let first = dl.next_requests(&a, 2);
        let second = dl.next_requests(&a, 2);
        assert_eq!(
            first
                .iter()
                .chain(&second)
                .map(|r| r.index)
                .collect::<HashSet<_>>()
                .len(),
            1
        );
        let begins: Vec<u32> = first.iter().chain(&second).map(|r| r.begin).collect();
        assert_eq!(begins, vec![0, BLOCK_SIZE, 2 * BLOCK_SIZE, 3 * BLOCK_SIZE]);
    }

    #[test]
    fn two_peers_never_share_a_piece_before_endgame() {
        let (_fx, mut dl) = setup("sharing", 4 * PL);
        let (a, b) = (pid(1), pid(2));
        dl.add_peer(a, full(4));
        dl.add_peer(b, full(4));
        let ra = dl.next_requests(&a, 4);
        let rb = dl.next_requests(&b, 4);
        let pa: HashSet<u32> = ra.iter().map(|r| r.index).collect();
        let pb: HashSet<u32> = rb.iter().map(|r| r.index).collect();
        assert!(pa.is_disjoint(&pb));
    }

    #[test]
    fn a_complete_download_writes_every_piece_to_disk() {
        let (fx, mut dl) = setup("complete", 3 * PL + 1000);
        let a = pid(1);
        let n = fx.info().num_pieces();
        dl.add_peer(a, full(n));
        let mut verified = 0;
        while !dl.is_complete() {
            let reqs = dl.next_requests(&a, 8);
            assert!(!reqs.is_empty());
            for r in feed_all(&mut dl, &fx, &a, &reqs) {
                if matches!(r.kind, BlockKind::PieceVerified { .. }) {
                    verified += 1;
                }
            }
        }
        assert_eq!(verified, n);
        assert_eq!(dl.stats.verified_bytes[&a], fx.info().total_length);
        assert!(fx.matches_disk(&dl));
    }

    #[test]
    fn a_corrupt_piece_is_rejected_and_refetched_from_another_peer() {
        let (fx, mut dl) = setup("corrupt", PL);
        let (bad, good) = (pid(1), pid(2));
        dl.add_peer(bad, full(1));
        dl.add_peer(good, full(1));
        let reqs = dl.next_requests(&bad, 4);
        assert_eq!(reqs.len(), 4);
        let mut last = None;
        for r in &reqs {
            let mut data = fx.block(0, r.begin, r.length);
            if r.begin == 2 * BLOCK_SIZE {
                data[5] ^= 0xff;
            }
            last = Some(dl.on_block(&bad, r.index, r.begin, &data).unwrap());
        }
        assert_eq!(
            last.unwrap().kind,
            BlockKind::PieceRejected {
                index: 0,
                blamed: vec![bad]
            }
        );
        assert!(!dl.have().get(0));
        assert_eq!(dl.stats.rejected_pieces, 1);
        assert_eq!(dl.strikes(&bad), 1);
        // The bad peer is now excluded from this piece; the good one gets it.
        assert!(dl.next_requests(&bad, 4).is_empty());
        let again = dl.next_requests(&good, 4);
        assert_eq!(again.len(), 4);
        feed_all(&mut dl, &fx, &good, &again);
        assert!(dl.is_complete());
        assert!(fx.matches_disk(&dl));
    }

    #[test]
    fn a_failure_mixed_from_two_peers_blames_nobody_and_the_retry_is_single_source() {
        let (fx, mut dl) = setup("mixed", PL);
        let (bad, good) = (pid(1), pid(2));
        dl.add_peer(bad, full(1));
        dl.add_peer(good, full(1));
        let bad_reqs = dl.next_requests(&bad, 4);
        let good_reqs = dl.next_requests(&good, 4); // endgame: the same four blocks
        assert_eq!(good_reqs.len(), 4);
        // good delivers blocks 0 and 1; bad delivers corrupt 2 and 3
        feed_all(&mut dl, &fx, &good, &good_reqs[..2]);
        let mut last = None;
        for r in &bad_reqs[2..] {
            let mut data = fx.block(0, r.begin, r.length);
            data[0] ^= 1;
            last = Some(dl.on_block(&bad, r.index, r.begin, &data).unwrap());
        }
        let BlockKind::PieceRejected { blamed, .. } = last.unwrap().kind else {
            panic!("expected a rejected piece")
        };
        assert_eq!(blamed.len(), 2);
        assert_eq!(
            (dl.strikes(&bad), dl.strikes(&good)),
            (0, 0),
            "two authors: nobody is struck"
        );
        // Both may try again, but only one at a time: the second gets nothing.
        let first = dl.next_requests(&good, 4);
        assert_eq!(first.len(), 4);
        assert!(
            dl.next_requests(&bad, 4).is_empty(),
            "no duplicate requests for a piece that failed mixed"
        );
        feed_all(&mut dl, &fx, &good, &first);
        assert!(dl.is_complete());
    }

    #[test]
    fn two_strikes_ban_the_peer_and_a_banned_peer_cannot_rejoin() {
        let (fx, mut dl) = setup("ban", 2 * PL);
        let (bad, good) = (pid(1), pid(2));
        dl.add_peer(bad, full(2));
        for _ in 0..2 {
            let reqs = dl.next_requests(&bad, 4);
            assert_eq!(
                reqs.iter().map(|r| r.index).collect::<HashSet<_>>().len(),
                1
            );
            for r in &reqs {
                let mut data = fx.block(r.index as usize, r.begin, r.length);
                data[0] ^= 1;
                dl.on_block(&bad, r.index, r.begin, &data).unwrap();
            }
        }
        assert!(dl.is_banned(&bad));
        assert!(!dl.add_peer(bad, full(2)));
        assert!(dl.next_requests(&bad, 4).is_empty());
        dl.add_peer(good, full(2));
        while !dl.is_complete() {
            let reqs = dl.next_requests(&good, 8);
            assert!(!reqs.is_empty());
            feed_all(&mut dl, &fx, &good, &reqs);
        }
    }

    #[test]
    fn a_block_nobody_asked_for_is_refused_and_not_stored() {
        let (fx, mut dl) = setup("unrequested", PL);
        let (a, b) = (pid(1), pid(2));
        dl.add_peer(a, full(1));
        dl.add_peer(b, full(1));
        let reqs = dl.next_requests(&a, 2); // blocks 0 and 1 go to a
        let data = fx.block(0, 3 * BLOCK_SIZE, BLOCK_SIZE);
        // b never asked for block 3, a was never asked for block 3
        assert_eq!(
            dl.on_block(&b, 0, 3 * BLOCK_SIZE, &data).unwrap().kind,
            BlockKind::Unrequested
        );
        assert_eq!(
            dl.on_block(&a, 0, 3 * BLOCK_SIZE, &data).unwrap().kind,
            BlockKind::Unrequested
        );
        // an unknown piece
        assert_eq!(
            dl.on_block(&a, 9, 0, &data).unwrap().kind,
            BlockKind::Invalid
        );
        // wrong size, misaligned
        let r = reqs[0];
        assert_eq!(
            dl.on_block(&a, r.index, r.begin, &data[..10]).unwrap().kind,
            BlockKind::Invalid
        );
        assert_eq!(
            dl.on_block(&a, r.index, 5, &data).unwrap().kind,
            BlockKind::Invalid
        );
        assert_eq!(dl.stats.unrequested_blocks, 2);
        assert_eq!(dl.stats.invalid_blocks, 3);
    }

    #[test]
    fn a_peer_that_drops_mid_piece_leaves_its_blocks_for_another_peer() {
        let (fx, mut dl) = setup("drop", PL);
        let (a, b) = (pid(1), pid(2));
        dl.add_peer(a, full(1));
        dl.add_peer(b, full(1));
        let reqs = dl.next_requests(&a, 4);
        feed_all(&mut dl, &fx, &a, &reqs[..2]); // two blocks arrive, then a vanishes
        dl.remove_peer(&a);
        let rest = dl.next_requests(&b, 8);
        assert_eq!(
            rest.iter().map(|r| r.begin).collect::<Vec<_>>(),
            vec![2 * BLOCK_SIZE, 3 * BLOCK_SIZE],
            "only the missing blocks are asked again"
        );
        let results = feed_all(&mut dl, &fx, &b, &rest);
        assert_eq!(
            results.last().unwrap().kind,
            BlockKind::PieceVerified { index: 0 }
        );
        assert!(fx.matches_disk(&dl));
    }

    #[test]
    fn endgame_duplicates_remaining_blocks_and_cancels_the_loser() {
        let (fx, mut dl) = setup("endgame", PL);
        let (slow, fast) = (pid(1), pid(2));
        dl.add_peer(slow, full(1));
        dl.add_peer(fast, full(1));
        let slow_reqs = dl.next_requests(&slow, 4);
        assert_eq!(slow_reqs.len(), 4);
        // Every missing piece is in flight, so fast may ask for the same blocks.
        let dup = dl.next_requests(&fast, 4);
        assert_eq!(dup.len(), 4, "endgame hands out the same blocks again");
        let r = dl
            .on_block(&fast, 0, 0, &fx.block(0, 0, BLOCK_SIZE))
            .unwrap();
        assert_eq!(r.kind, BlockKind::Stored);
        assert_eq!(r.cancels.len(), 1);
        assert_eq!(r.cancels[0].0, slow);
        assert_eq!(r.cancels[0].1.begin, 0);
        // The slow copy that still arrives is a duplicate, not a second store.
        let late = dl
            .on_block(&slow, 0, 0, &fx.block(0, 0, BLOCK_SIZE))
            .unwrap();
        assert_eq!(late.kind, BlockKind::Duplicate);
    }

    #[test]
    fn no_duplicates_are_handed_out_while_unstarted_pieces_remain() {
        let (_fx, mut dl) = setup("noendgame", 3 * PL);
        let (a, b) = (pid(1), pid(2));
        dl.add_peer(a, full(3));
        dl.add_peer(b, full(3));
        let ra = dl.next_requests(&a, 4);
        let rb = dl.next_requests(&b, 4);
        let sa: HashSet<(u32, u32)> = ra.iter().map(|r| (r.index, r.begin)).collect();
        assert!(rb.iter().all(|r| !sa.contains(&(r.index, r.begin))));
    }

    #[test]
    fn choke_releases_requests_so_another_peer_can_take_them() {
        let (_fx, mut dl) = setup("choke", PL);
        let (a, b) = (pid(1), pid(2));
        dl.add_peer(a, full(1));
        dl.add_peer(b, full(1));
        assert_eq!(dl.next_requests(&a, 4).len(), 4);
        dl.release_requests(&a);
        assert_eq!(dl.next_requests(&b, 4).len(), 4);
    }

    #[test]
    fn verified_pieces_are_recorded_for_resume() {
        let (fx, mut dl) = setup("resume", 2 * PL);
        let a = pid(1);
        dl.add_peer(a, full(2));
        let reqs = dl.next_requests(&a, 4);
        feed_all(&mut dl, &fx, &a, &reqs);
        assert_eq!(dl.have().count(), 1);
        let st = fx.storage();
        let (have, dropped) = st.recover(&fx.info_hash());
        assert_eq!((have.count(), dropped), (1, 0));
    }

    #[test]
    fn peers_with_a_wrong_sized_bitfield_are_refused() {
        let (_fx, mut dl) = setup("badbits", 2 * PL);
        assert!(!dl.add_peer(pid(1), Bitfield::full(5)));
    }
}
