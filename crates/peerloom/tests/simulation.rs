//! Seeded simulation of the piece manager in a random world of mixed peers.
//!
//! Each world draws a payload size and a set of peers from a seed. Peers are
//! honest with everything, honest with part of it, corrupting, flaky (they
//! disconnect and come back), silent (they take requests and never answer) or
//! spammers (honest, plus junk blocks nobody asked for). Replies arrive in a
//! random order. After every step the requests handed out are checked, and at
//! the end the bytes on disk are compared with the payload.
//!
//! What must hold in every world:
//!  * a request is always in range, aligned, the right length and never
//!    outstanding twice for one peer;
//!  * every piece the manager says it has is on disk and equals the payload;
//!  * no honest peer is ever banned;
//!  * if an honest peer holds the whole payload (and never disappears for good)
//!    the download completes.

use peerloom::manager::{BlockKind, BlockRequest, Download};
use peerloom::seeder::{piece_is_corrupted, Fault};
use peerloom::testkit::{fixture, Fixture};
use peerloom::wire::{PeerId, BLOCK_SIZE};
use peerloom_core::bitfield::Bitfield;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::collections::VecDeque;

const PL: u64 = 2 * BLOCK_SIZE as u64;
const PIPELINE: usize = 6;
const WORLDS: u64 = 200;
const MAX_TICKS: usize = 60_000;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Honest,
    Partial,
    Corrupt { percent: u8, seed: u64 },
    Flaky,
    Silent,
    Spammer,
}

struct SimPeer {
    id: PeerId,
    kind: Kind,
    bits: Bitfield,
    connected: bool,
    queue: VecDeque<BlockRequest>,
    idle: u32,
}

impl SimPeer {
    fn honest_source(&self) -> bool {
        matches!(
            self.kind,
            Kind::Honest | Kind::Flaky | Kind::Spammer | Kind::Partial
        )
    }
}

#[derive(Default, Debug)]
struct Totals {
    worlds: u64,
    completed: u64,
    completion_expected: u64,
    rejected_pieces: u64,
    unrequested: u64,
    invalid: u64,
    duplicate: u64,
    bans: u64,
    ticks: u64,
}

fn world(seed: u64, totals: &mut Totals) {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let pieces = rng.gen_range(6..=24) as u64;
    let total = pieces * PL - rng.gen_range(0..PL / 2);
    let fx = fixture(&format!("sim{seed}"), seed, total, PL);
    let n = fx.info().num_pieces();
    let mut dl = fx.leech_download(Bitfield::new(n));

    let mut peers: Vec<SimPeer> = Vec::new();
    let count = rng.gen_range(2..=7);
    let guarantee_good = rng.gen_bool(0.8);
    for i in 0..count {
        let kind = if i == 0 && guarantee_good {
            if rng.gen_bool(0.5) {
                Kind::Honest
            } else {
                Kind::Flaky
            }
        } else {
            match rng.gen_range(0..6) {
                0 => Kind::Honest,
                1 => Kind::Partial,
                2 => Kind::Corrupt {
                    percent: rng.gen_range(10..=100),
                    seed: rng.gen(),
                },
                3 => Kind::Flaky,
                4 => Kind::Silent,
                _ => Kind::Spammer,
            }
        };
        let mut bits = Bitfield::new(n);
        for p in 0..n {
            let has = match kind {
                Kind::Partial => rng.gen_bool(0.5),
                _ => true,
            };
            if has {
                bits.set(p);
            }
        }
        peers.push(SimPeer {
            id: [i as u8 + 1; 20],
            kind,
            bits,
            connected: false,
            queue: VecDeque::new(),
            idle: 0,
        });
    }
    let expect_done = peers
        .iter()
        .any(|p| matches!(p.kind, Kind::Honest | Kind::Flaky | Kind::Spammer))
        || {
            // honest partial peers that together cover every piece also finish the job
            let mut cover = Bitfield::new(n);
            for p in peers.iter().filter(|p| p.honest_source()) {
                for i in 0..n {
                    if p.bits.get(i) {
                        cover.set(i);
                    }
                }
            }
            cover.is_complete()
        };
    totals.worlds += 1;
    if expect_done {
        totals.completion_expected += 1;
    }

    let mut tick = 0;
    while !dl.is_complete() && tick < MAX_TICKS {
        tick += 1;
        for p in peers.iter_mut() {
            if !p.connected && rng.gen_bool(0.2) {
                p.connected = dl.add_peer(p.id, p.bits.clone());
                p.idle = 0;
            }
            if p.connected && p.queue.len() < PIPELINE {
                let reqs = dl.next_requests(&p.id, PIPELINE - p.queue.len());
                for r in reqs {
                    check_request(&fx, &r, p);
                    p.queue.push_back(r);
                }
            }
        }
        // one reply from a random connected, answering peer
        let ready: Vec<usize> = (0..peers.len())
            .filter(|&i| {
                peers[i].connected && !peers[i].queue.is_empty() && peers[i].kind != Kind::Silent
            })
            .collect();
        if let Some(&i) = ready.choose(&mut rng) {
            let k = rng.gen_range(0..peers[i].queue.len());
            let r = peers[i].queue.remove(k).unwrap();
            let kind = peers[i].kind;
            let mut data = fx.block(r.index as usize, r.begin, r.length);
            if let Kind::Corrupt { percent, seed } = kind {
                if piece_is_corrupted(Fault::Corrupt { percent, seed }, r.index) {
                    data[0] ^= 0xff;
                }
            }
            let id = peers[i].id;
            let res = dl.on_block(&id, r.index, r.begin, &data).unwrap();
            for (other, c) in &res.cancels {
                if let Some(q) = peers.iter_mut().find(|p| p.id == *other) {
                    q.queue
                        .retain(|x| !(x.index == c.index && x.begin == c.begin));
                }
            }
            if let BlockKind::PieceRejected { .. } = res.kind {
                if dl.is_banned(&id) {
                    peers[i].connected = false;
                    peers[i].queue.clear();
                    dl.remove_peer(&id);
                    totals.bans += 1;
                }
            }
            match kind {
                Kind::Flaky if rng.gen_bool(0.03) => {
                    dl.remove_peer(&id);
                    peers[i].connected = false;
                    peers[i].queue.clear();
                }
                Kind::Spammer if rng.gen_bool(0.3) => {
                    let queue = peers[i].queue.clone();
                    junk(&mut dl, &fx, &id, &queue, &mut rng)
                }
                _ => {}
            }
        }
        // stall detection: a silent peer holding requests is dropped and may come back
        for p in peers
            .iter_mut()
            .filter(|p| p.connected && p.kind == Kind::Silent)
        {
            if p.queue.is_empty() {
                p.idle = 0;
            } else {
                p.idle += 1;
                if p.idle > 25 {
                    dl.remove_peer(&p.id);
                    p.connected = false;
                    p.queue.clear();
                }
            }
        }
    }
    totals.ticks += tick as u64;

    // Every piece the manager claims is on disk and correct.
    assert!(
        fx.matches_disk(&dl),
        "world {seed}: a piece marked done differs from the payload"
    );
    for i in 0..n {
        if dl.have().get(i) {
            let on_disk = fx.storage().read_piece(i).unwrap();
            assert!(
                fx.info().verify_piece(i, &on_disk),
                "world {seed}: piece {i} fails its hash on disk"
            );
        }
    }
    for p in &peers {
        if p.honest_source() {
            assert!(
                !dl.is_banned(&p.id),
                "world {seed}: honest peer {:?} was banned",
                p.kind
            );
        }
    }
    if expect_done {
        assert!(dl.is_complete(), "world {seed}: an honest source existed but the download stopped at {} of {n} pieces after {tick} ticks", dl.have().count());
    }
    if dl.is_complete() {
        totals.completed += 1;
    }
    totals.rejected_pieces += dl.stats.rejected_pieces;
    totals.unrequested += dl.stats.unrequested_blocks;
    totals.invalid += dl.stats.invalid_blocks;
    totals.duplicate += dl.stats.duplicate_blocks;
}

fn check_request(fx: &Fixture, r: &BlockRequest, p: &SimPeer) {
    let info = fx.info();
    let piece = r.index as usize;
    let plen = info
        .piece_len_at(piece)
        .expect("request names a real piece");
    assert!(
        p.bits.get(piece),
        "asked a peer for a piece it does not have"
    );
    assert_eq!(r.begin % BLOCK_SIZE, 0, "misaligned request");
    assert!(r.length > 0 && r.length <= BLOCK_SIZE, "bad request length");
    assert!(
        r.begin as u64 + r.length as u64 <= plen,
        "request runs past the piece"
    );
    let expected = (plen - r.begin as u64).min(BLOCK_SIZE as u64) as u32;
    assert_eq!(r.length, expected, "request length is not the block length");
    assert!(
        !p.queue
            .iter()
            .any(|q| q.index == r.index && q.begin == r.begin),
        "same block requested twice from one peer"
    );
}

fn junk(
    dl: &mut Download,
    fx: &Fixture,
    id: &PeerId,
    queue: &VecDeque<BlockRequest>,
    rng: &mut ChaCha8Rng,
) {
    let n = fx.info().num_pieces() as u32;
    let index = rng.gen_range(0..n + 2);
    let mut begin = if rng.gen_bool(0.5) {
        rng.gen_range(0..4) * BLOCK_SIZE
    } else {
        rng.gen_range(0..PL as u32 + BLOCK_SIZE)
    };
    // Junk that happened to answer a real request would be corrupt data from that
    // peer, which is a different fault; keep this one purely unsolicited.
    if queue.iter().any(|q| q.index == index && q.begin == begin) {
        begin += 1;
    }
    let len = rng.gen_range(0..=BLOCK_SIZE as usize + 100);
    let data: Vec<u8> = (0..len).map(|_| rng.gen()).collect();
    // Whatever this is, it must not be stored as a good block unless it happens to be
    // a block the manager asked this peer for, which random junk never exactly matches.
    let before = dl.have().count();
    let res = dl.on_block(id, index, begin, &data).unwrap();
    assert!(
        !matches!(res.kind, BlockKind::PieceVerified { .. }),
        "junk completed a piece"
    );
    assert!(dl.have().count() >= before);
}

#[test]
fn seeded_worlds_never_accept_bad_data_and_finish_when_an_honest_source_exists() {
    let mut totals = Totals::default();
    for seed in 0..WORLDS {
        world(seed, &mut totals);
    }
    println!(
        "simulation: {} worlds (seeds 0 to {}), {} had an honest source and all of those completed, {} completed in total",
        totals.worlds,
        WORLDS - 1,
        totals.completion_expected,
        totals.completed
    );
    println!(
        "simulation: {} pieces rejected by hash, {} corrupt peers banned, {} unrequested blocks refused, {} invalid blocks refused, {} duplicate blocks ignored, {} ticks in all",
        totals.rejected_pieces, totals.bans, totals.unrequested, totals.invalid, totals.duplicate, totals.ticks
    );
    assert_eq!(totals.worlds, WORLDS);
    assert!(
        totals.rejected_pieces > 0,
        "the worlds should include corrupt data"
    );
    assert!(
        totals.bans > 0,
        "some corrupting peer should have been banned"
    );
    assert!(
        totals.unrequested + totals.invalid > 0,
        "spammers should have sent junk"
    );
}
