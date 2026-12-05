//! The leecher and seeders over real sockets on 127.0.0.1.

use peerloom::metadata::fetch_metadata;
use peerloom::seeder::{Fault, Seeder, SeederConfig};
use peerloom::swarm::{download, peer_id_for, LeechConfig};
use peerloom::testkit::{fixture, Fixture};
use peerloom::wire::{FrameDecoder, Handshake, Message};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

const PL: u64 = 64 * 1024;

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn seed(fx: &Fixture, label: &str, fault: Fault) -> Seeder {
    Seeder::start(
        SeederConfig {
            info: fx.info().clone(),
            info_hash: fx.info_hash(),
            root: fx.seed_root(),
            peer_id: peer_id_for(label),
            fault,
        },
        loopback(),
    )
    .unwrap()
}

fn leech_cfg(fx: &Fixture) -> LeechConfig {
    let mut c = LeechConfig::new(
        fx.info().clone(),
        fx.info_hash(),
        fx.leech_root(),
        peer_id_for("leecher"),
    );
    c.deadline = Duration::from_secs(60);
    c.stall_timeout = Duration::from_secs(2);
    c
}

fn assert_payload_on_disk(fx: &Fixture) {
    let st = fx.storage();
    let all = st.read_range(0, fx.payload.len()).unwrap();
    assert!(
        all == fx.payload,
        "downloaded bytes differ from the payload"
    );
}

#[test]
fn downloads_a_multi_file_payload_from_one_seed() {
    let fx = fixture("swarm-one", 1, 3 * 1024 * 1024 + 777, PL);
    let s = seed(&fx, "seed1", Fault::None);
    let rep = download(leech_cfg(&fx), vec![s.addr]).unwrap();
    assert!(rep.complete);
    assert_eq!(rep.rejected_pieces, 0);
    assert_eq!(rep.peers[0].verified_bytes, fx.info().total_length);
    assert_payload_on_disk(&fx);
}

#[test]
fn survives_a_corrupt_seed_and_a_seed_that_drops_mid_piece() {
    let fx = fixture("swarm-faults", 2, 6 * 1024 * 1024, PL);
    let good1 = seed(&fx, "good1", Fault::None);
    let good2 = seed(&fx, "good2", Fault::None);
    let corrupt = seed(
        &fx,
        "corrupt",
        Fault::Corrupt {
            percent: 40,
            seed: 5,
        },
    );
    let dropper = seed(&fx, "dropper", Fault::DropMidPiece { after_blocks: 20 });
    let addrs = vec![good1.addr, good2.addr, corrupt.addr, dropper.addr];
    let rep = download(leech_cfg(&fx), addrs).unwrap();
    assert!(rep.complete, "{rep:?}");
    assert_payload_on_disk(&fx);

    let by = |l: &str| rep.peers.iter().find(|p| p.label == l).unwrap().clone();
    // The corrupt seed may only be credited for pieces it does not corrupt.
    let clean_bytes: u64 = (0..fx.info().num_pieces())
        .filter(|i| {
            !peerloom::seeder::piece_is_corrupted(
                Fault::Corrupt {
                    percent: 40,
                    seed: 5,
                },
                *i as u32,
            )
        })
        .map(|i| fx.info().piece_len_at(i).unwrap())
        .sum();
    assert!(by("corrupt").verified_bytes <= clean_bytes);
    assert!(
        rep.rejected_pieces > 0,
        "the corrupt seed was asked for pieces"
    );
    assert!(by("corrupt").wasted_bytes > 0);
    assert!(corrupt.stats.corrupt_blocks_sent.load(Relaxed) > 0);
    assert!(dropper.stats.drops_injected.load(Relaxed) > 0);
    assert!(by("dropper").sessions_lost > 0);
    let credited: u64 = rep.peers.iter().map(|p| p.verified_bytes).sum();
    assert_eq!(credited, fx.info().total_length);
}

#[test]
fn a_seed_that_only_corrupts_gets_banned_and_the_download_fails_cleanly() {
    let fx = fixture("swarm-onlybad", 3, 2 * 1024 * 1024, PL);
    let bad = seed(
        &fx,
        "allbad",
        Fault::Corrupt {
            percent: 100,
            seed: 1,
        },
    );
    let mut cfg = leech_cfg(&fx);
    cfg.deadline = Duration::from_secs(20);
    let rep = download(cfg, vec![bad.addr]).unwrap();
    assert!(!rep.complete);
    assert!(rep.peers[0].banned);
    assert_eq!(rep.peers[0].verified_bytes, 0);
    assert_eq!(rep.downloaded_pieces, 0);
}

#[test]
fn resumes_from_partial_state_and_drops_a_piece_damaged_on_disk() {
    let fx = fixture("swarm-resume", 4, 4 * 1024 * 1024, PL);
    let s = seed(&fx, "seed1", Fault::None);
    let mut first = leech_cfg(&fx);
    first.stop_after_new_pieces = Some(10);
    let r1 = download(first, vec![s.addr]).unwrap();
    assert!(!r1.complete);
    assert!(r1.downloaded_pieces >= 10);
    let have_after_first = r1.downloaded_pieces;

    // Damage one piece the state file claims is done.
    let st = fx.storage();
    let (have, _) = st.recover(&fx.info_hash());
    let victim = (0..fx.info().num_pieces()).find(|i| have.get(*i)).unwrap();
    st.write_piece(
        victim,
        &vec![0xAB; fx.info().piece_len_at(victim).unwrap() as usize],
    )
    .unwrap();

    let r2 = download(leech_cfg(&fx), vec![s.addr]).unwrap();
    assert!(r2.complete);
    assert_eq!(r2.dropped_on_resume, 1);
    assert_eq!(r2.resumed_pieces, have_after_first - 1);
    assert_eq!(
        r2.resumed_pieces + r2.downloaded_pieces,
        fx.info().num_pieces()
    );
    assert_payload_on_disk(&fx);
}

fn raw_connect(s: &Seeder, fx: &Fixture) -> TcpStream {
    let mut c = TcpStream::connect(s.addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    Handshake::new(fx.info_hash(), peer_id_for("rawclient"), false, false)
        .write_to(&mut c)
        .unwrap();
    Handshake::read_from(&mut c).unwrap();
    c
}

fn closed_by_peer(c: &mut TcpStream) -> bool {
    let mut buf = [0u8; 65536];
    loop {
        match c.read(&mut buf) {
            Ok(0) => return true,
            Ok(_) => continue,
            Err(_) => return false,
        }
    }
}

#[test]
fn the_seeder_closes_on_an_oversize_block_request() {
    let fx = fixture("seed-oversize-req", 5, PL * 2, PL);
    let s = seed(&fx, "seed1", Fault::None);
    let mut c = raw_connect(&s, &fx);
    c.write_all(&Message::Interested.encode()).unwrap();
    c.write_all(
        &Message::Request {
            index: 0,
            begin: 0,
            length: 32 * 1024,
        }
        .encode(),
    )
    .unwrap();
    assert!(closed_by_peer(&mut c));
    assert_eq!(s.stats.violations.load(Relaxed), 1);
    assert_eq!(s.stats.blocks_served.load(Relaxed), 0);
}

#[test]
fn the_seeder_closes_on_out_of_range_requests() {
    let fx = fixture("seed-range", 6, PL * 2, PL);
    let s = seed(&fx, "seed1", Fault::None);
    for (index, begin, length) in [
        (99u32, 0u32, 16384u32),
        (0, PL as u32, 16384),
        (0, 60_000, 16384),
        (0, 0, 0),
    ] {
        let mut c = raw_connect(&s, &fx);
        c.write_all(&Message::Interested.encode()).unwrap();
        c.write_all(
            &Message::Request {
                index,
                begin,
                length,
            }
            .encode(),
        )
        .unwrap();
        assert!(closed_by_peer(&mut c), "{index} {begin} {length}");
    }
    assert_eq!(s.stats.violations.load(Relaxed), 4);
}

#[test]
fn the_seeder_closes_on_an_oversize_frame_without_reading_it() {
    let fx = fixture("seed-bigframe", 7, PL * 2, PL);
    let s = seed(&fx, "seed1", Fault::None);
    let mut c = raw_connect(&s, &fx);
    c.write_all(&(1_000_000_000u32).to_be_bytes()).unwrap();
    assert!(closed_by_peer(&mut c));
    assert_eq!(s.stats.violations.load(Relaxed), 1);
}

#[test]
fn the_seeder_ignores_requests_until_unchoked_and_then_serves_a_valid_one() {
    let fx = fixture("seed-valid", 8, PL * 2, PL);
    let s = seed(&fx, "seed1", Fault::None);
    let mut c = raw_connect(&s, &fx);
    // not interested yet, so this request is ignored and nothing comes back for it
    c.write_all(
        &Message::Request {
            index: 0,
            begin: 0,
            length: 16384,
        }
        .encode(),
    )
    .unwrap();
    c.write_all(&Message::Interested.encode()).unwrap();
    c.write_all(
        &Message::Request {
            index: 1,
            begin: 0,
            length: 16384,
        }
        .encode(),
    )
    .unwrap();
    let mut dec = FrameDecoder::new(1 << 20);
    let mut buf = [0u8; 65536];
    let mut pieces = Vec::new();
    while pieces.is_empty() {
        let k = c.read(&mut buf).unwrap();
        dec.push(&buf[..k]);
        while let Some(m) = dec.next_message().unwrap() {
            if let Message::Piece { index, begin, data } = m {
                pieces.push((index, begin, data));
            }
        }
    }
    assert_eq!(pieces.len(), 1);
    assert_eq!((pieces[0].0, pieces[0].1), (1, 0));
    assert_eq!(pieces[0].2, fx.block(1, 0, 16384));
}

#[test]
fn a_handshake_for_another_info_hash_is_dropped() {
    let fx = fixture("seed-wronghash", 9, PL * 2, PL);
    let s = seed(&fx, "seed1", Fault::None);
    let mut c = TcpStream::connect(s.addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    Handshake::new([9; 20], peer_id_for("rawclient"), false, false)
        .write_to(&mut c)
        .unwrap();
    assert!(closed_by_peer(&mut c));
}

#[test]
fn a_seeder_will_not_start_on_a_payload_with_a_bad_piece() {
    let fx = fixture("seed-badpayload", 10, PL * 4, PL);
    let path = fx.seed_root().join("payload").join("a").join("one.bin");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[100] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    let r = Seeder::start(
        SeederConfig {
            info: fx.info().clone(),
            info_hash: fx.info_hash(),
            root: fx.seed_root(),
            peer_id: peer_id_for("seed1"),
            fault: Fault::None,
        },
        loopback(),
    );
    assert!(r.is_err());
}

#[test]
fn metadata_is_fetched_from_a_peer_and_checked_against_the_info_hash() {
    let fx = fixture("meta", 11, PL * 6, PL);
    let s = seed(&fx, "seed1", Fault::None);
    let got = fetch_metadata(
        s.addr,
        fx.info_hash(),
        peer_id_for("magnet"),
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(&got, fx.info());
    // asking for a hash the peer does not serve fails at the handshake
    assert!(fetch_metadata(
        s.addr,
        [3; 20],
        peer_id_for("magnet"),
        Duration::from_secs(2)
    )
    .is_err());
}
