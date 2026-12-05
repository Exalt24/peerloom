//! Tracker announce over real sockets on 127.0.0.1: the HTTP and UDP clients against stand-in
//! trackers that behave and trackers that do not, then a download whose peers all came from a tracker.

use peerloom::seeder::{Fault, Seeder, SeederConfig};
use peerloom::swarm::{download, peer_id_for, LeechConfig};
use peerloom::testkit::{fixture, Fixture};
use peerloom::tracker::{
    announce, discover, http_announce, parse_announce_body, udp_announce, AnnounceRequest,
    Announcer, Event, Tracker, TrackerError, TrackerFault, MAX_BODY,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::Ordering::Relaxed;
use std::thread;
use std::time::Duration;

const HASH: [u8; 20] = [0x5a; 20];
const WAIT: Duration = Duration::from_secs(3);

fn req(label: &str, port: u16, left: u64, event: Event) -> AnnounceRequest {
    AnnounceRequest::new(HASH, peer_id_for(label), port, left, event)
}

fn v4(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new([127, 0, 0, 1].into(), port)
}

fn tracker(fault: TrackerFault) -> Tracker {
    Tracker::start_loopback(fault).unwrap()
}

/// One canned reply for one connection, then close.
fn raw_http_server(reply: Vec<u8>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/announce", l.local_addr().unwrap());
    thread::spawn(move || {
        if let Ok((mut c, _)) = l.accept() {
            let mut buf = [0u8; 2048];
            let _ = c.read(&mut buf);
            let _ = c.write_all(&reply);
        }
    });
    url
}

fn ok_body() -> Vec<u8> {
    b"d8:completei1e10:incompletei0e8:intervali60e5:peers6:\x7f\x00\x00\x01\x1a\xe1e".to_vec()
}

// ---- HTTP -----------------------------------------------------------------------------------

#[test]
fn http_two_peers_find_each_other_and_stopped_removes_one() {
    let t = tracker(TrackerFault::None);
    let url = t.announce_url();
    let a = http_announce(&url, &req("alice", 7001, 0, Event::Started), WAIT).unwrap();
    assert!(a.peers.is_empty());
    assert_eq!((a.complete, a.incomplete), (Some(1), Some(0)));
    assert_eq!(a.interval, 60);

    let b = http_announce(&url, &req("bob", 7002, 500, Event::Started), WAIT).unwrap();
    assert_eq!(b.peers, vec![v4(7001)]);
    assert_eq!((b.complete, b.incomplete), (Some(1), Some(1)));

    let a2 = http_announce(&url, &req("alice", 7001, 0, Event::None), WAIT).unwrap();
    assert_eq!(
        a2.peers,
        vec![v4(7002)],
        "alice must not be told about herself"
    );

    http_announce(&url, &req("alice", 7001, 0, Event::Stopped), WAIT).unwrap();
    assert_eq!(t.peers_for(&HASH), vec![v4(7002)]);
    let b2 = http_announce(&url, &req("bob", 7002, 500, Event::None), WAIT).unwrap();
    assert!(b2.peers.is_empty());
}

#[test]
fn http_swarms_for_different_hashes_do_not_mix() {
    let t = tracker(TrackerFault::None);
    let url = t.announce_url();
    http_announce(&url, &req("alice", 7001, 0, Event::Started), WAIT).unwrap();
    let mut other = req("bob", 7002, 0, Event::Started);
    other.info_hash = [0x11; 20];
    assert!(http_announce(&url, &other, WAIT).unwrap().peers.is_empty());
}

#[test]
fn http_a_binary_info_hash_arrives_intact() {
    // Every byte value, including 0x00, 0x20, 0x25 and 0xff, in one hash.
    let mut hash = [0u8; 20];
    for (i, b) in hash.iter_mut().enumerate() {
        *b = [0x00, 0x20, 0x25, 0xff, 0x7e, 0x80][i % 6];
    }
    let t = tracker(TrackerFault::None);
    let mut r = req("alice", 7001, 0, Event::Started);
    r.info_hash = hash;
    http_announce(&t.announce_url(), &r, WAIT).unwrap();
    assert_eq!(t.peers_for(&hash), vec![v4(7001)]);
}

#[test]
fn http_a_tracker_asked_for_the_dictionary_form_answers_with_it() {
    let t = tracker(TrackerFault::None);
    http_announce(
        &t.announce_url(),
        &req("alice", 7001, 0, Event::Started),
        WAIT,
    )
    .unwrap();
    let mut c = TcpStream::connect(t.http).unwrap();
    let hash = peerloom::tracker::pct_encode(&HASH);
    let id = peerloom::tracker::pct_encode(&peer_id_for("bob"));
    write!(
        c,
        "GET /announce?info_hash={hash}&peer_id={id}&port=7002&left=9&compact=0 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    c.read_to_end(&mut raw).unwrap();
    let body = &raw[raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..];
    assert!(
        body.windows(8).any(|w| w == b"5:peersl"),
        "dictionary form is a bencoded list"
    );
    assert_eq!(parse_announce_body(body).unwrap().peers, vec![v4(7001)]);
}

#[test]
fn http_a_failure_reason_surfaces_as_a_failure() {
    let t = tracker(TrackerFault::Failure("torrent not registered".into()));
    match http_announce(&t.announce_url(), &req("a", 7001, 0, Event::Started), WAIT) {
        Err(TrackerError::Failure(s)) => assert_eq!(s, "torrent not registered"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn http_the_server_names_what_was_wrong_with_a_bad_announce() {
    let t = tracker(TrackerFault::None);
    let mut c = TcpStream::connect(t.http).unwrap();
    write!(
        c,
        "GET /announce?info_hash=short&peer_id=x&port=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    c.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("failure reason"), "{text}");
    assert_eq!(t.stats.refused.load(Relaxed), 1);
}

#[test]
fn http_junk_a_500_a_huge_body_and_silence_are_each_refused_in_their_own_way() {
    let r = req("a", 7001, 0, Event::Started);
    let garbage = tracker(TrackerFault::Garbage);
    assert!(matches!(
        http_announce(&garbage.announce_url(), &r, WAIT),
        Err(TrackerError::Malformed(_))
    ));
    let broken = tracker(TrackerFault::ServerError);
    assert!(matches!(
        http_announce(&broken.announce_url(), &r, WAIT),
        Err(TrackerError::HttpStatus(500))
    ));
    let huge = tracker(TrackerFault::Oversize);
    assert!(matches!(
        http_announce(&huge.announce_url(), &r, WAIT),
        Err(TrackerError::BodyTooLarge)
    ));
    let silent = tracker(TrackerFault::Silent);
    assert!(matches!(
        http_announce(&silent.announce_url(), &r, Duration::from_millis(400)),
        Err(TrackerError::Timeout)
    ));
    let uneven = tracker(TrackerFault::CompactNotSix);
    assert!(matches!(
        http_announce(&uneven.announce_url(), &r, WAIT),
        Err(TrackerError::Malformed(_))
    ));
}

#[test]
fn http_a_404_and_a_dead_port_fail_without_hanging() {
    let t = tracker(TrackerFault::None);
    let wrong_path = format!("http://{}/scrape", t.http);
    assert!(matches!(
        http_announce(&wrong_path, &req("a", 7001, 0, Event::Started), WAIT),
        Err(TrackerError::HttpStatus(404))
    ));
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let started = std::time::Instant::now();
    assert!(http_announce(
        &format!("http://{dead}/announce"),
        &req("a", 7001, 0, Event::Started),
        WAIT
    )
    .is_err());
    // Windows takes about two seconds to report a refused connection; the call timeout is three.
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[test]
fn http_the_client_reads_chunked_eof_terminated_and_content_length_bodies() {
    let body = ok_body();
    let r = req("a", 7001, 0, Event::Started);

    let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    let (first, rest) = body.split_at(10);
    chunked.extend_from_slice(format!("{:x}\r\n", first.len()).as_bytes());
    chunked.extend_from_slice(first);
    chunked.extend_from_slice(b"\r\n");
    chunked.extend_from_slice(format!("{:x}\r\n", rest.len()).as_bytes());
    chunked.extend_from_slice(rest);
    chunked.extend_from_slice(b"\r\n0\r\n\r\n");
    let got = http_announce(&raw_http_server(chunked), &r, WAIT).unwrap();
    assert_eq!(got.peers, vec![v4(6881)]);

    let mut eof = b"HTTP/1.0 200 OK\r\n\r\n".to_vec();
    eof.extend_from_slice(&body);
    assert_eq!(
        http_announce(&raw_http_server(eof), &r, WAIT)
            .unwrap()
            .peers,
        vec![v4(6881)]
    );

    let mut sized =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    sized.extend_from_slice(&body);
    assert_eq!(
        http_announce(&raw_http_server(sized), &r, WAIT)
            .unwrap()
            .peers,
        vec![v4(6881)]
    );
}

#[test]
fn http_a_body_cut_short_or_a_lying_length_is_refused() {
    let r = req("a", 7001, 0, Event::Started);
    let body = ok_body();
    let mut short = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        body.len() + 20
    )
    .into_bytes();
    short.extend_from_slice(&body);
    assert!(matches!(
        http_announce(&raw_http_server(short), &r, WAIT),
        Err(TrackerError::Malformed(_))
    ));
    let big = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        MAX_BODY + 1
    )
    .into_bytes();
    assert!(matches!(
        http_announce(&raw_http_server(big), &r, WAIT),
        Err(TrackerError::BodyTooLarge)
    ));
    assert!(matches!(
        http_announce(
            &raw_http_server(b"SMTP 220 hello\r\n\r\n".to_vec()),
            &r,
            WAIT
        ),
        Err(TrackerError::Malformed(_))
    ));
}

/// A reply with no length: `body_len` filler bytes after the head, then the socket is held open for `hold`.
fn raw_http_endless(body_len: usize, hold: Duration) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/announce", l.local_addr().unwrap());
    thread::spawn(move || {
        if let Ok((mut c, _)) = l.accept() {
            let mut buf = [0u8; 2048];
            let _ = c.read(&mut buf);
            let _ = c.write_all(b"HTTP/1.0 200 OK\r\n\r\n");
            let chunk = vec![b'x'; 64 * 1024];
            let mut sent = 0;
            while sent < body_len {
                let n = chunk.len().min(body_len - sent);
                if c.write_all(&chunk[..n]).is_err() {
                    return;
                }
                sent += n;
            }
            thread::sleep(hold);
        }
    });
    url
}

#[test]
fn http_a_body_with_no_length_is_cut_off_at_the_cap() {
    let r = req("a", 7001, 0, Event::Started);
    // Three MiB and then silence: the client must stop at the cap, not wait for the timeout.
    let started = std::time::Instant::now();
    let url = raw_http_endless(3 * 1024 * 1024, Duration::from_secs(5));
    assert!(matches!(
        http_announce(&url, &r, WAIT),
        Err(TrackerError::BodyTooLarge)
    ));
    assert!(started.elapsed() < Duration::from_secs(2));
    // Just over the cap and then a close: refused as too large, not as junk.
    let url = raw_http_endless(MAX_BODY + 100, Duration::ZERO);
    assert!(matches!(
        http_announce(&url, &r, WAIT),
        Err(TrackerError::BodyTooLarge)
    ));
}

#[test]
fn http_an_https_url_is_refused_up_front() {
    let r = req("a", 7001, 0, Event::Started);
    assert!(matches!(
        announce("https://tracker.example/announce", &r, WAIT),
        Err(TrackerError::Unsupported(_))
    ));
}

// ---- UDP ------------------------------------------------------------------------------------

#[test]
fn udp_two_peers_find_each_other_and_stopped_removes_one() {
    let t = tracker(TrackerFault::None);
    let a = udp_announce(t.udp, &req("alice", 7001, 0, Event::Started), WAIT, 2).unwrap();
    assert!(a.peers.is_empty());
    let b = udp_announce(t.udp, &req("bob", 7002, 500, Event::Started), WAIT, 2).unwrap();
    assert_eq!(b.peers, vec![v4(7001)]);
    assert_eq!((b.complete, b.incomplete), (Some(1), Some(1)));
    assert_eq!(b.interval, 60);
    udp_announce(t.udp, &req("alice", 7001, 0, Event::Stopped), WAIT, 2).unwrap();
    assert_eq!(t.peers_for(&HASH), vec![v4(7002)]);
    assert_eq!(t.stats.udp_connects.load(Relaxed), 3);
    assert_eq!(t.stats.udp_announces.load(Relaxed), 3);
}

#[test]
fn udp_an_announce_with_a_connection_id_nobody_issued_gets_an_error_packet() {
    let t = tracker(TrackerFault::None);
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.connect(t.udp).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    let mut p = Vec::new();
    p.extend_from_slice(&0xdead_beef_u64.to_be_bytes());
    p.extend_from_slice(&1u32.to_be_bytes());
    p.extend_from_slice(&777u32.to_be_bytes());
    p.extend_from_slice(&HASH);
    p.extend_from_slice(&peer_id_for("mallory"));
    p.extend_from_slice(&[0u8; 8 * 3]);
    p.extend_from_slice(&2u32.to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&(-1i32).to_be_bytes());
    p.extend_from_slice(&7003u16.to_be_bytes());
    assert_eq!(p.len(), 98);
    s.send(&p).unwrap();
    let mut buf = [0u8; 512];
    let n = s.recv(&mut buf).unwrap();
    assert_eq!(&buf[0..4], &3u32.to_be_bytes(), "action 3 is an error");
    assert_eq!(&buf[4..8], &777u32.to_be_bytes());
    assert!(String::from_utf8_lossy(&buf[8..n]).contains("connection"));
    assert!(
        t.peers_for(&HASH).is_empty(),
        "a refused announce must not register the peer"
    );
}

#[test]
fn udp_a_connect_with_the_wrong_protocol_id_is_not_answered_as_a_connect() {
    let t = tracker(TrackerFault::None);
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.connect(t.udp).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    let mut p = Vec::new();
    p.extend_from_slice(&0x1234_u64.to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&5u32.to_be_bytes());
    s.send(&p).unwrap();
    let mut buf = [0u8; 64];
    let n = s.recv(&mut buf).unwrap();
    assert_eq!(&buf[0..4], &3u32.to_be_bytes());
    assert!(n >= 8);
    assert_eq!(t.stats.udp_connects.load(Relaxed), 0);
}

#[test]
fn udp_a_failure_a_wrong_transaction_id_and_uneven_peers_are_refused() {
    let r = req("a", 7001, 0, Event::Started);
    let failing = tracker(TrackerFault::Failure("go away".into()));
    match udp_announce(failing.udp, &r, WAIT, 1) {
        Err(TrackerError::Failure(s)) => assert_eq!(s, "go away"),
        other => panic!("{other:?}"),
    }
    let wrong = tracker(TrackerFault::WrongTransaction);
    assert!(matches!(
        udp_announce(wrong.udp, &r, Duration::from_millis(150), 2),
        Err(TrackerError::Timeout)
    ));
    let uneven = tracker(TrackerFault::CompactNotSix);
    assert!(matches!(
        udp_announce(uneven.udp, &r, WAIT, 1),
        Err(TrackerError::Malformed(_))
    ));
}

#[test]
fn udp_lost_packets_are_retransmitted_up_to_the_try_limit() {
    let r = req("a", 7001, 0, Event::Started);
    let flaky = tracker(TrackerFault::DropFirst(1));
    let got = udp_announce(flaky.udp, &r, Duration::from_millis(200), 3).unwrap();
    assert!(got.peers.is_empty());
    let deaf = tracker(TrackerFault::DropFirst(1000));
    assert!(matches!(
        udp_announce(deaf.udp, &r, Duration::from_millis(100), 2),
        Err(TrackerError::Timeout)
    ));
    assert_eq!(deaf.stats.udp_connects.load(Relaxed), 0);
}

// ---- both schemes through one call, and several trackers -------------------------------------

#[test]
fn discover_merges_trackers_skips_our_own_address_and_survives_a_dead_one() {
    let t1 = tracker(TrackerFault::None);
    let t2 = tracker(TrackerFault::None);
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}/announce", l.local_addr().unwrap())
    };
    http_announce(
        &t1.announce_url(),
        &req("s1", 7001, 0, Event::Started),
        WAIT,
    )
    .unwrap();
    http_announce(
        &t1.announce_url(),
        &req("s2", 7002, 0, Event::Started),
        WAIT,
    )
    .unwrap();
    udp_announce(t2.udp, &req("s2", 7002, 0, Event::Started), WAIT, 2).unwrap();
    udp_announce(t2.udp, &req("s3", 7003, 0, Event::Started), WAIT, 2).unwrap();

    let urls = vec![dead.clone(), t1.announce_url(), t2.udp_url()];
    let found = discover(
        &urls,
        &req("me", 7100, 100, Event::Started),
        Some(v4(7003)),
        WAIT,
    );
    assert_eq!(found.peers.len(), 2, "{found:?}");
    assert!(found.peers.contains(&v4(7001)) && found.peers.contains(&v4(7002)));
    assert!(!found.peers.contains(&v4(7003)));
    assert_eq!(found.answered.len(), 3);
    assert!(found.answered[0].1.is_err());
    assert_eq!(found.answered[1].1, Ok(2));
    // t2 told us about s2 (already known) and s3 (our own address): nothing new.
    assert_eq!(found.answered[2].1, Ok(0));
}

#[test]
fn the_announcer_registers_on_start_and_leaves_on_stop_and_on_drop() {
    let t = tracker(TrackerFault::None);
    let urls = vec![t.announce_url(), t.udp_url()];
    let (mut a, first) = Announcer::start(urls.clone(), HASH, peer_id_for("seedX"), 7001, 0, WAIT);
    assert!(first.answered.iter().all(|(_, r)| r.is_ok()));
    assert_eq!(t.peers_for(&HASH), vec![v4(7001)]);
    a.stop();
    assert!(t.peers_for(&HASH).is_empty());

    {
        let _b = Announcer::start(urls, HASH, peer_id_for("seedY"), 7002, 0, WAIT);
        assert_eq!(t.peers_for(&HASH), vec![v4(7002)]);
    }
    assert!(
        t.peers_for(&HASH).is_empty(),
        "dropping the announcer sends stopped"
    );
}

// ---- a download whose peers all came from a tracker -----------------------------------------

fn seed(fx: &Fixture, label: &str, fault: Fault) -> Seeder {
    Seeder::start(
        SeederConfig {
            info: fx.info().clone(),
            info_hash: fx.info_hash(),
            root: fx.seed_root(),
            peer_id: peer_id_for(label),
            fault,
        },
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap()
}

fn leech_via(fx: &Fixture, urls: &[String]) -> peerloom::swarm::LeechReport {
    let me = peer_id_for("leecher");
    let found = discover(
        urls,
        &AnnounceRequest::new(
            fx.info_hash(),
            me,
            7999,
            fx.info().total_length,
            Event::Started,
        ),
        None,
        WAIT,
    );
    assert!(found.peers.len() >= 3, "tracker gave {found:?}");
    let peers: Vec<SocketAddr> = found.peers.into_iter().map(SocketAddr::V4).collect();
    let mut cfg = LeechConfig::new(fx.info().clone(), fx.info_hash(), fx.leech_root(), me);
    cfg.deadline = Duration::from_secs(60);
    cfg.stall_timeout = Duration::from_secs(2);
    download(cfg, peers).unwrap()
}

#[test]
fn a_leecher_that_knows_only_a_tracker_downloads_from_the_seeds_it_lists_and_bans_the_corrupt_one()
{
    for use_udp in [false, true] {
        let fx = fixture("tracker-e2e", 11, 3 * 1024 * 1024 + 123, 64 * 1024);
        let t = tracker(TrackerFault::None);
        let url = if use_udp {
            t.udp_url()
        } else {
            t.announce_url()
        };
        let seeds = [
            seed(&fx, "good1", Fault::None),
            seed(&fx, "good2", Fault::None),
            seed(
                &fx,
                "bad",
                Fault::Corrupt {
                    percent: 50,
                    seed: 3,
                },
            ),
        ];
        let mut announcers = Vec::new();
        for (i, s) in seeds.iter().enumerate() {
            let (a, d) = Announcer::start(
                vec![url.clone()],
                fx.info_hash(),
                peer_id_for(&format!("seed{i}")),
                s.addr.port(),
                0,
                WAIT,
            );
            assert!(d.answered[0].1.is_ok(), "{d:?}");
            announcers.push(a);
        }
        let rep = leech_via(&fx, &[url]);
        assert!(rep.complete, "{rep:?}");
        let on_disk = fx.storage().read_range(0, fx.payload.len()).unwrap();
        assert!(on_disk == fx.payload, "bytes differ from the payload");
        let bad = rep.peers.iter().find(|p| p.label == "bad").unwrap();
        assert!(
            bad.wasted_bytes > 0,
            "the corrupt seed was never asked for a piece"
        );
        assert_eq!(
            rep.peers.iter().map(|p| p.verified_bytes).sum::<u64>(),
            fx.info().total_length
        );
        drop(announcers);
        // The seeds left; only the leecher, which announced itself in discover, is still listed.
        assert_eq!(t.peers_for(&fx.info_hash()), vec![v4(7999)]);
    }
}
