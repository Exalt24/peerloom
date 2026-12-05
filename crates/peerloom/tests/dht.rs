//! DHT nodes over UDP on 127.0.0.1.

use peerloom::dht::{Mode, Node, QueryError, MAX_PEERS_PER_HASH};
use peerloom::dht_sim::{run, SimConfig};
use peerloom::krpc::{Body, Message, Query, ERR_METHOD_UNKNOWN, ERR_PROTOCOL};
use std::net::{SocketAddrV4, UdpSocket};
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

fn id(n: u8) -> [u8; 20] {
    [n; 20]
}

fn node(n: u8) -> Node {
    Node::spawn(id(n), n as u64 * 1000, Duration::from_millis(300)).unwrap()
}

fn token_from(reply: &Message) -> Vec<u8> {
    match &reply.body {
        Body::Response { reply, .. } => reply.token.clone().expect("token in get_peers reply"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn ping_find_node_get_peers_and_announce_work_between_two_nodes() {
    let (a, b) = (node(1), node(2));
    assert!(
        matches!(a.query(b.addr, Query::Ping).unwrap().body, Body::Response { id: i, .. } if i == id(2))
    );
    // b learned a from the ping
    let found = a.query(b.addr, Query::FindNode { target: id(9) }).unwrap();
    let Body::Response { reply, .. } = found.body else {
        panic!()
    };
    assert!(reply.nodes.iter().any(|c| c.id == id(1)));

    let ih = [7u8; 20];
    let first = a.query(b.addr, Query::GetPeers { info_hash: ih }).unwrap();
    let token = token_from(&first);
    let ann = a
        .query(
            b.addr,
            Query::AnnouncePeer {
                info_hash: ih,
                port: 6881,
                implied_port: false,
                token,
            },
        )
        .unwrap();
    assert!(matches!(ann.body, Body::Response { .. }));
    assert_eq!(
        b.stored_peers(&ih),
        vec![SocketAddrV4::new("127.0.0.1".parse().unwrap(), 6881)]
    );

    let again = a.query(b.addr, Query::GetPeers { info_hash: ih }).unwrap();
    let Body::Response { reply, .. } = again.body else {
        panic!()
    };
    assert_eq!(reply.values.len(), 1);
    assert_eq!(reply.values[0].port(), 6881);
}

#[test]
fn announce_with_a_wrong_or_expired_token_is_refused() {
    let (a, b) = (node(1), node(2));
    let ih = [7u8; 20];
    let bad = a.query(
        b.addr,
        Query::AnnouncePeer {
            info_hash: ih,
            port: 1,
            implied_port: false,
            token: vec![1, 2, 3],
        },
    );
    assert!(
        matches!(bad, Err(QueryError::Remote { code: 203, .. })),
        "{bad:?}"
    );
    assert!(b.stored_peers(&ih).is_empty());
    assert_eq!(b.stats().bad_tokens.load(Relaxed), 1);

    let token = token_from(&a.query(b.addr, Query::GetPeers { info_hash: ih }).unwrap());
    let announce = |t: &[u8]| {
        a.query(
            b.addr,
            Query::AnnouncePeer {
                info_hash: ih,
                port: 5000,
                implied_port: false,
                token: t.to_vec(),
            },
        )
    };
    b.rotate_secret(111);
    assert!(
        announce(&token).is_ok(),
        "the previous secret is still accepted"
    );
    b.rotate_secret(222);
    assert!(
        matches!(announce(&token), Err(QueryError::Remote { code: 203, .. })),
        "two rotations later the token is dead"
    );
}

#[test]
fn implied_port_stores_the_source_port_and_port_zero_is_refused() {
    let (a, b) = (node(1), node(2));
    let ih = [8u8; 20];
    let token = token_from(&a.query(b.addr, Query::GetPeers { info_hash: ih }).unwrap());
    a.query(
        b.addr,
        Query::AnnouncePeer {
            info_hash: ih,
            port: 1234,
            implied_port: true,
            token: token.clone(),
        },
    )
    .unwrap();
    assert_eq!(
        b.stored_peers(&ih),
        vec![a.addr],
        "the UDP source port wins over the port field"
    );
    let zero = a.query(
        b.addr,
        Query::AnnouncePeer {
            info_hash: [9; 20],
            port: 0,
            implied_port: false,
            token,
        },
    );
    assert!(matches!(zero, Err(QueryError::Remote { code: 203, .. })));
}

#[test]
fn the_peer_store_is_capped_per_info_hash() {
    let (a, b) = (node(1), node(2));
    let ih = [5u8; 20];
    let token = token_from(&a.query(b.addr, Query::GetPeers { info_hash: ih }).unwrap());
    for p in 1..=(MAX_PEERS_PER_HASH as u16 + 6) {
        a.query(
            b.addr,
            Query::AnnouncePeer {
                info_hash: ih,
                port: p,
                implied_port: false,
                token: token.clone(),
            },
        )
        .unwrap();
    }
    let stored = b.stored_peers(&ih);
    assert_eq!(stored.len(), MAX_PEERS_PER_HASH);
    assert_eq!(stored.last().unwrap().port(), MAX_PEERS_PER_HASH as u16 + 6);
    assert_eq!(stored.first().unwrap().port(), 7, "the oldest were dropped");
}

fn raw_exchange(to: SocketAddrV4, bytes: &[u8]) -> Option<Message> {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    s.send_to(bytes, to).unwrap();
    let mut buf = [0u8; 2048];
    let n = s.recv(&mut buf).ok()?;
    Message::decode(&buf[..n]).ok()
}

#[test]
fn malformed_and_unknown_queries_get_errors_and_garbage_gets_nothing() {
    let b = node(2);
    // short node id
    let r = raw_exchange(b.addr, b"d1:ad2:id3:abce1:q4:ping1:t2:aa1:y1:qe").unwrap();
    assert!(matches!(r.body, Body::Error { code, .. } if code == ERR_PROTOCOL));
    // unknown method
    let r = raw_exchange(
        b.addr,
        b"d1:ad2:id20:abcdefghij0123456789e1:q3:foo1:t2:aa1:y1:qe",
    )
    .unwrap();
    assert!(matches!(r.body, Body::Error { code, .. } if code == ERR_METHOD_UNKNOWN));
    // not bencode at all, and a bad response: no answer
    assert!(raw_exchange(b.addr, b"\x00\x01garbage").is_none());
    assert!(raw_exchange(b.addr, b"d1:rd2:id3:abce1:t2:aa1:y1:re").is_none());
    assert!(b.stats().bad_packets.load(Relaxed) >= 3);
    // and it still serves
    let a = node(1);
    assert!(a.query(b.addr, Query::Ping).is_ok());
}

#[test]
fn an_unsolicited_response_does_not_disturb_the_node() {
    let b = node(2);
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let evil = Message {
        tid: vec![0, 1],
        body: Body::Response {
            id: id(66),
            reply: Default::default(),
        },
    };
    s.send_to(&evil.encode(), b.addr).unwrap();
    let a = node(1);
    // b is still healthy and a lookup through it works
    assert!(a.query(b.addr, Query::Ping).is_ok());
}

#[test]
fn a_node_with_no_contacts_returns_an_empty_lookup() {
    let a = node(1);
    let r = a.lookup(id(3), Mode::FindNode);
    assert!(r.closest.is_empty());
    assert_eq!(r.rounds, 0);
}

#[test]
fn a_lookup_across_a_small_network_finds_every_node_and_an_announced_peer() {
    let report = run(&SimConfig::new(24, 7)).unwrap();
    println!("{}", report.render());
    assert_eq!(report.find_ok, report.find_total);
    assert_eq!(report.peers_ok, report.peers_total);
    assert!(
        report.rounds_max as f64 <= 2.0 * report.log2_n,
        "rounds {} vs log2 n {}",
        report.rounds_max,
        report.log2_n
    );
}

#[test]
fn lookups_still_converge_with_a_quarter_of_the_nodes_stopped() {
    let mut cfg = SimConfig::new(40, 11);
    cfg.dead_percent = 25;
    cfg.find_lookups = 30;
    cfg.infohashes = 4;
    cfg.peer_lookups_per_hash = 3;
    cfg.rpc_timeout = Duration::from_millis(100);
    let report = run(&cfg).unwrap();
    println!("{}", report.render());
    assert!(
        report.find_ok * 100 >= report.find_total * 90,
        "{}",
        report.render()
    );
    assert!(
        report.peers_ok * 100 >= report.peers_total * 90,
        "{}",
        report.render()
    );
}
