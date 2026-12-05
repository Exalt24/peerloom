//! A DHT node (BEP 5): KRPC over UDP, a Kademlia routing table, a peer store
//! guarded by announce tokens, and an iterative lookup that queries three nodes
//! per round and stops when the eight closest nodes it knows have all answered.
//!
//! Every node binds 127.0.0.1 on an ephemeral port. Contacts are inserted into
//! the routing table when a message arrives from them, which is what the BEP
//! describes; the questionable-node ping step is not implemented.

use crate::krpc::{self, Body, Message, Query, Reply};
use crate::routing::{distance, Contact, Insert, NodeId, RoutingTable, K};
use peerloom_core::hex;
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Nodes asked per lookup round.
pub const ALPHA: usize = 3;
pub const MAX_PEERS_PER_HASH: usize = 64;
pub const MAX_HASHES: usize = 1024;
pub const VALUES_PER_REPLY: usize = 50;

#[derive(Debug, Default)]
pub struct DhtStats {
    pub queries_received: AtomicU64,
    pub queries_sent: AtomicU64,
    pub bad_packets: AtomicU64,
    pub bad_tokens: AtomicU64,
    pub announces_stored: AtomicU64,
}

struct Secrets {
    current: [u8; 8],
    previous: [u8; 8],
}

struct PeerStore {
    by_hash: HashMap<[u8; 20], VecDeque<SocketAddrV4>>,
}

type Pending = Mutex<HashMap<Vec<u8>, Sender<(Message, SocketAddrV4)>>>;

struct Inner {
    id: NodeId,
    socket: UdpSocket,
    table: Mutex<RoutingTable>,
    store: Mutex<PeerStore>,
    secrets: Mutex<Secrets>,
    pending: Pending,
    next_tid: AtomicU16,
    stop: AtomicBool,
    stats: DhtStats,
    rpc_timeout: Duration,
}

pub struct Node {
    inner: Arc<Inner>,
    pub id: NodeId,
    pub addr: SocketAddrV4,
    thread: Option<JoinHandle<()>>,
}

#[derive(Debug, Clone, Default)]
pub struct LookupResult {
    /// Nodes that answered, nearest to the target first (at most `K`).
    pub closest: Vec<Contact>,
    pub peers: Vec<SocketAddrV4>,
    /// Query rounds until the lookup converged.
    pub rounds: usize,
    /// Depth, counted in queries from the starting table, of the nearest node found.
    pub hops: usize,
    pub queries: usize,
    pub failures: usize,
    tokens: HashMap<NodeId, (Contact, Vec<u8>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    FindNode,
    GetPeers,
}

fn ip_octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

fn make_token(secret: &[u8; 8], ip: IpAddr) -> Vec<u8> {
    let mut h = Sha1::new();
    h.update(secret);
    h.update(ip_octets(ip));
    h.finalize()[..8].to_vec()
}

fn v4(addr: SocketAddr) -> Option<SocketAddrV4> {
    match addr {
        SocketAddr::V4(a) => Some(a),
        SocketAddr::V6(_) => None,
    }
}

impl Node {
    /// Start a node with id `id`. `secret_seed` seeds the token secret so runs repeat.
    pub fn spawn(id: NodeId, secret_seed: u64, rpc_timeout: Duration) -> io::Result<Node> {
        let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
        socket.set_read_timeout(Some(Duration::from_millis(30)))?;
        let addr = v4(socket.local_addr()?).expect("bound to IPv4");
        let inner = Arc::new(Inner {
            id,
            socket,
            table: Mutex::new(RoutingTable::new(id)),
            store: Mutex::new(PeerStore {
                by_hash: HashMap::new(),
            }),
            secrets: Mutex::new(Secrets {
                current: secret_seed.to_be_bytes(),
                previous: secret_seed.wrapping_add(1).to_be_bytes(),
            }),
            pending: Mutex::new(HashMap::new()),
            next_tid: AtomicU16::new(secret_seed as u16),
            stop: AtomicBool::new(false),
            stats: DhtStats::default(),
            rpc_timeout,
        });
        let worker = inner.clone();
        let thread = thread::spawn(move || worker.receive_loop());
        Ok(Node {
            inner,
            id,
            addr,
            thread: Some(thread),
        })
    }

    pub fn stats(&self) -> &DhtStats {
        &self.inner.stats
    }

    pub fn table_len(&self) -> usize {
        self.inner.table.lock().unwrap().len()
    }

    pub fn contact(&self) -> Contact {
        Contact {
            id: self.id,
            addr: self.addr,
        }
    }

    pub fn stored_peers(&self, info_hash: &[u8; 20]) -> Vec<SocketAddrV4> {
        self.inner
            .store
            .lock()
            .unwrap()
            .by_hash
            .get(info_hash)
            .map(|d| d.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Replace the token secret; the old one stays valid for one more rotation.
    pub fn rotate_secret(&self, new_seed: u64) {
        let mut s = self.inner.secrets.lock().unwrap();
        s.previous = s.current;
        s.current = new_seed.to_be_bytes();
    }

    /// One RPC to `to`, waiting up to the node's RPC timeout.
    pub fn query(&self, to: SocketAddrV4, query: Query) -> Result<Message, QueryError> {
        self.inner.rpc(to, query)
    }

    /// Join the network through `bootstrap`: learn its contacts, then look up our own id.
    pub fn join(&self, bootstrap: SocketAddrV4) -> Result<(), QueryError> {
        // A bootstrap node can miss one datagram when many nodes start at once, so ask up to three times.
        let mut last = None;
        for _ in 0..3 {
            match self
                .inner
                .rpc(bootstrap, Query::FindNode { target: self.id })
            {
                Ok(_) => {
                    last = None;
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        if let Some(e) = last {
            return Err(e);
        }
        self.lookup(self.id, Mode::FindNode);
        Ok(())
    }

    pub fn lookup(&self, target: NodeId, mode: Mode) -> LookupResult {
        self.inner.lookup(target, mode)
    }

    /// Find the nodes closest to `info_hash` and announce `port` to them. Returns how many accepted.
    pub fn announce(&self, info_hash: [u8; 20], port: u16) -> usize {
        let found = self.inner.lookup(info_hash, Mode::GetPeers);
        let mut accepted = 0;
        for c in &found.closest {
            let Some((_, token)) = found.tokens.get(&c.id) else {
                continue;
            };
            let q = Query::AnnouncePeer {
                info_hash,
                port,
                implied_port: false,
                token: token.clone(),
            };
            if let Ok(Message {
                body: Body::Response { .. },
                ..
            }) = self.inner.rpc(c.addr, q)
            {
                accepted += 1;
            }
        }
        accepted
    }

    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.inner.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Debug)]
pub enum QueryError {
    Timeout,
    Io(io::Error),
    Remote { code: i64, message: String },
    WrongKind,
}

impl std::fmt::Display for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QueryError::Timeout => write!(f, "no answer in time"),
            QueryError::Io(e) => write!(f, "{e}"),
            QueryError::Remote { code, message } => write!(f, "remote error {code}: {message}"),
            QueryError::WrongKind => write!(f, "answer was not a response"),
        }
    }
}

impl std::error::Error for QueryError {}

impl Inner {
    fn receive_loop(&self) {
        let mut buf = vec![0u8; 4096];
        while !self.stop.load(Ordering::Relaxed) {
            let (n, from) = match self.socket.recv_from(&mut buf) {
                Ok(x) => x,
                // A timeout, or Windows reporting an ICMP "port unreachable" from an earlier send.
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue
                }
                Err(_) => break,
            };
            let Some(from) = v4(from) else { continue };
            match Message::decode(&buf[..n]) {
                Ok(msg) => self.dispatch(msg, from),
                Err(krpc::KrpcError::UnknownMethod(_)) => {
                    // The transaction id is still readable: tell the sender.
                    if let Some(tid) = peek_query_tid(&buf[..n]) {
                        self.send(
                            from,
                            &Message {
                                tid,
                                body: Body::Error {
                                    code: krpc::ERR_METHOD_UNKNOWN,
                                    message: "method unknown".into(),
                                },
                            },
                        );
                    }
                }
                Err(_) => {
                    self.stats.bad_packets.fetch_add(1, Ordering::Relaxed);
                    if let Some(tid) = peek_query_tid(&buf[..n]) {
                        self.send(
                            from,
                            &Message {
                                tid,
                                body: Body::Error {
                                    code: krpc::ERR_PROTOCOL,
                                    message: "malformed packet".into(),
                                },
                            },
                        );
                    }
                }
            }
        }
    }

    fn send(&self, to: SocketAddrV4, m: &Message) {
        let _ = self.socket.send_to(&m.encode(), to);
    }

    fn learn(&self, id: NodeId, addr: SocketAddrV4) -> Insert {
        self.table.lock().unwrap().insert(Contact { id, addr })
    }

    fn dispatch(&self, msg: Message, from: SocketAddrV4) {
        match &msg.body {
            Body::Query { id, query } => {
                self.stats.queries_received.fetch_add(1, Ordering::Relaxed);
                self.learn(*id, from);
                let body = self.answer(query, from);
                self.send(
                    from,
                    &Message {
                        tid: msg.tid.clone(),
                        body,
                    },
                );
            }
            Body::Response { id, .. } => {
                self.learn(*id, from);
                self.deliver(msg, from);
            }
            Body::Error { .. } => self.deliver(msg, from),
        }
    }

    fn deliver(&self, msg: Message, from: SocketAddrV4) {
        if let Some(tx) = self.pending.lock().unwrap().get(&msg.tid) {
            let _ = tx.send((msg, from));
        }
    }

    fn token_ok(&self, token: &[u8], ip: IpAddr) -> bool {
        let s = self.secrets.lock().unwrap();
        token == make_token(&s.current, ip).as_slice()
            || token == make_token(&s.previous, ip).as_slice()
    }

    fn answer(&self, query: &Query, from: SocketAddrV4) -> Body {
        let me = self.id;
        let ok = |reply: Reply| Body::Response { id: me, reply };
        match query {
            Query::Ping => ok(Reply::default()),
            Query::FindNode { target } => ok(Reply {
                nodes: self.table.lock().unwrap().closest(target, K),
                ..Reply::default()
            }),
            Query::GetPeers { info_hash } => {
                let token = Some(make_token(
                    &self.secrets.lock().unwrap().current,
                    IpAddr::V4(*from.ip()),
                ));
                let values: Vec<SocketAddrV4> = self
                    .store
                    .lock()
                    .unwrap()
                    .by_hash
                    .get(info_hash)
                    .map(|d| d.iter().take(VALUES_PER_REPLY).copied().collect())
                    .unwrap_or_default();
                if values.is_empty() {
                    ok(Reply {
                        nodes: self.table.lock().unwrap().closest(info_hash, K),
                        values,
                        token,
                    })
                } else {
                    ok(Reply {
                        nodes: Vec::new(),
                        values,
                        token,
                    })
                }
            }
            Query::AnnouncePeer {
                info_hash,
                port,
                implied_port,
                token,
            } => {
                if !self.token_ok(token, IpAddr::V4(*from.ip())) {
                    self.stats.bad_tokens.fetch_add(1, Ordering::Relaxed);
                    return Body::Error {
                        code: krpc::ERR_PROTOCOL,
                        message: "bad token".into(),
                    };
                }
                let port = if *implied_port { from.port() } else { *port };
                if port == 0 {
                    return Body::Error {
                        code: krpc::ERR_PROTOCOL,
                        message: "bad port".into(),
                    };
                }
                let peer = SocketAddrV4::new(*from.ip(), port);
                let mut store = self.store.lock().unwrap();
                if !store.by_hash.contains_key(info_hash) && store.by_hash.len() >= MAX_HASHES {
                    return Body::Error {
                        code: krpc::ERR_GENERIC,
                        message: "store full".into(),
                    };
                }
                let list = store.by_hash.entry(*info_hash).or_default();
                if !list.contains(&peer) {
                    if list.len() >= MAX_PEERS_PER_HASH {
                        list.pop_front();
                    }
                    list.push_back(peer);
                }
                self.stats.announces_stored.fetch_add(1, Ordering::Relaxed);
                ok(Reply::default())
            }
        }
    }

    fn rpc(&self, to: SocketAddrV4, query: Query) -> Result<Message, QueryError> {
        let tid = self
            .next_tid
            .fetch_add(1, Ordering::Relaxed)
            .to_be_bytes()
            .to_vec();
        let (tx, rx) = channel();
        self.pending.lock().unwrap().insert(tid.clone(), tx);
        let msg = Message {
            tid: tid.clone(),
            body: Body::Query { id: self.id, query },
        };
        self.stats.queries_sent.fetch_add(1, Ordering::Relaxed);
        let sent = self.socket.send_to(&msg.encode(), to);
        let out = match sent {
            Err(e) => Err(QueryError::Io(e)),
            Ok(_) => match rx.recv_timeout(self.rpc_timeout) {
                Ok((m, from)) if from == to => match m.body {
                    Body::Error { code, message } => Err(QueryError::Remote { code, message }),
                    Body::Response { .. } => Ok(m),
                    Body::Query { .. } => Err(QueryError::WrongKind),
                },
                Ok(_) => Err(QueryError::WrongKind),
                Err(_) => Err(QueryError::Timeout),
            },
        };
        self.pending.lock().unwrap().remove(&tid);
        out
    }

    fn lookup(&self, target: NodeId, mode: Mode) -> LookupResult {
        #[derive(Clone, Copy, PartialEq)]
        enum State {
            Fresh,
            Answered,
            Failed,
        }
        struct Cand {
            contact: Contact,
            state: State,
            depth: usize,
        }
        let mut cands: Vec<Cand> = self
            .table
            .lock()
            .unwrap()
            .closest(&target, K)
            .into_iter()
            .map(|contact| Cand {
                contact,
                state: State::Fresh,
                depth: 1,
            })
            .collect();
        let mut seen: HashSet<NodeId> = cands.iter().map(|c| c.contact.id).collect();
        seen.insert(self.id);
        let mut res = LookupResult::default();
        let mut peers: HashSet<SocketAddrV4> = HashSet::new();

        loop {
            cands.sort_by_key(|c| distance(&c.contact.id, &target));
            // The K nearest candidates that have not failed decide convergence.
            let live: Vec<usize> = cands
                .iter()
                .enumerate()
                .filter(|(_, c)| c.state != State::Failed)
                .map(|(i, _)| i)
                .take(K)
                .collect();
            let batch: Vec<usize> = live
                .iter()
                .copied()
                .filter(|&i| cands[i].state == State::Fresh)
                .take(ALPHA)
                .collect();
            if batch.is_empty() {
                break;
            }
            res.rounds += 1;
            let answers: Vec<(usize, Result<Message, QueryError>)> = thread::scope(|s| {
                let handles: Vec<_> = batch
                    .iter()
                    .map(|&i| {
                        let c = cands[i].contact;
                        let q = match mode {
                            Mode::FindNode => Query::FindNode { target },
                            Mode::GetPeers => Query::GetPeers { info_hash: target },
                        };
                        (i, s.spawn(move || self.rpc(c.addr, q)))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|(i, h)| (i, h.join().unwrap()))
                    .collect()
            });
            res.queries += answers.len();
            for (i, ans) in answers {
                let depth = cands[i].depth;
                match ans {
                    Ok(Message {
                        body: Body::Response { reply, .. },
                        ..
                    }) => {
                        cands[i].state = State::Answered;
                        if let Some(t) = reply.token {
                            res.tokens
                                .insert(cands[i].contact.id, (cands[i].contact, t));
                        }
                        peers.extend(reply.values);
                        for n in reply.nodes {
                            if seen.insert(n.id) {
                                cands.push(Cand {
                                    contact: n,
                                    state: State::Fresh,
                                    depth: depth + 1,
                                });
                            }
                        }
                    }
                    _ => {
                        cands[i].state = State::Failed;
                        res.failures += 1;
                        self.table.lock().unwrap().mark_failed(&cands[i].contact.id);
                    }
                }
            }
        }
        let mut answered: Vec<&Cand> = cands
            .iter()
            .filter(|c| c.state == State::Answered)
            .collect();
        answered.sort_by_key(|c| distance(&c.contact.id, &target));
        answered.truncate(K);
        res.hops = answered.first().map_or(0, |c| c.depth);
        res.closest = answered.iter().map(|c| c.contact).collect();
        res.peers = peers.into_iter().collect();
        res.peers.sort();
        res
    }
}

/// Transaction id of a packet that claims to be a query, so a bad query gets an
/// error back while a bad response or error never does (no ping-pong of errors).
fn peek_query_tid(data: &[u8]) -> Option<Vec<u8>> {
    let v = peerloom_core::bencode::decode(data).ok()?;
    if v.get("y")?.as_bytes()? != b"q" {
        return None;
    }
    v.get("t")
        .and_then(|t| t.as_bytes())
        .filter(|t| !t.is_empty() && t.len() <= 8)
        .map(<[u8]>::to_vec)
}

/// Hex form of an id, for logs.
pub fn id_hex(id: &NodeId) -> String {
    hex::encode(id)
}
