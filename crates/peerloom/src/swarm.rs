//! The leecher: one thread per peer address around a shared piece manager.
//!
//! A peer thread connects, handshakes, declares interest, keeps a window of
//! block requests open while unchoked, and feeds every block to the manager.
//! When a connection dies the manager takes that peer's open requests back, so
//! another thread picks them up; blocks that already arrived are kept.

use crate::manager::{BlockKind, Download};
use crate::storage::Storage;
use crate::wire::{max_frame_len, FrameDecoder, Handshake, InfoHash, Message, PeerId, WireError};
use peerloom_core::bitfield::Bitfield;
use peerloom_core::metainfo::Info;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub struct LeechConfig {
    pub info: Info,
    pub info_hash: InfoHash,
    pub out_root: PathBuf,
    pub peer_id: PeerId,
    /// Block requests kept open per peer.
    pub pipeline: usize,
    /// A peer with requests open that sends nothing for this long is dropped.
    pub stall_timeout: Duration,
    /// Give up on the whole download after this long.
    pub deadline: Duration,
    /// Connection attempts per peer address, counting the first.
    pub max_attempts: u32,
    /// Stop cleanly after this many pieces were downloaded in this run (used to test resume).
    pub stop_after_new_pieces: Option<usize>,
}

impl LeechConfig {
    pub fn new(info: Info, info_hash: InfoHash, out_root: PathBuf, peer_id: PeerId) -> Self {
        LeechConfig {
            info,
            info_hash,
            out_root,
            peer_id,
            pipeline: 8,
            stall_timeout: Duration::from_secs(3),
            deadline: Duration::from_secs(120),
            max_attempts: 4,
            stop_after_new_pieces: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PeerReport {
    pub label: String,
    pub addr: SocketAddr,
    pub connections: u32,
    pub sessions_lost: u32,
    pub verified_bytes: u64,
    pub wasted_bytes: u64,
    pub strikes: u32,
    pub banned: bool,
}

#[derive(Debug, Clone)]
pub struct LeechReport {
    pub complete: bool,
    pub elapsed: Duration,
    pub total_bytes: u64,
    pub pieces: usize,
    pub resumed_pieces: usize,
    pub dropped_on_resume: usize,
    pub downloaded_pieces: usize,
    pub rejected_pieces: u64,
    pub unrequested_blocks: u64,
    pub duplicate_blocks: u64,
    pub peers: Vec<PeerReport>,
}

#[derive(Debug)]
enum End {
    Done,
    Banned,
    Lost(String),
}

impl fmt::Display for End {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            End::Done => write!(f, "done"),
            End::Banned => write!(f, "banned"),
            End::Lost(why) => write!(f, "{why}"),
        }
    }
}

impl From<io::Error> for End {
    fn from(e: io::Error) -> Self {
        End::Lost(e.to_string())
    }
}

impl From<WireError> for End {
    fn from(e: WireError) -> Self {
        End::Lost(e.to_string())
    }
}

#[derive(Default)]
struct ConnStats {
    label: String,
    id: Option<PeerId>,
    connections: u32,
    sessions_lost: u32,
}

struct Shared {
    dl: Mutex<Download>,
    outbox: Mutex<HashMap<PeerId, Vec<Message>>>,
    conns: Mutex<HashMap<SocketAddr, ConnStats>>,
    done: AtomicBool,
    cfg: LeechConfig,
    resumed: usize,
}

/// A peer id that carries a readable label after the client prefix.
pub fn peer_id_for(label: &str) -> PeerId {
    let mut id = [b'_'; 20];
    id[..8].copy_from_slice(b"-PL0100-");
    for (i, b) in label.bytes().take(12).enumerate() {
        id[8 + i] = b;
    }
    id
}

pub fn label_of(id: &PeerId) -> String {
    String::from_utf8_lossy(&id[8..])
        .trim_end_matches('_')
        .to_string()
}

pub fn download(cfg: LeechConfig, peers: Vec<SocketAddr>) -> io::Result<LeechReport> {
    let started = Instant::now();
    let storage = Storage::open(&cfg.out_root, &cfg.info)?;
    let (have, dropped_on_resume) = storage.recover(&cfg.info_hash);
    let resumed = have.count();
    let pieces = cfg.info.num_pieces();
    let total_bytes = cfg.info.total_length;
    let dl = Download::new(cfg.info.clone(), cfg.info_hash, storage, have);
    let already = dl.is_complete();
    let deadline = cfg.deadline;
    let shared = Arc::new(Shared {
        dl: Mutex::new(dl),
        outbox: Mutex::new(HashMap::new()),
        conns: Mutex::new(HashMap::new()),
        done: AtomicBool::new(already),
        cfg,
        resumed,
    });

    let handles: Vec<_> = peers
        .iter()
        .map(|&addr| {
            let sh = shared.clone();
            thread::spawn(move || peer_loop(addr, &sh))
        })
        .collect();

    while !handles.iter().all(|h| h.is_finished()) && !shared.done.load(Ordering::Relaxed) {
        if started.elapsed() > deadline {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    shared.done.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }

    let dl = shared.dl.lock().unwrap();
    let conns = shared.conns.lock().unwrap();
    let mut peer_reports: Vec<PeerReport> = conns
        .iter()
        .map(|(addr, c)| {
            let (v, w, s, b) = match c.id {
                Some(id) => (
                    dl.stats.verified_bytes.get(&id).copied().unwrap_or(0),
                    dl.stats.wasted_bytes.get(&id).copied().unwrap_or(0),
                    dl.strikes(&id),
                    dl.is_banned(&id),
                ),
                None => (0, 0, 0, false),
            };
            PeerReport {
                label: c.label.clone(),
                addr: *addr,
                connections: c.connections,
                sessions_lost: c.sessions_lost,
                verified_bytes: v,
                wasted_bytes: w,
                strikes: s,
                banned: b,
            }
        })
        .collect();
    peer_reports.sort_by_key(|p| p.addr.port());
    Ok(LeechReport {
        complete: dl.is_complete(),
        elapsed: started.elapsed(),
        total_bytes,
        pieces,
        resumed_pieces: shared.resumed,
        dropped_on_resume,
        downloaded_pieces: dl.have().count() - shared.resumed,
        rejected_pieces: dl.stats.rejected_pieces,
        unrequested_blocks: dl.stats.unrequested_blocks,
        duplicate_blocks: dl.stats.duplicate_blocks,
        peers: peer_reports,
    })
}

fn peer_loop(addr: SocketAddr, sh: &Arc<Shared>) {
    for attempt in 0..sh.cfg.max_attempts {
        if sh.done.load(Ordering::Relaxed) {
            return;
        }
        let stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
            Ok(s) => s,
            Err(_) => {
                thread::sleep(Duration::from_millis(100 * (attempt as u64 + 1)));
                continue;
            }
        };
        sh.conns
            .lock()
            .unwrap()
            .entry(addr)
            .or_default()
            .connections += 1;
        match session(sh, stream, addr) {
            Ok(End::Done) | Ok(End::Banned) => return,
            Ok(End::Lost(_)) | Err(_) => {
                sh.conns
                    .lock()
                    .unwrap()
                    .entry(addr)
                    .or_default()
                    .sessions_lost += 1;
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn session(sh: &Arc<Shared>, mut stream: TcpStream, addr: SocketAddr) -> Result<End, End> {
    let cfg = &sh.cfg;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    Handshake::new(cfg.info_hash, cfg.peer_id, false, false).write_to(&mut stream)?;
    let theirs = Handshake::read_from(&mut stream)?;
    if theirs.info_hash != cfg.info_hash {
        return Err(WireError::InfoHashMismatch.into());
    }
    let id = theirs.peer_id;
    {
        let mut conns = sh.conns.lock().unwrap();
        let c = conns.entry(addr).or_default();
        c.label = label_of(&id);
        c.id = Some(id);
    }
    let n = cfg.info.num_pieces();
    if !sh.dl.lock().unwrap().add_peer(id, Bitfield::new(n)) {
        return Ok(End::Banned);
    }
    let result = run_session(sh, &mut stream, id, n);
    sh.dl.lock().unwrap().remove_peer(&id);
    sh.outbox.lock().unwrap().remove(&id);
    result
}

fn run_session(sh: &Arc<Shared>, stream: &mut TcpStream, id: PeerId, n: usize) -> Result<End, End> {
    let cfg = &sh.cfg;
    stream.set_read_timeout(Some(Duration::from_millis(50)))?;
    stream.write_all(&Message::Interested.encode())?;
    let mut dec = FrameDecoder::new(max_frame_len(n));
    let mut choked = true;
    let mut outstanding: HashSet<(u32, u32)> = HashSet::new();
    let mut last_progress = Instant::now();
    let mut buf = vec![0u8; 64 * 1024];

    loop {
        if sh.done.load(Ordering::Relaxed) {
            return Ok(End::Done);
        }
        let queued: Vec<Message> = sh.outbox.lock().unwrap().remove(&id).unwrap_or_default();
        for m in queued {
            if let Message::Cancel { index, begin, .. } = &m {
                if !outstanding.remove(&(*index, *begin)) {
                    continue;
                }
            }
            stream.write_all(&m.encode())?;
        }
        match stream.read(&mut buf) {
            Ok(0) => return Ok(End::Lost("peer closed the connection".into())),
            Ok(k) => {
                dec.push(&buf[..k]);
                last_progress = Instant::now();
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Ok(End::Lost(e.to_string())),
        }
        while let Some(msg) = dec.next_message()? {
            match msg {
                Message::Bitfield(b) => {
                    let bits = Bitfield::from_wire(&b, n)
                        .ok_or_else(|| End::Lost("bad bitfield".into()))?;
                    if !sh.dl.lock().unwrap().add_peer(id, bits) {
                        return Ok(End::Banned);
                    }
                }
                Message::Have(i) => sh.dl.lock().unwrap().peer_has(&id, i as usize),
                Message::Unchoke => choked = false,
                Message::Choke => {
                    choked = true;
                    outstanding.clear();
                    sh.dl.lock().unwrap().release_requests(&id);
                }
                Message::Piece { index, begin, data } => {
                    outstanding.remove(&(index, begin));
                    let res = sh.dl.lock().unwrap().on_block(&id, index, begin, &data)?;
                    if !res.cancels.is_empty() {
                        let mut ob = sh.outbox.lock().unwrap();
                        for (other, r) in res.cancels {
                            ob.entry(other).or_default().push(Message::Cancel {
                                index: r.index,
                                begin: r.begin,
                                length: r.length,
                            });
                        }
                    }
                    match res.kind {
                        BlockKind::PieceVerified { .. } => {
                            let dl = sh.dl.lock().unwrap();
                            let new = dl.have().count() - sh.resumed;
                            if dl.is_complete()
                                || cfg.stop_after_new_pieces.is_some_and(|g| new >= g)
                            {
                                sh.done.store(true, Ordering::Relaxed);
                            }
                        }
                        BlockKind::PieceRejected { .. } if sh.dl.lock().unwrap().is_banned(&id) => {
                            return Ok(End::Banned);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        if !choked && outstanding.len() < cfg.pipeline {
            let reqs = sh
                .dl
                .lock()
                .unwrap()
                .next_requests(&id, cfg.pipeline - outstanding.len());
            for r in reqs {
                outstanding.insert((r.index, r.begin));
                stream.write_all(
                    &Message::Request {
                        index: r.index,
                        begin: r.begin,
                        length: r.length,
                    }
                    .encode(),
                )?;
            }
        }
        if !outstanding.is_empty() && last_progress.elapsed() > cfg.stall_timeout {
            return Ok(End::Lost("stalled with requests open".into()));
        }
    }
}
