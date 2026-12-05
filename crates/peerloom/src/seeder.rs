//! A seeder: serves every piece of a payload it verified at start-up.
//!
//! It can be told to misbehave so the leecher's defences get exercised against
//! real sockets: `Corrupt` flips a byte in a fixed share of pieces it sends, and
//! `DropMidPiece` cuts the connection in the middle of a piece message.

use crate::metadata;
use crate::storage::Storage;
use crate::wire::{max_frame_len, FrameDecoder, Handshake, InfoHash, Message, PeerId, BLOCK_SIZE};
use peerloom_core::bitfield::Bitfield;
use peerloom_core::metainfo::Info;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    None,
    /// `percent` of pieces, chosen by `seed`, are always sent with one byte flipped.
    Corrupt {
        percent: u8,
        seed: u64,
    },
    /// After `after_blocks` blocks on a connection, send half of the next piece message and close.
    DropMidPiece {
        after_blocks: u32,
    },
}

pub struct SeederConfig {
    pub info: Info,
    pub info_hash: InfoHash,
    pub root: PathBuf,
    pub peer_id: PeerId,
    pub fault: Fault,
}

#[derive(Default)]
pub struct SeederStats {
    pub connections: AtomicU64,
    pub blocks_served: AtomicU64,
    pub bytes_served: AtomicU64,
    /// Connections closed because the peer broke the protocol.
    pub violations: AtomicU64,
    pub drops_injected: AtomicU64,
    pub corrupt_blocks_sent: AtomicU64,
}

pub struct Seeder {
    pub addr: SocketAddr,
    pub stats: Arc<SeederStats>,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Whether a seed with this fault sends piece `index` corrupted.
pub fn piece_is_corrupted(fault: Fault, index: u32) -> bool {
    match fault {
        Fault::Corrupt { percent, seed } => splitmix(seed ^ index as u64) % 100 < percent as u64,
        _ => false,
    }
}

impl Seeder {
    /// Check the payload on disk, then listen. A payload with a bad piece is an error:
    /// a seeder must not serve data it knows is wrong.
    pub fn start(cfg: SeederConfig, bind: SocketAddr) -> io::Result<Seeder> {
        let storage = Storage::open_existing(&cfg.root, &cfg.info)?;
        let have = storage.scan_all()?;
        if !have.is_complete() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} of {} pieces on disk fail their hash",
                    have.len() - have.count(),
                    have.len()
                ),
            ));
        }
        let listener = TcpListener::bind(bind)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(SeederStats::default());
        let shared = Arc::new((cfg, storage, have));
        let (stop2, stats2) = (stop.clone(), stats.clone());
        let accept = thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stats2.connections.fetch_add(1, Ordering::Relaxed);
                        let (shared, stop, stats) = (shared.clone(), stop2.clone(), stats2.clone());
                        thread::spawn(move || {
                            let _ = serve(stream, &shared.0, &shared.1, &shared.2, &stop, &stats);
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Seeder {
            addr,
            stats,
            stop,
            accept: Some(accept),
        })
    }

    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.accept.take() {
            let _ = h.join();
        }
    }
}

impl Drop for Seeder {
    fn drop(&mut self) {
        self.shutdown();
    }
}

const IDLE_LIMIT: Duration = Duration::from_secs(30);

fn serve(
    mut stream: TcpStream,
    cfg: &SeederConfig,
    storage: &Storage,
    have: &Bitfield,
    stop: &AtomicBool,
    stats: &SeederStats,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let theirs = match Handshake::read_from(&mut stream) {
        Ok(h) if h.info_hash == cfg.info_hash => h,
        _ => return Ok(()),
    };
    Handshake::new(cfg.info_hash, cfg.peer_id, true, false)
        .write_to(&mut stream)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let info_bytes = cfg.info.encode();
    if theirs.supports_extensions() {
        let payload =
            metadata::extension_handshake(metadata::OUR_UT_METADATA_ID, Some(info_bytes.len()));
        stream.write_all(&Message::Extended { id: 0, payload }.encode())?;
    }
    stream.write_all(&Message::Bitfield(have.to_wire()).encode())?;
    stream.set_read_timeout(Some(Duration::from_millis(100)))?;

    let n = cfg.info.num_pieces();
    let mut dec = FrameDecoder::new(max_frame_len(n));
    let mut unchoked = false;
    let mut peer_meta_id: Option<u8> = None;
    let mut blocks_here = 0u32;
    let mut last_activity = Instant::now();
    let mut buf = vec![0u8; 64 * 1024];

    while !stop.load(Ordering::Relaxed) && last_activity.elapsed() < IDLE_LIMIT {
        loop {
            let msg = match dec.next_message() {
                Ok(Some(m)) => m,
                Ok(None) => break,
                Err(_) => {
                    stats.violations.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
            };
            match msg {
                Message::Interested => {
                    unchoked = true;
                    stream.write_all(&Message::Unchoke.encode())?;
                }
                Message::NotInterested | Message::Choke => unchoked = false,
                Message::Request {
                    index,
                    begin,
                    length,
                } => {
                    let idx = index as usize;
                    let valid = idx < n
                        && (1..=BLOCK_SIZE).contains(&length)
                        && cfg
                            .info
                            .piece_len_at(idx)
                            .is_some_and(|l| begin as u64 + length as u64 <= l);
                    if !valid {
                        stats.violations.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    if !unchoked {
                        continue;
                    }
                    let mut data = storage.read_block(idx, begin, length)?;
                    let framed_piece = |data: &[u8]| {
                        Message::Piece {
                            index,
                            begin,
                            data: data.to_vec(),
                        }
                        .encode()
                    };
                    if let Fault::DropMidPiece { after_blocks } = cfg.fault {
                        if blocks_here >= after_blocks {
                            let bytes = framed_piece(&data);
                            let _ = stream.write_all(&bytes[..bytes.len() / 2]);
                            stats.drops_injected.fetch_add(1, Ordering::Relaxed);
                            let _ = stream.shutdown(Shutdown::Both);
                            return Ok(());
                        }
                    }
                    if piece_is_corrupted(cfg.fault, index) {
                        data[0] ^= 0xff;
                        stats.corrupt_blocks_sent.fetch_add(1, Ordering::Relaxed);
                    }
                    stream.write_all(&framed_piece(&data))?;
                    blocks_here += 1;
                    stats.blocks_served.fetch_add(1, Ordering::Relaxed);
                    stats
                        .bytes_served
                        .fetch_add(length as u64, Ordering::Relaxed);
                }
                Message::Extended { id: 0, payload } => {
                    peer_meta_id = metadata::parse_extension_handshake(&payload).map(|(id, _)| id);
                }
                Message::Extended { id, payload } if id == metadata::OUR_UT_METADATA_ID => {
                    if let (Some(to), Some(reply)) = (
                        peer_meta_id,
                        metadata::answer_request(&info_bytes, &payload),
                    ) {
                        stream.write_all(
                            &Message::Extended {
                                id: to,
                                payload: reply,
                            }
                            .encode(),
                        )?;
                    }
                }
                _ => {}
            }
        }
        match stream.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(k) => {
                dec.push(&buf[..k]);
                last_activity = Instant::now();
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(_) => return Ok(()),
        }
    }
    Ok(())
}
