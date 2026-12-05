//! Tracker announce: the HTTP form (BEP 3 with compact peers from BEP 23) and the UDP form (BEP 15),
//! each as a client written on plain sockets, plus stand-in trackers to run them against.
//!
//! The stand-ins are for tests and the demo. They keep a peer table per info hash, answer the way the
//! BEPs describe and can be told to misbehave (a failure reason, junk, a compact list that is not a
//! multiple of six bytes, a wrong transaction id, dropped packets, an oversize body, silence), so the
//! client's refusals are exercised over real sockets. Nothing here has talked to a tracker on the
//! internet.

use crate::wire::{InfoHash, PeerId};
use peerloom_core::bencode::{self, Value};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{
    Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs, UdpSocket,
};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Largest HTTP response body the client will read.
pub const MAX_BODY: usize = 1024 * 1024;
const MAX_HEAD: usize = 16 * 1024;
const UDP_PROTOCOL_ID: u64 = 0x0417_2710_1980;
const ACTION_CONNECT: u32 = 0;
const ACTION_ANNOUNCE: u32 = 1;
const ACTION_ERROR: u32 = 3;
const DEFAULT_NUMWANT: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    None,
    Started,
    Completed,
    Stopped,
}

impl Event {
    fn name(self) -> Option<&'static str> {
        match self {
            Event::None => None,
            Event::Started => Some("started"),
            Event::Completed => Some("completed"),
            Event::Stopped => Some("stopped"),
        }
    }

    fn udp_code(self) -> u32 {
        match self {
            Event::None => 0,
            Event::Completed => 1,
            Event::Started => 2,
            Event::Stopped => 3,
        }
    }

    fn from_udp(code: u32) -> Option<Event> {
        match code {
            0 => Some(Event::None),
            1 => Some(Event::Completed),
            2 => Some(Event::Started),
            3 => Some(Event::Stopped),
            _ => None,
        }
    }

    fn from_name(s: &str) -> Option<Event> {
        match s {
            "" => Some(Event::None),
            "started" => Some(Event::Started),
            "completed" => Some(Event::Completed),
            "stopped" => Some(Event::Stopped),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AnnounceRequest {
    pub info_hash: InfoHash,
    pub peer_id: PeerId,
    pub port: u16,
    pub uploaded: u64,
    pub downloaded: u64,
    pub left: u64,
    pub event: Event,
    pub numwant: u32,
}

impl AnnounceRequest {
    pub fn new(info_hash: InfoHash, peer_id: PeerId, port: u16, left: u64, event: Event) -> Self {
        AnnounceRequest {
            info_hash,
            peer_id,
            port,
            uploaded: 0,
            downloaded: 0,
            left,
            event,
            numwant: DEFAULT_NUMWANT as u32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AnnounceResponse {
    /// Seconds the tracker asks the client to wait before the next announce.
    pub interval: u32,
    pub peers: Vec<SocketAddrV4>,
    /// Seeders and leechers as the tracker counts them, when it says.
    pub complete: Option<u32>,
    pub incomplete: Option<u32>,
    pub warning: Option<String>,
}

#[derive(Debug)]
pub enum TrackerError {
    /// The tracker answered with a failure reason.
    Failure(String),
    /// Bytes came back that are not a valid answer.
    Malformed(String),
    /// A status other than 200.
    HttpStatus(u16),
    BodyTooLarge,
    Timeout,
    Unsupported(String),
    Io(io::Error),
}

impl fmt::Display for TrackerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrackerError::Failure(s) => write!(f, "tracker refused: {s}"),
            TrackerError::Malformed(s) => write!(f, "malformed tracker answer: {s}"),
            TrackerError::HttpStatus(c) => write!(f, "tracker answered HTTP {c}"),
            TrackerError::BodyTooLarge => write!(f, "tracker answer larger than {MAX_BODY} bytes"),
            TrackerError::Timeout => write!(f, "tracker did not answer in time"),
            TrackerError::Unsupported(s) => write!(f, "unsupported tracker url: {s}"),
            TrackerError::Io(e) => write!(f, "tracker i/o: {e}"),
        }
    }
}

impl std::error::Error for TrackerError {}

impl From<io::Error> for TrackerError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => TrackerError::Timeout,
            _ => TrackerError::Io(e),
        }
    }
}

// ---- percent encoding ------------------------------------------------------------------------

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Percent-encode raw bytes: everything but the unreserved set, so a binary info hash survives a URL.
pub fn pct_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if unreserved(b) {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

/// Reverse of `pct_encode`. A `%` not followed by two hex digits is an error; `+` stays a plus.
pub fn pct_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(out)
}

// ---- the HTTP form ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpUrl {
    pub host: String,
    pub port: u16,
    /// Path plus any query already in the url, starting with `/`.
    pub path: String,
}

pub fn parse_http_url(url: &str) -> Result<HttpUrl, TrackerError> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| TrackerError::Unsupported(format!("{url} (only http:// is spoken)")))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h,
            p.parse::<u16>()
                .map_err(|_| TrackerError::Unsupported(format!("{url} (bad port)")))?,
        ),
        None => (authority, 80),
    };
    if host.is_empty() || host.contains(['@', ' ', '[']) {
        return Err(TrackerError::Unsupported(format!("{url} (bad host)")));
    }
    Ok(HttpUrl {
        host: host.to_string(),
        port,
        path: path.to_string(),
    })
}

/// The request target for an announce: the url's own path, then the BEP 3 parameters.
pub fn announce_target(base_path: &str, req: &AnnounceRequest) -> String {
    let mut t = String::from(base_path);
    t.push(if base_path.contains('?') { '&' } else { '?' });
    t.push_str(&format!(
        "info_hash={}&peer_id={}&port={}&uploaded={}&downloaded={}&left={}&compact=1&numwant={}",
        pct_encode(&req.info_hash),
        pct_encode(&req.peer_id),
        req.port,
        req.uploaded,
        req.downloaded,
        req.left,
        req.numwant
    ));
    if let Some(e) = req.event.name() {
        t.push_str("&event=");
        t.push_str(e);
    }
    t
}

fn v4_from_compact(chunk: &[u8]) -> Option<SocketAddrV4> {
    let port = u16::from_be_bytes([chunk[4], chunk[5]]);
    if port == 0 {
        return None;
    }
    Some(SocketAddrV4::new(
        Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]),
        port,
    ))
}

fn non_negative_u32(v: Option<&Value>) -> Option<u32> {
    v.and_then(Value::as_int)
        .and_then(|i| u32::try_from(i).ok())
}

/// Parse a tracker's bencoded body into an announce response.
pub fn parse_announce_body(body: &[u8]) -> Result<AnnounceResponse, TrackerError> {
    let v = bencode::decode(body).map_err(|e| TrackerError::Malformed(e.to_string()))?;
    if v.as_dict().is_none() {
        return Err(TrackerError::Malformed("body is not a dictionary".into()));
    }
    if let Some(reason) = v.get("failure reason") {
        let text = reason
            .as_bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        return Err(TrackerError::Failure(text));
    }
    let interval = non_negative_u32(v.get("interval"))
        .ok_or_else(|| TrackerError::Malformed("no usable interval".into()))?;
    let peers = match v.get("peers") {
        None => Vec::new(),
        Some(Value::Bytes(b)) => {
            if b.len() % 6 != 0 {
                return Err(TrackerError::Malformed(format!(
                    "compact peers are {} bytes, not a multiple of 6",
                    b.len()
                )));
            }
            b.chunks_exact(6).filter_map(v4_from_compact).collect()
        }
        Some(Value::List(items)) => items
            .iter()
            .filter_map(|d| {
                let ip: Ipv4Addr = d.get("ip")?.as_str()?.parse().ok()?;
                let port = u16::try_from(d.get("port")?.as_int()?).ok()?;
                (port != 0).then(|| SocketAddrV4::new(ip, port))
            })
            .collect(),
        Some(_) => {
            return Err(TrackerError::Malformed(
                "peers is neither a string nor a list".into(),
            ))
        }
    };
    Ok(AnnounceResponse {
        interval,
        peers,
        complete: non_negative_u32(v.get("complete")),
        incomplete: non_negative_u32(v.get("incomplete")),
        warning: v
            .get("warning message")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

struct HttpReply {
    status: u16,
    body: Vec<u8>,
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn read_until_deadline(
    s: &mut TcpStream,
    buf: &mut Vec<u8>,
    deadline: Instant,
) -> Result<usize, TrackerError> {
    let left = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(TrackerError::Timeout)?;
    s.set_read_timeout(Some(left))?;
    let mut chunk = [0u8; 4096];
    let n = s.read(&mut chunk)?;
    buf.extend_from_slice(&chunk[..n]);
    Ok(n)
}

/// Decode a chunked body: `Some(body)` once the last chunk is in, `None` while more bytes are needed.
fn dechunk(mut data: &[u8]) -> Result<Option<Vec<u8>>, TrackerError> {
    let bad = |m: &str| TrackerError::Malformed(format!("chunked body: {m}"));
    let mut out = Vec::new();
    loop {
        let Some(eol) = find_subslice(data, b"\r\n") else {
            return Ok(None);
        };
        let size_text = std::str::from_utf8(&data[..eol]).map_err(|_| bad("size is not text"))?;
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| bad("size is not hex"))?;
        data = &data[eol + 2..];
        if size == 0 {
            return Ok(Some(out));
        }
        if out.len() + size > MAX_BODY {
            return Err(TrackerError::BodyTooLarge);
        }
        if data.len() < size + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

fn http_get(url: &HttpUrl, target: &str, timeout: Duration) -> Result<HttpReply, TrackerError> {
    let deadline = Instant::now() + timeout;
    let addr = (url.host.as_str(), url.port)
        .to_socket_addrs()?
        .find(SocketAddr::is_ipv4)
        .ok_or_else(|| TrackerError::Unsupported(format!("{} has no IPv4 address", url.host)))?;
    let mut s = TcpStream::connect_timeout(&addr, timeout)?;
    s.set_write_timeout(Some(timeout))?;
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: peerloom/0.2\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        url.host, url.port
    );
    s.write_all(request.as_bytes())?;

    let mut buf = Vec::new();
    let head_end = loop {
        if let Some(i) = find_subslice(&buf, b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD {
            return Err(TrackerError::Malformed("response head too long".into()));
        }
        if read_until_deadline(&mut s, &mut buf, deadline)? == 0 {
            return Err(TrackerError::Malformed(
                "closed before the head ended".into(),
            ));
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.split(' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(TrackerError::Malformed(format!(
            "status line {status_line:?}"
        )));
    }
    let status: u16 = parts
        .next()
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| TrackerError::Malformed(format!("status line {status_line:?}")))?;
    let (mut length, mut chunked) = (None, false);
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            if k == "content-length" {
                length = Some(
                    v.parse::<usize>()
                        .map_err(|_| TrackerError::Malformed("content-length".into()))?,
                );
            } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    if status != 200 {
        return Err(TrackerError::HttpStatus(status));
    }
    if length.is_some_and(|l| l > MAX_BODY) {
        return Err(TrackerError::BodyTooLarge);
    }
    let mut body = buf[head_end + 4..].to_vec();
    loop {
        if chunked {
            if let Some(done) = dechunk(&body)? {
                body = done;
                break;
            }
        } else if let Some(l) = length {
            if body.len() >= l {
                body.truncate(l);
                break;
            }
        }
        if body.len() > MAX_BODY + MAX_HEAD {
            return Err(TrackerError::BodyTooLarge);
        }
        if read_until_deadline(&mut s, &mut body, deadline)? == 0 {
            if length.is_some() || chunked {
                return Err(TrackerError::Malformed("body cut short".into()));
            }
            break;
        }
    }
    if body.len() > MAX_BODY {
        return Err(TrackerError::BodyTooLarge);
    }
    Ok(HttpReply { status, body })
}

/// Announce to an `http://` tracker.
pub fn http_announce(
    url: &str,
    req: &AnnounceRequest,
    timeout: Duration,
) -> Result<AnnounceResponse, TrackerError> {
    let u = parse_http_url(url)?;
    let reply = http_get(&u, &announce_target(&u.path, req), timeout)?;
    debug_assert_eq!(reply.status, 200);
    parse_announce_body(&reply.body)
}

// ---- the UDP form ----------------------------------------------------------------------------

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn rand_u32() -> u32 {
    use rand::RngCore;
    rand::rngs::OsRng.next_u32()
}

/// One request and its matching answer. Packets from elsewhere, with another transaction id or too
/// short to be an answer are ignored; the wait is retried `tries` times, each `per_try` long.
fn udp_exchange(
    sock: &UdpSocket,
    packet: &[u8],
    txid: u32,
    per_try: Duration,
    tries: u32,
    min_len: usize,
) -> Result<Vec<u8>, TrackerError> {
    let mut buf = vec![0u8; 2048];
    for _ in 0..tries.max(1) {
        sock.send(packet)?;
        let end = Instant::now() + per_try;
        loop {
            let left = match end.checked_duration_since(Instant::now()) {
                Some(d) if !d.is_zero() => d,
                _ => break,
            };
            sock.set_read_timeout(Some(left))?;
            let n = match sock.recv(&mut buf) {
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break
                }
                Err(e) => return Err(e.into()),
            };
            if n < 8 || be32(&buf[4..8]) != txid {
                continue;
            }
            if be32(&buf[0..4]) == ACTION_ERROR {
                let msg = String::from_utf8_lossy(&buf[8..n]).into_owned();
                return Err(TrackerError::Failure(msg));
            }
            if n < min_len {
                continue;
            }
            return Ok(buf[..n].to_vec());
        }
    }
    Err(TrackerError::Timeout)
}

/// Announce to a `udp://` tracker: connect, then announce with the connection id it gave.
pub fn udp_announce(
    addr: SocketAddr,
    req: &AnnounceRequest,
    per_try: Duration,
    tries: u32,
) -> Result<AnnounceResponse, TrackerError> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.connect(addr)?;

    let txid = rand_u32();
    let mut connect = Vec::with_capacity(16);
    connect.extend_from_slice(&UDP_PROTOCOL_ID.to_be_bytes());
    connect.extend_from_slice(&ACTION_CONNECT.to_be_bytes());
    connect.extend_from_slice(&txid.to_be_bytes());
    let reply = udp_exchange(&sock, &connect, txid, per_try, tries, 16)?;
    if be32(&reply[0..4]) != ACTION_CONNECT {
        return Err(TrackerError::Malformed(
            "connect answered with another action".into(),
        ));
    }
    let connection_id = be64(&reply[8..16]);

    let txid = rand_u32();
    let mut p = Vec::with_capacity(98);
    p.extend_from_slice(&connection_id.to_be_bytes());
    p.extend_from_slice(&ACTION_ANNOUNCE.to_be_bytes());
    p.extend_from_slice(&txid.to_be_bytes());
    p.extend_from_slice(&req.info_hash);
    p.extend_from_slice(&req.peer_id);
    p.extend_from_slice(&req.downloaded.to_be_bytes());
    p.extend_from_slice(&req.left.to_be_bytes());
    p.extend_from_slice(&req.uploaded.to_be_bytes());
    p.extend_from_slice(&req.event.udp_code().to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes()); // ip: let the tracker use the source address
    p.extend_from_slice(&rand_u32().to_be_bytes()); // key
    p.extend_from_slice(&req.numwant.to_be_bytes());
    p.extend_from_slice(&req.port.to_be_bytes());
    debug_assert_eq!(p.len(), 98);
    let reply = udp_exchange(&sock, &p, txid, per_try, tries, 20)?;
    if be32(&reply[0..4]) != ACTION_ANNOUNCE {
        return Err(TrackerError::Malformed(
            "announce answered with another action".into(),
        ));
    }
    let body = &reply[20..];
    if body.len() % 6 != 0 {
        return Err(TrackerError::Malformed(format!(
            "{} peer bytes, not a multiple of 6",
            body.len()
        )));
    }
    Ok(AnnounceResponse {
        interval: be32(&reply[8..12]),
        incomplete: Some(be32(&reply[12..16])),
        complete: Some(be32(&reply[16..20])),
        peers: body.chunks_exact(6).filter_map(v4_from_compact).collect(),
        warning: None,
    })
}

// ---- one call for either scheme --------------------------------------------------------------

/// Announce to `http://` or `udp://`.
pub fn announce(
    url: &str,
    req: &AnnounceRequest,
    timeout: Duration,
) -> Result<AnnounceResponse, TrackerError> {
    if let Some(rest) = url.strip_prefix("udp://") {
        let authority = rest.split('/').next().unwrap_or("");
        let addr = authority
            .to_socket_addrs()
            .map_err(|_| TrackerError::Unsupported(format!("{url} (cannot resolve)")))?
            .find(SocketAddr::is_ipv4)
            .ok_or_else(|| TrackerError::Unsupported(format!("{url} (no IPv4 address)")))?;
        // BEP 15 retransmits at 15 * 2^n seconds; a caller's timeout is split over two tries.
        udp_announce(addr, req, timeout / 2, 2)
    } else {
        http_announce(url, req, timeout)
    }
}

#[derive(Debug, Default)]
pub struct Discovery {
    pub peers: Vec<SocketAddrV4>,
    pub answered: Vec<(String, Result<usize, String>)>,
}

/// Ask every tracker, merge the peers (no duplicates, never `own`) and keep each tracker's outcome.
pub fn discover(
    urls: &[String],
    req: &AnnounceRequest,
    own: Option<SocketAddrV4>,
    timeout: Duration,
) -> Discovery {
    let mut d = Discovery::default();
    let mut seen = HashSet::new();
    for url in urls {
        match announce(url, req, timeout) {
            Ok(r) => {
                let mut added = 0;
                for p in r.peers {
                    if Some(p) != own && seen.insert(p) {
                        d.peers.push(p);
                        added += 1;
                    }
                }
                d.answered.push((url.clone(), Ok(added)));
            }
            Err(e) => d.answered.push((url.clone(), Err(e.to_string()))),
        }
    }
    d
}

// ---- the stand-in trackers -------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrackerFault {
    None,
    /// Answer every announce with this failure reason (HTTP) or error packet (UDP).
    Failure(String),
    /// HTTP: a body that is not bencode.
    Garbage,
    /// A compact peer list three bytes too long.
    CompactNotSix,
    /// HTTP: status 500.
    ServerError,
    /// HTTP: a body over the client's limit.
    Oversize,
    /// Accept the request and never answer.
    Silent,
    /// UDP: answer with the wrong transaction id.
    WrongTransaction,
    /// UDP: ignore the first n packets.
    DropFirst(u32),
}

#[derive(Default)]
pub struct TrackerStats {
    pub http_announces: AtomicU64,
    pub udp_connects: AtomicU64,
    pub udp_announces: AtomicU64,
    pub refused: AtomicU64,
}

struct PeerEntry {
    addr: SocketAddrV4,
    left: u64,
}

#[derive(Default)]
struct Table {
    swarms: HashMap<InfoHash, HashMap<PeerId, PeerEntry>>,
}

impl Table {
    /// Apply an announce and return (peers to hand back, seeders, leechers).
    fn announce(
        &mut self,
        req: &AnnounceRequest,
        from: SocketAddrV4,
    ) -> (Vec<SocketAddrV4>, u32, u32) {
        let swarm = self.swarms.entry(req.info_hash).or_default();
        if req.event == Event::Stopped {
            swarm.remove(&req.peer_id);
        } else {
            swarm.insert(
                req.peer_id,
                PeerEntry {
                    addr: SocketAddrV4::new(*from.ip(), req.port),
                    left: req.left,
                },
            );
        }
        let seeders = swarm.values().filter(|p| p.left == 0).count() as u32;
        let leechers = swarm.len() as u32 - seeders;
        let mut peers: Vec<SocketAddrV4> = swarm
            .iter()
            .filter(|(id, _)| **id != req.peer_id)
            .map(|(_, p)| p.addr)
            .collect();
        peers.sort();
        peers.truncate((req.numwant as usize).min(DEFAULT_NUMWANT));
        if swarm.is_empty() {
            self.swarms.remove(&req.info_hash);
        }
        (peers, seeders, leechers)
    }
}

fn compact(peers: &[SocketAddrV4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(peers.len() * 6);
    for p in peers {
        out.extend_from_slice(&p.ip().octets());
        out.extend_from_slice(&p.port().to_be_bytes());
    }
    out
}

/// A tracker on loopback that speaks both the HTTP and the UDP announce.
pub struct Tracker {
    pub http: SocketAddr,
    pub udp: SocketAddr,
    pub stats: Arc<TrackerStats>,
    table: Arc<Mutex<Table>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Tracker {
    pub fn start(
        http_bind: SocketAddr,
        udp_bind: SocketAddr,
        fault: TrackerFault,
    ) -> io::Result<Tracker> {
        let listener = TcpListener::bind(http_bind)?;
        listener.set_nonblocking(true)?;
        let usock = UdpSocket::bind(udp_bind)?;
        usock.set_read_timeout(Some(Duration::from_millis(25)))?;
        let (http, udp) = (listener.local_addr()?, usock.local_addr()?);
        let table = Arc::new(Mutex::new(Table::default()));
        let stats = Arc::new(TrackerStats::default());
        let stop = Arc::new(AtomicBool::new(false));

        let http_thread = {
            let (table, stats, stop, fault) =
                (table.clone(), stats.clone(), stop.clone(), fault.clone());
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((conn, _)) => {
                            let (table, stats, stop, fault) =
                                (table.clone(), stats.clone(), stop.clone(), fault.clone());
                            thread::spawn(move || {
                                let _ = serve_http(conn, &table, &stats, &stop, &fault);
                            });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(_) => break,
                    }
                }
            })
        };
        let udp_thread = {
            let (table, stats, stop) = (table.clone(), stats.clone(), stop.clone());
            thread::spawn(move || serve_udp(usock, &table, &stats, &stop, &fault))
        };
        Ok(Tracker {
            http,
            udp,
            stats,
            table,
            stop,
            threads: vec![http_thread, udp_thread],
        })
    }

    /// Loopback on ephemeral ports.
    pub fn start_loopback(fault: TrackerFault) -> io::Result<Tracker> {
        let any: SocketAddr = ([127, 0, 0, 1], 0).into();
        Tracker::start(any, any, fault)
    }

    pub fn announce_url(&self) -> String {
        format!("http://{}/announce", self.http)
    }

    pub fn udp_url(&self) -> String {
        format!("udp://{}/announce", self.udp)
    }

    /// Peers the table holds for a hash.
    pub fn peers_for(&self, info_hash: &InfoHash) -> Vec<SocketAddrV4> {
        let t = self.table.lock().unwrap();
        let mut v: Vec<_> = t
            .swarms
            .get(info_hash)
            .map(|s| s.values().map(|p| p.addr).collect())
            .unwrap_or_default();
        v.sort();
        v
    }
}

impl Drop for Tracker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

fn http_response(status: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

fn failure_body(reason: &str) -> Vec<u8> {
    bencode::encode(&Value::dict(vec![(
        "failure reason",
        Value::bytes(reason.as_bytes()),
    )]))
}

/// Pull the BEP 3 parameters out of a query string, refusing anything malformed.
fn parse_announce_query(q: &str) -> Result<(AnnounceRequest, bool), String> {
    let mut params: HashMap<&str, Vec<u8>> = HashMap::new();
    for pair in q.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = pct_decode(v).ok_or("bad percent escape")?;
        params.insert(k, v);
    }
    let fixed = |k: &str| -> Result<[u8; 20], String> {
        params
            .get(k)
            .ok_or(format!("missing {k}"))?
            .as_slice()
            .try_into()
            .map_err(|_| format!("{k} is not 20 bytes"))
    };
    let num = |k: &str| -> Result<Option<u64>, String> {
        match params.get(k) {
            None => Ok(None),
            Some(v) => std::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse().ok())
                .map(Some)
                .ok_or(format!("{k} is not a number")),
        }
    };
    let port = num("port")?.ok_or("missing port")?;
    if port == 0 || port > 65535 {
        return Err("port out of range".into());
    }
    let event = match params.get("event") {
        None => Event::None,
        Some(v) => std::str::from_utf8(v)
            .ok()
            .and_then(Event::from_name)
            .ok_or("unknown event")?,
    };
    let compact = params
        .get("compact")
        .map(|v| v.as_slice() != b"0")
        .unwrap_or(false);
    Ok((
        AnnounceRequest {
            info_hash: fixed("info_hash")?,
            peer_id: fixed("peer_id")?,
            port: port as u16,
            uploaded: num("uploaded")?.unwrap_or(0),
            downloaded: num("downloaded")?.unwrap_or(0),
            left: num("left")?.unwrap_or(0),
            event,
            numwant: num("numwant")?
                .map(|n| n.min(u32::MAX as u64) as u32)
                .unwrap_or(DEFAULT_NUMWANT as u32),
        },
        compact,
    ))
}

fn serve_http(
    mut conn: TcpStream,
    table: &Mutex<Table>,
    stats: &TrackerStats,
    stop: &AtomicBool,
    fault: &TrackerFault,
) -> io::Result<()> {
    conn.set_nonblocking(false)?;
    conn.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while find_subslice(&buf, b"\r\n\r\n").is_none() {
        if buf.len() > 8192 {
            return Ok(());
        }
        let n = conn.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    stats.http_announces.fetch_add(1, Ordering::Relaxed);
    let head = String::from_utf8_lossy(&buf).into_owned();
    let line = head.lines().next().unwrap_or("");
    let mut it = line.split(' ');
    let (method, target) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
    let reply = match fault {
        TrackerFault::Silent => {
            while !stop.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(10));
            }
            return Ok(());
        }
        TrackerFault::ServerError => http_response("500 Internal Server Error", b"oops"),
        TrackerFault::Garbage => http_response("200 OK", b"<html>not bencode</html>"),
        TrackerFault::Oversize => http_response("200 OK", &vec![b'x'; MAX_BODY + 10]),
        _ if method != "GET" => http_response("405 Method Not Allowed", b""),
        _ => {
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            if path != "/announce" {
                http_response("404 Not Found", b"")
            } else {
                match (parse_announce_query(query), fault) {
                    (_, TrackerFault::Failure(r)) => http_response("200 OK", &failure_body(r)),
                    (Err(why), _) => {
                        stats.refused.fetch_add(1, Ordering::Relaxed);
                        http_response("200 OK", &failure_body(&why))
                    }
                    (Ok((req, want_compact)), _) => {
                        let SocketAddr::V4(from) = conn.peer_addr()? else {
                            return Ok(());
                        };
                        let (peers, seeders, leechers) = table.lock().unwrap().announce(&req, from);
                        let mut pairs = vec![
                            ("complete", Value::Int(seeders as i64)),
                            ("incomplete", Value::Int(leechers as i64)),
                            ("interval", Value::Int(60)),
                        ];
                        if want_compact {
                            let mut c = compact(&peers);
                            if *fault == TrackerFault::CompactNotSix {
                                c.extend_from_slice(&[1, 2, 3]);
                            }
                            pairs.push(("peers", Value::bytes(c)));
                        } else {
                            pairs.push((
                                "peers",
                                Value::List(
                                    peers
                                        .iter()
                                        .map(|p| {
                                            Value::dict(vec![
                                                (
                                                    "ip",
                                                    Value::bytes(p.ip().to_string().into_bytes()),
                                                ),
                                                ("port", Value::Int(i64::from(p.port()))),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ));
                        }
                        http_response("200 OK", &bencode::encode(&Value::dict(pairs)))
                    }
                }
            }
        }
    };
    conn.write_all(&reply)
}

fn udp_error(txid: u32, msg: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&ACTION_ERROR.to_be_bytes());
    p.extend_from_slice(&txid.to_be_bytes());
    p.extend_from_slice(msg.as_bytes());
    p
}

fn serve_udp(
    sock: UdpSocket,
    table: &Mutex<Table>,
    stats: &TrackerStats,
    stop: &AtomicBool,
    fault: &TrackerFault,
) {
    let mut issued: HashMap<SocketAddr, HashSet<u64>> = HashMap::new();
    let mut seen_packets = 0u32;
    let mut buf = [0u8; 2048];
    let mut next_conn_id = 0x5eed_0000_0000_0001u64 ^ u64::from(rand_u32());
    while !stop.load(Ordering::Relaxed) {
        let Ok((n, from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        seen_packets += 1;
        if let TrackerFault::DropFirst(k) = fault {
            if seen_packets <= *k {
                continue;
            }
        }
        if *fault == TrackerFault::Silent {
            continue;
        }
        let pkt = &buf[..n];
        if n < 16 {
            continue;
        }
        let action = be32(&pkt[8..12]);
        let txid = be32(&pkt[12..16]);
        let reply_txid = if *fault == TrackerFault::WrongTransaction {
            txid ^ 1
        } else {
            txid
        };
        let reply = match action {
            ACTION_CONNECT if be64(&pkt[0..8]) == UDP_PROTOCOL_ID => {
                stats.udp_connects.fetch_add(1, Ordering::Relaxed);
                next_conn_id = next_conn_id.wrapping_add(0x9E37_79B9);
                issued.entry(from).or_default().insert(next_conn_id);
                let mut r = Vec::new();
                r.extend_from_slice(&ACTION_CONNECT.to_be_bytes());
                r.extend_from_slice(&reply_txid.to_be_bytes());
                r.extend_from_slice(&next_conn_id.to_be_bytes());
                r
            }
            ACTION_ANNOUNCE if n >= 98 => {
                stats.udp_announces.fetch_add(1, Ordering::Relaxed);
                let conn_id = be64(&pkt[0..8]);
                if !issued.get(&from).is_some_and(|s| s.contains(&conn_id)) {
                    stats.refused.fetch_add(1, Ordering::Relaxed);
                    udp_error(reply_txid, "unknown connection id")
                } else if let TrackerFault::Failure(reason) = fault {
                    udp_error(reply_txid, reason)
                } else {
                    let port = u16::from_be_bytes([pkt[96], pkt[97]]);
                    let numwant = i32::from_be_bytes([pkt[92], pkt[93], pkt[94], pkt[95]]);
                    let Some(event) = Event::from_udp(be32(&pkt[80..84])) else {
                        stats.refused.fetch_add(1, Ordering::Relaxed);
                        sock.send_to(&udp_error(reply_txid, "unknown event"), from)
                            .ok();
                        continue;
                    };
                    let SocketAddr::V4(from4) = from else {
                        continue;
                    };
                    let req = AnnounceRequest {
                        info_hash: pkt[16..36].try_into().unwrap(),
                        peer_id: pkt[36..56].try_into().unwrap(),
                        downloaded: be64(&pkt[56..64]),
                        left: be64(&pkt[64..72]),
                        uploaded: be64(&pkt[72..80]),
                        event,
                        port,
                        numwant: if numwant < 0 {
                            DEFAULT_NUMWANT as u32
                        } else {
                            numwant as u32
                        },
                    };
                    if port == 0 {
                        stats.refused.fetch_add(1, Ordering::Relaxed);
                        udp_error(reply_txid, "port out of range")
                    } else {
                        let (peers, seeders, leechers) =
                            table.lock().unwrap().announce(&req, from4);
                        let mut r = Vec::new();
                        r.extend_from_slice(&ACTION_ANNOUNCE.to_be_bytes());
                        r.extend_from_slice(&reply_txid.to_be_bytes());
                        r.extend_from_slice(&60u32.to_be_bytes());
                        r.extend_from_slice(&leechers.to_be_bytes());
                        r.extend_from_slice(&seeders.to_be_bytes());
                        r.extend_from_slice(&compact(&peers));
                        if *fault == TrackerFault::CompactNotSix {
                            r.extend_from_slice(&[1, 2, 3]);
                        }
                        r
                    }
                }
            }
            _ => {
                stats.refused.fetch_add(1, Ordering::Relaxed);
                udp_error(reply_txid, "bad request")
            }
        };
        let _ = sock.send_to(&reply, from);
    }
}

// ---- keeping a swarm announced ---------------------------------------------------------------

/// Announces `started` on creation and `stopped` on `stop` or drop, so the tracker's table follows the process.
pub struct Announcer {
    urls: Vec<String>,
    info_hash: InfoHash,
    peer_id: PeerId,
    port: u16,
    timeout: Duration,
    stopped: bool,
}

impl Announcer {
    /// Returns the announcer and each tracker's outcome for the first announce.
    pub fn start(
        urls: Vec<String>,
        info_hash: InfoHash,
        peer_id: PeerId,
        port: u16,
        left: u64,
        timeout: Duration,
    ) -> (Announcer, Discovery) {
        let d = discover(
            &urls,
            &AnnounceRequest::new(info_hash, peer_id, port, left, Event::Started),
            None,
            timeout,
        );
        (
            Announcer {
                urls,
                info_hash,
                peer_id,
                port,
                timeout,
                stopped: false,
            },
            d,
        )
    }

    /// Tell every tracker the download finished (`completed`, nothing left).
    pub fn complete(&self) {
        let req =
            AnnounceRequest::new(self.info_hash, self.peer_id, self.port, 0, Event::Completed);
        for u in &self.urls {
            let _ = announce(u, &req, self.timeout);
        }
    }

    pub fn stop(&mut self) {
        if !self.stopped {
            self.stopped = true;
            let req =
                AnnounceRequest::new(self.info_hash, self.peer_id, self.port, 0, Event::Stopped);
            for u in &self.urls {
                let _ = announce(u, &req, self.timeout);
            }
        }
    }
}

impl Drop for Announcer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dict(pairs: Vec<(&str, Value)>) -> Vec<u8> {
        bencode::encode(&Value::dict(pairs))
    }

    #[test]
    fn every_byte_value_survives_percent_encoding() {
        let all: Vec<u8> = (0..=255).collect();
        let enc = pct_encode(&all);
        assert!(enc.is_ascii());
        assert_eq!(pct_decode(&enc).unwrap(), all);
        assert_eq!(pct_encode(b"aZ09-._~"), "aZ09-._~");
        assert_eq!(pct_encode(&[0x00, 0x20, 0xff, b'%']), "%00%20%FF%25");
    }

    #[test]
    fn a_broken_percent_escape_does_not_decode() {
        assert!(pct_decode("%").is_none());
        assert!(pct_decode("%4").is_none());
        assert!(pct_decode("%zz").is_none());
        assert_eq!(pct_decode("a+b").unwrap(), b"a+b");
    }

    #[test]
    fn the_announce_target_carries_every_bep3_field() {
        let mut req = AnnounceRequest::new([0xab; 20], [b'x'; 20], 6881, 42, Event::Started);
        req.uploaded = 7;
        req.downloaded = 9;
        let t = announce_target("/announce", &req);
        assert!(t.starts_with("/announce?info_hash=%AB%AB"));
        for needle in [
            "&peer_id=xxxxxxxxxxxxxxxxxxxx",
            "&port=6881",
            "&uploaded=7",
            "&downloaded=9",
            "&left=42",
            "&compact=1",
            "&numwant=50",
            "&event=started",
        ] {
            assert!(t.contains(needle), "{needle} missing from {t}");
        }
        // A url that already has a query gets & not a second ?.
        assert!(announce_target("/a?passkey=k", &req).starts_with("/a?passkey=k&info_hash="));
        // No event, no event parameter.
        req.event = Event::None;
        assert!(!announce_target("/announce", &req).contains("event="));
    }

    #[test]
    fn urls_parse_with_default_ports_and_refuse_other_schemes() {
        let u = parse_http_url("http://tracker.test/announce").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("tracker.test", 80, "/announce")
        );
        let u = parse_http_url("http://127.0.0.1:6969").unwrap();
        assert_eq!((u.port, u.path.as_str()), (6969, "/"));
        assert!(parse_http_url("https://t.test/announce").is_err());
        assert!(parse_http_url("http://:80/x").is_err());
        assert!(parse_http_url("http://user@host/x").is_err());
        assert!(parse_http_url("http://host:99999/x").is_err());
    }

    #[test]
    fn a_compact_peer_list_decodes_six_bytes_at_a_time() {
        let mut peers = Vec::new();
        peers.extend_from_slice(&[10, 0, 0, 1, 0x1a, 0xe1]); // 10.0.0.1:6881
        peers.extend_from_slice(&[192, 168, 1, 2, 0x00, 0x50]); // 192.168.1.2:80
        let body = dict(vec![
            ("complete", Value::Int(3)),
            ("incomplete", Value::Int(4)),
            ("interval", Value::Int(1800)),
            ("peers", Value::bytes(peers)),
        ]);
        let r = parse_announce_body(&body).unwrap();
        assert_eq!(r.interval, 1800);
        assert_eq!((r.complete, r.incomplete), (Some(3), Some(4)));
        assert_eq!(
            r.peers,
            vec![
                "10.0.0.1:6881".parse::<SocketAddrV4>().unwrap(),
                "192.168.1.2:80".parse().unwrap()
            ]
        );
    }

    #[test]
    fn a_compact_list_that_is_not_a_multiple_of_six_is_refused_whole() {
        let body = dict(vec![
            ("interval", Value::Int(60)),
            ("peers", Value::bytes(vec![1, 2, 3, 4, 0, 80, 9])),
        ]);
        assert!(matches!(
            parse_announce_body(&body),
            Err(TrackerError::Malformed(_))
        ));
    }

    #[test]
    fn a_peer_on_port_zero_is_dropped_not_dialled() {
        let body = dict(vec![
            ("interval", Value::Int(60)),
            (
                "peers",
                Value::bytes(vec![1, 2, 3, 4, 0, 0, 5, 6, 7, 8, 0, 80]),
            ),
        ]);
        let r = parse_announce_body(&body).unwrap();
        assert_eq!(r.peers, vec!["5.6.7.8:80".parse::<SocketAddrV4>().unwrap()]);
    }

    #[test]
    fn the_dictionary_peer_form_is_read_and_unusable_entries_skipped() {
        let good = Value::dict(vec![
            ("ip", Value::bytes(b"10.1.2.3".to_vec())),
            ("port", Value::Int(51413)),
        ]);
        let v6 = Value::dict(vec![
            ("ip", Value::bytes(b"::1".to_vec())),
            ("port", Value::Int(1)),
        ]);
        let big_port = Value::dict(vec![
            ("ip", Value::bytes(b"10.1.2.4".to_vec())),
            ("port", Value::Int(70000)),
        ]);
        let body = dict(vec![
            ("interval", Value::Int(60)),
            ("peers", Value::List(vec![good, v6, big_port])),
        ]);
        let r = parse_announce_body(&body).unwrap();
        assert_eq!(
            r.peers,
            vec!["10.1.2.3:51413".parse::<SocketAddrV4>().unwrap()]
        );
    }

    #[test]
    fn a_failure_reason_is_reported_even_next_to_other_keys() {
        let body = dict(vec![
            (
                "failure reason",
                Value::bytes(b"torrent not registered".to_vec()),
            ),
            ("interval", Value::Int(60)),
            ("peers", Value::bytes(vec![1, 2, 3, 4, 0, 80])),
        ]);
        match parse_announce_body(&body) {
            Err(TrackerError::Failure(s)) => assert_eq!(s, "torrent not registered"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn answers_that_are_not_announce_dictionaries_are_refused() {
        for body in [
            b"".to_vec(),
            b"i5e".to_vec(),
            b"le".to_vec(),
            b"<html>".to_vec(),
            dict(vec![("peers", Value::bytes(Vec::new()))]), // no interval
            dict(vec![("interval", Value::Int(-1))]),
            dict(vec![("interval", Value::Int(5)), ("peers", Value::Int(3))]),
        ] {
            assert!(parse_announce_body(&body).is_err(), "{body:?} was accepted");
        }
        // No peers key at all is an empty swarm, not an error.
        let r = parse_announce_body(&dict(vec![("interval", Value::Int(5))])).unwrap();
        assert!(r.peers.is_empty());
    }

    #[test]
    fn chunked_bodies_are_reassembled_and_a_partial_one_waits_for_more() {
        assert_eq!(
            dechunk(b"5\r\nhello\r\n4\r\n abc\r\n0\r\n\r\n")
                .unwrap()
                .unwrap(),
            b"hello abc"
        );
        assert_eq!(
            dechunk(b"A;ext=1\r\n0123456789\r\n0\r\n\r\n")
                .unwrap()
                .unwrap(),
            b"0123456789"
        );
        assert!(dechunk(b"5\r\nhel").unwrap().is_none());
        assert!(dechunk(b"5\r\nhello\r\n").unwrap().is_none());
        assert!(dechunk(b"zz\r\nhello\r\n").is_err());
        let huge = format!("{:x}\r\n", MAX_BODY + 1);
        assert!(matches!(
            dechunk(huge.as_bytes()),
            Err(TrackerError::BodyTooLarge)
        ));
    }

    #[test]
    fn the_table_hands_back_others_counts_seeders_and_forgets_on_stopped() {
        let mut t = Table::default();
        let h = [1; 20];
        let from = |p: u16| SocketAddrV4::new(Ipv4Addr::LOCALHOST, p);
        let seed = AnnounceRequest::new(h, [b'a'; 20], 7001, 0, Event::Started);
        let (peers, s, l) = t.announce(&seed, from(50000));
        assert!(peers.is_empty());
        assert_eq!((s, l), (1, 0));
        let leech = AnnounceRequest::new(h, [b'b'; 20], 7002, 100, Event::Started);
        let (peers, s, l) = t.announce(&leech, from(50001));
        assert_eq!(peers, vec![from(7001)]);
        assert_eq!((s, l), (1, 1));
        // The same peer announcing again replaces its entry.
        let (_, s, l) = t.announce(
            &AnnounceRequest::new(h, [b'b'; 20], 7002, 0, Event::Completed),
            from(50001),
        );
        assert_eq!((s, l), (2, 0));
        let stop = AnnounceRequest::new(h, [b'a'; 20], 7001, 0, Event::Stopped);
        let (peers, s, _) = t.announce(&stop, from(50000));
        assert_eq!(peers, vec![from(7002)]);
        assert_eq!(s, 1);
        let stop_b = AnnounceRequest::new(h, [b'b'; 20], 7002, 0, Event::Stopped);
        t.announce(&stop_b, from(50001));
        assert!(t.swarms.is_empty());
    }

    #[test]
    fn numwant_limits_the_list_and_is_capped() {
        let mut t = Table::default();
        let h = [2; 20];
        for i in 0..80u16 {
            let mut id = [0u8; 20];
            id[0] = i as u8;
            t.announce(
                &AnnounceRequest::new(h, id, 9000 + i, 5, Event::Started),
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40000 + i),
            );
        }
        let mut ask = AnnounceRequest::new(h, [0xee; 20], 9999, 5, Event::Started);
        ask.numwant = 10;
        assert_eq!(
            t.announce(&ask, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41000))
                .0
                .len(),
            10
        );
        ask.numwant = 5000;
        assert_eq!(
            t.announce(&ask, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41000))
                .0
                .len(),
            DEFAULT_NUMWANT
        );
    }

    #[test]
    fn the_server_side_query_parser_refuses_what_a_bad_client_sends() {
        let ok = format!(
            "info_hash={}&peer_id={}&port=6881&left=5&event=started",
            pct_encode(&[7; 20]),
            pct_encode(&[8; 20])
        );
        let (req, compact) = parse_announce_query(&ok).unwrap();
        assert_eq!((req.port, req.left, req.event), (6881, 5, Event::Started));
        assert!(!compact);
        let with = |s: &str| format!("{ok}&{s}");
        assert!(parse_announce_query(&with("compact=1")).unwrap().1);
        for (q, why) in [
            (
                format!("peer_id={}&port=1", pct_encode(&[8; 20])),
                "no info_hash",
            ),
            (
                format!("info_hash={}&peer_id=short&port=1", pct_encode(&[7; 20])),
                "short peer id",
            ),
            (with("port=0"), "port zero"),
            (with("port=70000"), "port too big"),
            (with("event=bogus"), "unknown event"),
            (with("left=abc"), "left not a number"),
            (with("info_hash=%zz"), "bad escape"),
        ] {
            assert!(parse_announce_query(&q).is_err(), "{why} was accepted");
        }
    }
}
