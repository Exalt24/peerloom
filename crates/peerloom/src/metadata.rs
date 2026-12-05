//! BEP 9 metadata exchange over the BEP 10 extension message: how a client
//! holding only a magnet link gets the info dictionary from a peer.
//!
//! The fetched bytes are accepted only if their SHA-1 equals the info hash the
//! magnet link named, so a peer can withhold metadata but cannot swap it.

use crate::wire::{max_frame_len, FrameDecoder, Handshake, Message, PeerId, WireError};
use peerloom_core::bencode::{self, Value};
use peerloom_core::metainfo::{self, Info};
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

pub const METADATA_BLOCK: usize = 16 * 1024;
/// Largest info dictionary a client will accept from a peer.
pub const MAX_METADATA_SIZE: usize = 8 * 1024 * 1024;
/// The extension id this implementation uses for messages sent to it.
pub const OUR_UT_METADATA_ID: u8 = 1;

#[derive(Debug)]
pub enum MetaError {
    Wire(WireError),
    NoExtensionSupport,
    NoMetadataSupport,
    BadSize(i64),
    Rejected(u32),
    BadReply(&'static str),
    Timeout,
    Verify(metainfo::Error),
}

impl fmt::Display for MetaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MetaError::Wire(e) => write!(f, "{e}"),
            MetaError::NoExtensionSupport => {
                write!(f, "peer does not speak the extension protocol")
            }
            MetaError::NoMetadataSupport => write!(f, "peer does not offer ut_metadata"),
            MetaError::BadSize(n) => write!(f, "metadata size {n} is not acceptable"),
            MetaError::Rejected(p) => write!(f, "peer rejected metadata piece {p}"),
            MetaError::BadReply(w) => write!(f, "bad metadata reply: {w}"),
            MetaError::Timeout => write!(f, "timed out"),
            MetaError::Verify(e) => write!(f, "metadata failed verification: {e}"),
        }
    }
}

impl std::error::Error for MetaError {}

impl From<WireError> for MetaError {
    fn from(e: WireError) -> Self {
        MetaError::Wire(e)
    }
}

impl From<std::io::Error> for MetaError {
    fn from(e: std::io::Error) -> Self {
        MetaError::Wire(e.into())
    }
}

/// Extension handshake payload advertising ut_metadata under `id`.
pub fn extension_handshake(id: u8, metadata_size: Option<usize>) -> Vec<u8> {
    let mut pairs = vec![
        (
            "m",
            Value::dict(vec![("ut_metadata", Value::Int(id as i64))]),
        ),
        ("v", Value::bytes("peerloom 0.1")),
    ];
    if let Some(n) = metadata_size {
        pairs.push(("metadata_size", Value::Int(n as i64)));
    }
    bencode::encode(&Value::dict(pairs))
}

/// What a peer's extension handshake says: its id for ut_metadata and the size.
pub fn parse_extension_handshake(payload: &[u8]) -> Option<(u8, Option<i64>)> {
    let v = bencode::decode(payload).ok()?;
    let id = v.get("m")?.get("ut_metadata")?.as_int()?;
    if !(1..=255).contains(&id) {
        return None;
    }
    Some((id as u8, v.get("metadata_size").and_then(Value::as_int)))
}

pub fn request_payload(piece: u32) -> Vec<u8> {
    bencode::encode(&Value::dict(vec![
        ("msg_type", Value::Int(0)),
        ("piece", Value::Int(piece as i64)),
    ]))
}

/// Answer a metadata request: a data message for a piece we hold, otherwise a reject.
pub fn answer_request(info_bytes: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    let (v, _) = bencode::decode_prefix(payload).ok()?;
    if v.get("msg_type")?.as_int()? != 0 {
        return None;
    }
    let piece = v.get("piece")?.as_int()?;
    let start = usize::try_from(piece).ok()?.checked_mul(METADATA_BLOCK)?;
    if start >= info_bytes.len() {
        return Some(bencode::encode(&Value::dict(vec![
            ("msg_type", Value::Int(2)),
            ("piece", Value::Int(piece)),
        ])));
    }
    let end = (start + METADATA_BLOCK).min(info_bytes.len());
    let mut out = bencode::encode(&Value::dict(vec![
        ("msg_type", Value::Int(1)),
        ("piece", Value::Int(piece)),
        ("total_size", Value::Int(info_bytes.len() as i64)),
    ]));
    out.extend_from_slice(&info_bytes[start..end]);
    Some(out)
}

enum Reply {
    Data {
        piece: u32,
        total: i64,
        bytes: Vec<u8>,
    },
    Reject(u32),
}

fn parse_reply(payload: &[u8]) -> Result<Reply, MetaError> {
    let (v, used) =
        bencode::decode_prefix(payload).map_err(|_| MetaError::BadReply("not bencode"))?;
    let kind = v
        .get("msg_type")
        .and_then(Value::as_int)
        .ok_or(MetaError::BadReply("no msg_type"))?;
    let piece = v
        .get("piece")
        .and_then(Value::as_int)
        .ok_or(MetaError::BadReply("no piece"))?;
    let piece = u32::try_from(piece).map_err(|_| MetaError::BadReply("piece out of range"))?;
    match kind {
        1 => Ok(Reply::Data {
            piece,
            total: v
                .get("total_size")
                .and_then(Value::as_int)
                .ok_or(MetaError::BadReply("no total_size"))?,
            bytes: payload[used..].to_vec(),
        }),
        2 => Ok(Reply::Reject(piece)),
        _ => Err(MetaError::BadReply("unexpected msg_type")),
    }
}

fn next_message(
    stream: &mut TcpStream,
    dec: &mut FrameDecoder,
    deadline: Instant,
) -> Result<Message, MetaError> {
    loop {
        if let Some(m) = dec.next_message()? {
            return Ok(m);
        }
        if Instant::now() >= deadline {
            return Err(MetaError::Timeout);
        }
        let mut buf = [0u8; 4096];
        match stream.read(&mut buf) {
            Ok(0) => {
                return Err(MetaError::Wire(WireError::Io(
                    std::io::ErrorKind::UnexpectedEof.into(),
                )))
            }
            Ok(n) => dec.push(&buf[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// Fetch and verify the info dictionary for `info_hash` from the peer at `addr`.
pub fn fetch_metadata(
    addr: SocketAddr,
    info_hash: [u8; 20],
    peer_id: PeerId,
    timeout: Duration,
) -> Result<Info, MetaError> {
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(Duration::from_millis(100)))?;
    stream.set_nodelay(true)?;
    Handshake::new(info_hash, peer_id, true, false).write_to(&mut stream)?;
    let theirs = Handshake::read_from(&mut stream)?;
    if theirs.info_hash != info_hash {
        return Err(WireError::InfoHashMismatch.into());
    }
    if !theirs.supports_extensions() {
        return Err(MetaError::NoExtensionSupport);
    }
    stream.write_all(
        &Message::Extended {
            id: 0,
            payload: extension_handshake(OUR_UT_METADATA_ID, None),
        }
        .encode(),
    )?;
    let mut dec = FrameDecoder::new(max_frame_len(0).max(METADATA_BLOCK as u32 + 1024));
    let (their_id, size) = loop {
        if let Message::Extended { id: 0, payload } = next_message(&mut stream, &mut dec, deadline)?
        {
            break parse_extension_handshake(&payload).ok_or(MetaError::NoMetadataSupport)?;
        }
    };
    let size = size.ok_or(MetaError::BadSize(0))?;
    if size <= 0 || size as usize > MAX_METADATA_SIZE {
        return Err(MetaError::BadSize(size));
    }
    let size = size as usize;
    let pieces = size.div_ceil(METADATA_BLOCK);
    for p in 0..pieces {
        stream.write_all(
            &Message::Extended {
                id: their_id,
                payload: request_payload(p as u32),
            }
            .encode(),
        )?;
    }
    let mut got: Vec<Option<Vec<u8>>> = vec![None; pieces];
    while got.iter().any(Option::is_none) {
        let Message::Extended { id, payload } = next_message(&mut stream, &mut dec, deadline)?
        else {
            continue;
        };
        if id != OUR_UT_METADATA_ID {
            continue;
        }
        match parse_reply(&payload)? {
            Reply::Reject(p) => return Err(MetaError::Rejected(p)),
            Reply::Data {
                piece,
                total,
                bytes,
            } => {
                let piece = piece as usize;
                if total != size as i64 || piece >= pieces {
                    return Err(MetaError::BadReply("size or piece number changed"));
                }
                let want = if piece + 1 == pieces {
                    size - piece * METADATA_BLOCK
                } else {
                    METADATA_BLOCK
                };
                if bytes.len() != want {
                    return Err(MetaError::BadReply("wrong block length"));
                }
                got[piece] = Some(bytes);
            }
        }
    }
    let all: Vec<u8> = got.into_iter().flatten().flatten().collect();
    Info::from_metadata(&all, &info_hash).map_err(MetaError::Verify)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_payload_roundtrip() {
        let p = extension_handshake(1, Some(31235));
        assert_eq!(parse_extension_handshake(&p), Some((1, Some(31235))));
        assert_eq!(
            parse_extension_handshake(&extension_handshake(7, None)),
            Some((7, None))
        );
        assert_eq!(parse_extension_handshake(b"de"), None);
        assert_eq!(parse_extension_handshake(b"d1:md11:ut_metadatai0eee"), None);
    }

    #[test]
    fn answers_cover_data_last_short_block_and_reject() {
        let info: Vec<u8> = (0..(METADATA_BLOCK * 2 + 100))
            .map(|i| (i % 251) as u8)
            .collect();
        let r0 = answer_request(&info, &request_payload(0)).unwrap();
        let Reply::Data {
            piece,
            total,
            bytes,
        } = parse_reply(&r0).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            (piece, total as usize, bytes.len()),
            (0, info.len(), METADATA_BLOCK)
        );
        assert_eq!(bytes, info[..METADATA_BLOCK]);
        let r2 = answer_request(&info, &request_payload(2)).unwrap();
        let Reply::Data { bytes, .. } = parse_reply(&r2).unwrap() else {
            panic!()
        };
        assert_eq!(bytes.len(), 100);
        let r3 = answer_request(&info, &request_payload(3)).unwrap();
        assert!(matches!(parse_reply(&r3).unwrap(), Reply::Reject(3)));
        assert!(answer_request(&info, b"garbage").is_none());
        let not_a_request = bencode::encode(&Value::dict(vec![
            ("msg_type", Value::Int(1)),
            ("piece", Value::Int(0)),
        ]));
        assert!(answer_request(&info, &not_a_request).is_none());
    }
}
