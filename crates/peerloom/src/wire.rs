//! Peer wire protocol (BEP 3, with the BEP 10 extension message).
//!
//! Frames are a four byte big-endian length followed by that many bytes. The
//! incremental `FrameDecoder` refuses a frame whose declared length is above the
//! limit as soon as the four prefix bytes arrive, before any buffer grows.

use std::fmt;
use std::io::{self, Read, Write};

pub const PROTOCOL: &[u8; 19] = b"BitTorrent protocol";
pub const HANDSHAKE_LEN: usize = 68;
/// Block size every mainstream client uses and enforces on requests.
pub const BLOCK_SIZE: u32 = 16 * 1024;
/// BEP 10: reserved byte 5, mask 0x10.
pub const EXT_BIT: (usize, u8) = (5, 0x10);
/// BEP 5: reserved byte 7, mask 0x01.
pub const DHT_BIT: (usize, u8) = (7, 0x01);

pub type InfoHash = [u8; 20];
pub type PeerId = [u8; 20];

#[derive(Debug)]
pub enum WireError {
    Io(io::Error),
    FrameTooLarge { declared: u32, limit: u32 },
    BadPayload(&'static str),
    UnknownId(u8),
    BadHandshake(&'static str),
    InfoHashMismatch,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Io(e) => write!(f, "io: {e}"),
            WireError::FrameTooLarge { declared, limit } => {
                write!(
                    f,
                    "frame of {declared} bytes is above the {limit} byte limit"
                )
            }
            WireError::BadPayload(what) => write!(f, "bad payload: {what}"),
            WireError::UnknownId(id) => write!(f, "unknown message id {id}"),
            WireError::BadHandshake(what) => write!(f, "bad handshake: {what}"),
            WireError::InfoHashMismatch => write!(f, "peer announced a different info hash"),
        }
    }
}

impl std::error::Error for WireError {}

impl From<io::Error> for WireError {
    fn from(e: io::Error) -> Self {
        WireError::Io(e)
    }
}

/// Largest frame a peer may send for a torrent of `num_pieces` pieces: a block
/// message with room for an extension header, or a full bitfield.
pub fn max_frame_len(num_pieces: usize) -> u32 {
    let block = BLOCK_SIZE + 1024;
    let bitfield = 1 + num_pieces.div_ceil(8) as u32;
    block.max(bitfield)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handshake {
    pub reserved: [u8; 8],
    pub info_hash: InfoHash,
    pub peer_id: PeerId,
}

impl Handshake {
    pub fn new(info_hash: InfoHash, peer_id: PeerId, extensions: bool, dht: bool) -> Self {
        let mut reserved = [0u8; 8];
        if extensions {
            reserved[EXT_BIT.0] |= EXT_BIT.1;
        }
        if dht {
            reserved[DHT_BIT.0] |= DHT_BIT.1;
        }
        Handshake {
            reserved,
            info_hash,
            peer_id,
        }
    }

    pub fn supports_extensions(&self) -> bool {
        self.reserved[EXT_BIT.0] & EXT_BIT.1 != 0
    }

    pub fn supports_dht(&self) -> bool {
        self.reserved[DHT_BIT.0] & DHT_BIT.1 != 0
    }

    pub fn encode(&self) -> [u8; HANDSHAKE_LEN] {
        let mut b = [0u8; HANDSHAKE_LEN];
        b[0] = 19;
        b[1..20].copy_from_slice(PROTOCOL);
        b[20..28].copy_from_slice(&self.reserved);
        b[28..48].copy_from_slice(&self.info_hash);
        b[48..68].copy_from_slice(&self.peer_id);
        b
    }

    pub fn decode(b: &[u8; HANDSHAKE_LEN]) -> Result<Handshake, WireError> {
        if b[0] != 19 {
            return Err(WireError::BadHandshake("protocol string length is not 19"));
        }
        if &b[1..20] != PROTOCOL {
            return Err(WireError::BadHandshake(
                "protocol string is not BitTorrent protocol",
            ));
        }
        Ok(Handshake {
            reserved: b[20..28].try_into().unwrap(),
            info_hash: b[28..48].try_into().unwrap(),
            peer_id: b[48..68].try_into().unwrap(),
        })
    }

    pub fn write_to(&self, w: &mut impl Write) -> Result<(), WireError> {
        w.write_all(&self.encode())?;
        Ok(())
    }

    pub fn read_from(r: &mut impl Read) -> Result<Handshake, WireError> {
        let mut b = [0u8; HANDSHAKE_LEN];
        r.read_exact(&mut b)?;
        Handshake::decode(&b)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    KeepAlive,
    Choke,
    Unchoke,
    Interested,
    NotInterested,
    Have(u32),
    Bitfield(Vec<u8>),
    Request {
        index: u32,
        begin: u32,
        length: u32,
    },
    Piece {
        index: u32,
        begin: u32,
        data: Vec<u8>,
    },
    Cancel {
        index: u32,
        begin: u32,
        length: u32,
    },
    Port(u16),
    Extended {
        id: u8,
        payload: Vec<u8>,
    },
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}

impl Message {
    /// Length-prefixed bytes, ready to write.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        match self {
            Message::KeepAlive => {}
            Message::Choke => body.push(0),
            Message::Unchoke => body.push(1),
            Message::Interested => body.push(2),
            Message::NotInterested => body.push(3),
            Message::Have(i) => {
                body.push(4);
                body.extend_from_slice(&i.to_be_bytes());
            }
            Message::Bitfield(bits) => {
                body.push(5);
                body.extend_from_slice(bits);
            }
            Message::Request {
                index,
                begin,
                length,
            }
            | Message::Cancel {
                index,
                begin,
                length,
            } => {
                body.push(if matches!(self, Message::Request { .. }) {
                    6
                } else {
                    8
                });
                body.extend_from_slice(&index.to_be_bytes());
                body.extend_from_slice(&begin.to_be_bytes());
                body.extend_from_slice(&length.to_be_bytes());
            }
            Message::Piece { index, begin, data } => {
                body.push(7);
                body.extend_from_slice(&index.to_be_bytes());
                body.extend_from_slice(&begin.to_be_bytes());
                body.extend_from_slice(data);
            }
            Message::Port(p) => {
                body.push(9);
                body.extend_from_slice(&p.to_be_bytes());
            }
            Message::Extended { id, payload } => {
                body.push(20);
                body.push(*id);
                body.extend_from_slice(payload);
            }
        }
        let mut out = Vec::with_capacity(4 + body.len());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// Decode one frame body (without the length prefix). An empty body is a keep-alive.
    pub fn decode(body: &[u8]) -> Result<Message, WireError> {
        let Some((&id, rest)) = body.split_first() else {
            return Ok(Message::KeepAlive);
        };
        let need = |n: usize, what: &'static str| {
            if rest.len() == n {
                Ok(())
            } else {
                Err(WireError::BadPayload(what))
            }
        };
        Ok(match id {
            0 => {
                need(0, "choke carries no payload")?;
                Message::Choke
            }
            1 => {
                need(0, "unchoke carries no payload")?;
                Message::Unchoke
            }
            2 => {
                need(0, "interested carries no payload")?;
                Message::Interested
            }
            3 => {
                need(0, "not interested carries no payload")?;
                Message::NotInterested
            }
            4 => {
                need(4, "have is four bytes")?;
                Message::Have(be32(rest))
            }
            5 => Message::Bitfield(rest.to_vec()),
            6 | 8 => {
                need(12, "request and cancel are twelve bytes")?;
                let (index, begin, length) = (be32(rest), be32(&rest[4..]), be32(&rest[8..]));
                if id == 6 {
                    Message::Request {
                        index,
                        begin,
                        length,
                    }
                } else {
                    Message::Cancel {
                        index,
                        begin,
                        length,
                    }
                }
            }
            7 => {
                if rest.len() < 8 {
                    return Err(WireError::BadPayload("piece needs index and begin"));
                }
                Message::Piece {
                    index: be32(rest),
                    begin: be32(&rest[4..]),
                    data: rest[8..].to_vec(),
                }
            }
            9 => {
                need(2, "port is two bytes")?;
                Message::Port(u16::from_be_bytes([rest[0], rest[1]]))
            }
            20 => {
                let Some((&ext, payload)) = rest.split_first() else {
                    return Err(WireError::BadPayload("extended message has no id"));
                };
                Message::Extended {
                    id: ext,
                    payload: payload.to_vec(),
                }
            }
            other => return Err(WireError::UnknownId(other)),
        })
    }
}

/// Incremental decoder: push whatever bytes arrived, pull whole messages.
#[derive(Debug)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    limit: u32,
}

impl FrameDecoder {
    pub fn new(limit: u32) -> Self {
        FrameDecoder {
            buf: Vec::new(),
            limit,
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// The next whole message, `Ok(None)` when more bytes are needed.
    pub fn next_message(&mut self) -> Result<Option<Message>, WireError> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let declared = be32(&self.buf);
        if declared > self.limit {
            return Err(WireError::FrameTooLarge {
                declared,
                limit: self.limit,
            });
        }
        let total = 4 + declared as usize;
        if self.buf.len() < total {
            return Ok(None);
        }
        let msg = Message::decode(&self.buf[4..total])?;
        self.buf.drain(..total);
        Ok(Some(msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samples() -> Vec<Message> {
        vec![
            Message::KeepAlive,
            Message::Choke,
            Message::Unchoke,
            Message::Interested,
            Message::NotInterested,
            Message::Have(77),
            Message::Bitfield(vec![0b1010_0000, 0xff]),
            Message::Request {
                index: 3,
                begin: 16384,
                length: 16384,
            },
            Message::Piece {
                index: 3,
                begin: 0,
                data: vec![1, 2, 3, 4, 5],
            },
            Message::Cancel {
                index: 1,
                begin: 0,
                length: 16384,
            },
            Message::Port(6881),
            Message::Extended {
                id: 0,
                payload: b"d1:md11:ut_metadatai1eee".to_vec(),
            },
        ]
    }

    #[test]
    fn every_message_roundtrips() {
        for m in samples() {
            let bytes = m.encode();
            let mut d = FrameDecoder::new(65536);
            d.push(&bytes);
            assert_eq!(d.next_message().unwrap(), Some(m));
            assert_eq!(d.buffered(), 0);
        }
    }

    #[test]
    fn byte_by_byte_delivery_gives_the_same_messages() {
        let all: Vec<u8> = samples().iter().flat_map(Message::encode).collect();
        let mut d = FrameDecoder::new(65536);
        let mut got = Vec::new();
        for b in &all {
            d.push(&[*b]);
            while let Some(m) = d.next_message().unwrap() {
                got.push(m);
            }
        }
        assert_eq!(got, samples());
    }

    #[test]
    fn the_wire_bytes_match_bep3() {
        assert_eq!(Message::Have(1).encode(), vec![0, 0, 0, 5, 4, 0, 0, 0, 1]);
        assert_eq!(Message::Interested.encode(), vec![0, 0, 0, 1, 2]);
        assert_eq!(Message::KeepAlive.encode(), vec![0, 0, 0, 0]);
        assert_eq!(
            Message::Request {
                index: 1,
                begin: 2,
                length: 3
            }
            .encode(),
            vec![0, 0, 0, 13, 6, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3]
        );
    }

    #[test]
    fn an_oversize_frame_is_refused_from_the_prefix_alone() {
        let mut d = FrameDecoder::new(1000);
        d.push(&2_000_000_000u32.to_be_bytes());
        match d.next_message() {
            Err(WireError::FrameTooLarge { declared, limit }) => {
                assert_eq!((declared, limit), (2_000_000_000, 1000));
            }
            other => panic!("expected FrameTooLarge, got {other:?}"),
        }
        // exactly at the limit is fine
        let mut d = FrameDecoder::new(9);
        d.push(&Message::Have(1).encode());
        assert!(d.next_message().unwrap().is_some());
        let mut d = FrameDecoder::new(4);
        d.push(&Message::Have(1).encode());
        assert!(matches!(
            d.next_message(),
            Err(WireError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn malformed_payloads_are_errors() {
        for body in [
            vec![0u8, 1],        // choke with payload
            vec![4, 0, 0],       // short have
            vec![6, 0, 0, 0],    // short request
            vec![7, 0, 0, 0, 1], // piece without begin
            vec![9, 1],          // short port
            vec![20],            // extended without id
        ] {
            assert!(Message::decode(&body).is_err(), "{body:?}");
        }
        assert!(matches!(
            Message::decode(&[99]),
            Err(WireError::UnknownId(99))
        ));
    }

    #[test]
    fn handshake_roundtrip_and_bits() {
        let h = Handshake::new([1; 20], [2; 20], true, true);
        assert!(h.supports_extensions() && h.supports_dht());
        let enc = h.encode();
        assert_eq!(enc[0], 19);
        assert_eq!(&enc[1..20], b"BitTorrent protocol");
        assert_eq!(enc[25], 0x10);
        assert_eq!(enc[27], 0x01);
        assert_eq!(Handshake::decode(&enc).unwrap(), h);
        let plain = Handshake::new([1; 20], [2; 20], false, false);
        assert!(!plain.supports_extensions() && !plain.supports_dht());
    }

    #[test]
    fn handshake_refuses_wrong_protocol_string() {
        let mut enc = Handshake::new([1; 20], [2; 20], false, false).encode();
        enc[3] = b'X';
        assert!(Handshake::decode(&enc).is_err());
        let mut enc = Handshake::new([1; 20], [2; 20], false, false).encode();
        enc[0] = 18;
        assert!(Handshake::decode(&enc).is_err());
    }

    #[test]
    fn max_frame_len_covers_a_block_and_a_big_bitfield() {
        assert_eq!(max_frame_len(10), BLOCK_SIZE + 1024);
        assert_eq!(max_frame_len(1_000_000), 1 + 125_000);
    }
}
