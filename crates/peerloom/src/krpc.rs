//! KRPC messages for the DHT (BEP 5): bencoded dictionaries in UDP datagrams.
//! Encoding produces the canonical form, so the example packets in the BEP come
//! out byte for byte. Decoding is strict about field sizes.

use crate::routing::{Contact, NodeId};
use peerloom_core::bencode::{self, Value};
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

pub const MAX_PACKET: usize = 1500;
pub const MAX_TOKEN_LEN: usize = 64;
pub const ERR_GENERIC: i64 = 201;
pub const ERR_PROTOCOL: i64 = 203;
pub const ERR_METHOD_UNKNOWN: i64 = 204;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    Ping,
    FindNode {
        target: NodeId,
    },
    GetPeers {
        info_hash: [u8; 20],
    },
    AnnouncePeer {
        info_hash: [u8; 20],
        port: u16,
        implied_port: bool,
        token: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reply {
    pub nodes: Vec<Contact>,
    pub values: Vec<SocketAddrV4>,
    pub token: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Query { id: NodeId, query: Query },
    Response { id: NodeId, reply: Reply },
    Error { code: i64, message: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub tid: Vec<u8>,
    pub body: Body,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KrpcError {
    NotBencode,
    Malformed(&'static str),
    UnknownMethod(Vec<u8>),
}

impl fmt::Display for KrpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KrpcError::NotBencode => write!(f, "not bencode"),
            KrpcError::Malformed(w) => write!(f, "malformed: {w}"),
            KrpcError::UnknownMethod(m) => {
                write!(f, "unknown method {}", String::from_utf8_lossy(m))
            }
        }
    }
}

impl std::error::Error for KrpcError {}

pub fn encode_peer(a: &SocketAddrV4) -> Vec<u8> {
    let mut v = a.ip().octets().to_vec();
    v.extend_from_slice(&a.port().to_be_bytes());
    v
}

pub fn decode_peer(b: &[u8]) -> Option<SocketAddrV4> {
    if b.len() != 6 {
        return None;
    }
    Some(SocketAddrV4::new(
        Ipv4Addr::new(b[0], b[1], b[2], b[3]),
        u16::from_be_bytes([b[4], b[5]]),
    ))
}

pub fn encode_nodes(nodes: &[Contact]) -> Vec<u8> {
    let mut v = Vec::with_capacity(nodes.len() * 26);
    for n in nodes {
        v.extend_from_slice(&n.id);
        v.extend(encode_peer(&n.addr));
    }
    v
}

pub fn decode_nodes(b: &[u8]) -> Option<Vec<Contact>> {
    if b.len() % 26 != 0 {
        return None;
    }
    b.chunks(26)
        .map(|c| {
            Some(Contact {
                id: c[..20].try_into().ok()?,
                addr: decode_peer(&c[20..])?,
            })
        })
        .collect()
}

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        let mut pairs: Vec<(&str, Value)> = vec![("t", Value::bytes(self.tid.clone()))];
        match &self.body {
            Body::Query { id, query } => {
                pairs.push(("y", Value::bytes("q")));
                let (name, mut args) = match query {
                    Query::Ping => ("ping", vec![]),
                    Query::FindNode { target } => {
                        ("find_node", vec![("target", Value::bytes(*target))])
                    }
                    Query::GetPeers { info_hash } => {
                        ("get_peers", vec![("info_hash", Value::bytes(*info_hash))])
                    }
                    Query::AnnouncePeer {
                        info_hash,
                        port,
                        implied_port,
                        token,
                    } => (
                        "announce_peer",
                        vec![
                            ("implied_port", Value::Int(*implied_port as i64)),
                            ("info_hash", Value::bytes(*info_hash)),
                            ("port", Value::Int(*port as i64)),
                            ("token", Value::bytes(token.clone())),
                        ],
                    ),
                };
                args.push(("id", Value::bytes(*id)));
                pairs.push(("q", Value::bytes(name)));
                pairs.push(("a", Value::dict(args)));
            }
            Body::Response { id, reply } => {
                pairs.push(("y", Value::bytes("r")));
                let mut r = vec![("id", Value::bytes(*id))];
                if !reply.nodes.is_empty() {
                    r.push(("nodes", Value::bytes(encode_nodes(&reply.nodes))));
                }
                if let Some(t) = &reply.token {
                    r.push(("token", Value::bytes(t.clone())));
                }
                if !reply.values.is_empty() {
                    r.push((
                        "values",
                        Value::List(
                            reply
                                .values
                                .iter()
                                .map(|a| Value::bytes(encode_peer(a)))
                                .collect(),
                        ),
                    ));
                }
                pairs.push(("r", Value::dict(r)));
            }
            Body::Error { code, message } => {
                pairs.push(("y", Value::bytes("e")));
                pairs.push((
                    "e",
                    Value::List(vec![Value::Int(*code), Value::bytes(message.as_bytes())]),
                ));
            }
        }
        bencode::encode(&Value::dict(pairs))
    }

    pub fn decode(data: &[u8]) -> Result<Message, KrpcError> {
        if data.len() > MAX_PACKET {
            return Err(KrpcError::Malformed("packet too large"));
        }
        let v = bencode::decode(data).map_err(|_| KrpcError::NotBencode)?;
        let tid = v
            .get("t")
            .and_then(Value::as_bytes)
            .filter(|t| !t.is_empty() && t.len() <= 8)
            .ok_or(KrpcError::Malformed("transaction id"))?
            .to_vec();
        let y = v
            .get("y")
            .and_then(Value::as_bytes)
            .ok_or(KrpcError::Malformed("y"))?;
        let body = match y {
            b"q" => {
                let name = v
                    .get("q")
                    .and_then(Value::as_bytes)
                    .ok_or(KrpcError::Malformed("q"))?;
                let a = v.get("a").ok_or(KrpcError::Malformed("a"))?;
                let id = id_field(a, "id")?;
                let query = match name {
                    b"ping" => Query::Ping,
                    b"find_node" => Query::FindNode {
                        target: id_field(a, "target")?,
                    },
                    b"get_peers" => Query::GetPeers {
                        info_hash: id_field(a, "info_hash")?,
                    },
                    b"announce_peer" => {
                        let port = a
                            .get("port")
                            .and_then(Value::as_int)
                            .ok_or(KrpcError::Malformed("port"))?;
                        let implied =
                            a.get("implied_port").and_then(Value::as_int).unwrap_or(0) != 0;
                        let port =
                            u16::try_from(port).map_err(|_| KrpcError::Malformed("port range"))?;
                        let token = a
                            .get("token")
                            .and_then(Value::as_bytes)
                            .filter(|t| t.len() <= MAX_TOKEN_LEN)
                            .ok_or(KrpcError::Malformed("token"))?
                            .to_vec();
                        Query::AnnouncePeer {
                            info_hash: id_field(a, "info_hash")?,
                            port,
                            implied_port: implied,
                            token,
                        }
                    }
                    other => return Err(KrpcError::UnknownMethod(other.to_vec())),
                };
                Body::Query { id, query }
            }
            b"r" => {
                let r = v.get("r").ok_or(KrpcError::Malformed("r"))?;
                let id = id_field(r, "id")?;
                let nodes = match r.get("nodes") {
                    None => Vec::new(),
                    Some(n) => decode_nodes(n.as_bytes().ok_or(KrpcError::Malformed("nodes"))?)
                        .ok_or(KrpcError::Malformed("nodes length"))?,
                };
                let values = match r.get("values") {
                    None => Vec::new(),
                    Some(l) => l
                        .as_list()
                        .ok_or(KrpcError::Malformed("values"))?
                        .iter()
                        .map(|p| {
                            p.as_bytes()
                                .and_then(decode_peer)
                                .ok_or(KrpcError::Malformed("peer entry"))
                        })
                        .collect::<Result<_, _>>()?,
                };
                let token = match r.get("token") {
                    None => None,
                    Some(t) => Some(
                        t.as_bytes()
                            .filter(|t| t.len() <= MAX_TOKEN_LEN)
                            .ok_or(KrpcError::Malformed("token"))?
                            .to_vec(),
                    ),
                };
                Body::Response {
                    id,
                    reply: Reply {
                        nodes,
                        values,
                        token,
                    },
                }
            }
            b"e" => {
                let e = v
                    .get("e")
                    .and_then(Value::as_list)
                    .ok_or(KrpcError::Malformed("e"))?;
                let code = e
                    .first()
                    .and_then(Value::as_int)
                    .ok_or(KrpcError::Malformed("error code"))?;
                let message = e.get(1).and_then(Value::as_str).unwrap_or("").to_string();
                Body::Error { code, message }
            }
            _ => return Err(KrpcError::Malformed("y value")),
        };
        Ok(Message { tid, body })
    }
}

fn id_field(d: &Value, key: &'static str) -> Result<[u8; 20], KrpcError> {
    d.get(key)
        .and_then(Value::as_bytes)
        .and_then(|b| b.try_into().ok())
        .ok_or(KrpcError::Malformed(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &[u8; 20] = b"abcdefghij0123456789";
    const M: &[u8; 20] = b"mnopqrstuvwxyz123456";

    fn q(query: Query) -> Message {
        Message {
            tid: b"aa".to_vec(),
            body: Body::Query { id: *A, query },
        }
    }

    #[test]
    fn matches_the_ping_example_packets_from_bep5() {
        assert_eq!(
            q(Query::Ping).encode(),
            b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe".to_vec()
        );
        let resp = Message {
            tid: b"aa".to_vec(),
            body: Body::Response {
                id: *M,
                reply: Reply::default(),
            },
        };
        assert_eq!(
            resp.encode(),
            b"d1:rd2:id20:mnopqrstuvwxyz123456e1:t2:aa1:y1:re".to_vec()
        );
    }

    #[test]
    fn matches_find_node_get_peers_and_announce_examples() {
        assert_eq!(
            q(Query::FindNode { target: *M }).encode(),
            b"d1:ad2:id20:abcdefghij01234567896:target20:mnopqrstuvwxyz123456e1:q9:find_node1:t2:aa1:y1:qe".to_vec()
        );
        assert_eq!(
            q(Query::GetPeers { info_hash: *M }).encode(),
            b"d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz123456e1:q9:get_peers1:t2:aa1:y1:qe".to_vec()
        );
        assert_eq!(
            q(Query::AnnouncePeer { info_hash: *M, port: 6881, implied_port: true, token: b"aoeusnth".to_vec() }).encode(),
            b"d1:ad2:id20:abcdefghij012345678912:implied_porti1e9:info_hash20:mnopqrstuvwxyz1234564:porti6881e5:token8:aoeusnthe1:q13:announce_peer1:t2:aa1:y1:qe".to_vec()
        );
        let err = Message {
            tid: b"aa".to_vec(),
            body: Body::Error {
                code: 201,
                message: "A Generic Error Ocurred".into(),
            },
        };
        assert_eq!(
            err.encode(),
            b"d1:eli201e23:A Generic Error Ocurrede1:t2:aa1:y1:ee".to_vec()
        );
    }

    #[test]
    fn the_bep_example_packets_decode() {
        let m = Message::decode(b"d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz123456e1:q9:get_peers1:t2:aa1:y1:qe").unwrap();
        assert_eq!(m, q(Query::GetPeers { info_hash: *M }));
        let e = Message::decode(b"d1:eli201e23:A Generic Error Ocurrede1:t2:aa1:y1:ee").unwrap();
        assert_eq!(
            e.body,
            Body::Error {
                code: 201,
                message: "A Generic Error Ocurred".into()
            }
        );
        let r = Message::decode(b"d1:rd2:id20:abcdefghij01234567895:token8:aoeusnth6:valuesl6:axje.u6:idhtnmee1:t2:aa1:y1:re").unwrap();
        let Body::Response { reply, .. } = r.body else {
            panic!()
        };
        assert_eq!(reply.token.as_deref(), Some(&b"aoeusnth"[..]));
        assert_eq!(reply.values.len(), 2);
    }

    #[test]
    fn every_shape_roundtrips() {
        let c = Contact {
            id: *M,
            addr: "127.0.0.1:4000".parse().unwrap(),
        };
        let msgs = vec![
            q(Query::Ping),
            q(Query::AnnouncePeer {
                info_hash: *M,
                port: 80,
                implied_port: false,
                token: vec![1, 2, 3],
            }),
            Message {
                tid: vec![9, 9],
                body: Body::Response {
                    id: *A,
                    reply: Reply {
                        nodes: vec![c, c],
                        values: vec!["127.0.0.1:1".parse().unwrap()],
                        token: Some(vec![7; 20]),
                    },
                },
            },
            Message {
                tid: vec![1],
                body: Body::Error {
                    code: 203,
                    message: "bad token".into(),
                },
            },
        ];
        for m in msgs {
            assert_eq!(Message::decode(&m.encode()).unwrap(), m);
        }
    }

    #[test]
    fn malformed_packets_are_refused() {
        for bad in [
            &b"garbage"[..],
            b"de",
            b"d1:t2:aa1:y1:qe",                                              // no q or a
            b"d1:ad2:id3:abce1:q4:ping1:t2:aa1:y1:qe",                       // short id
            b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t0:1:y1:qe",       // empty tid
            b"d1:ad2:id20:abcdefghij01234567896:target3:abce1:q9:find_node1:t2:aa1:y1:qe",
            b"d1:rd2:id20:abcdefghij01234567895:nodes5:abcdee1:t2:aa1:y1:re", // nodes not a multiple of 26
            b"d1:rd2:id20:abcdefghij01234567896:valuesl3:abce1:t2:aa1:y1:re", // peer entry not 6 bytes
            b"d1:ad2:id20:abcdefghij012345678912:implied_porti0e9:info_hash20:mnopqrstuvwxyz1234564:porti70000e5:token1:xe1:q13:announce_peer1:t2:aa1:y1:qe",
        ] {
            assert!(Message::decode(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        assert!(matches!(
            Message::decode(b"d1:ad2:id20:abcdefghij0123456789e1:q3:foo1:t2:aa1:y1:qe"),
            Err(KrpcError::UnknownMethod(_))
        ));
    }

    #[test]
    fn oversize_packets_and_long_tokens_are_refused() {
        assert!(Message::decode(&vec![b'd'; MAX_PACKET + 1]).is_err());
        // A valid ping padded by one extra key: accepted at exactly the limit, refused one byte over.
        let padded = |pad: usize| {
            bencode::encode(&Value::dict(vec![
                ("a", Value::dict(vec![("id", Value::bytes(vec![7u8; 20]))])),
                ("q", Value::bytes(b"ping".to_vec())),
                ("t", Value::bytes(b"aa".to_vec())),
                ("y", Value::bytes(b"q".to_vec())),
                ("z", Value::bytes(vec![0u8; pad])),
            ]))
        };
        let pad = (0..MAX_PACKET)
            .find(|p| padded(*p).len() == MAX_PACKET)
            .unwrap();
        assert!(Message::decode(&padded(pad)).is_ok());
        assert!(matches!(
            Message::decode(&padded(pad + 1)),
            Err(KrpcError::Malformed("packet too large"))
        ));
        let long = Message {
            tid: b"aa".to_vec(),
            body: Body::Query {
                id: *A,
                query: Query::AnnouncePeer {
                    info_hash: *M,
                    port: 1,
                    implied_port: false,
                    token: vec![0; MAX_TOKEN_LEN + 1],
                },
            },
        };
        assert!(Message::decode(&long.encode()).is_err());
    }

    #[test]
    fn compact_encodings() {
        let a: SocketAddrV4 = "10.1.2.3:6881".parse().unwrap();
        assert_eq!(encode_peer(&a), vec![10, 1, 2, 3, 0x1a, 0xe1]);
        assert_eq!(decode_peer(&encode_peer(&a)), Some(a));
        assert_eq!(decode_peer(&[1, 2, 3]), None);
        assert_eq!(decode_nodes(&[0u8; 25]), None);
    }
}
