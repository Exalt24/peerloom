//! Magnet links (BEP 9): `magnet:?xt=urn:btih:<hash>&dn=<name>&tr=<tracker>&x.pe=<host:port>`.
//! The hash is 40 hex characters or 32 base32 characters.

use crate::hex;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Magnet {
    pub info_hash: [u8; 20],
    pub display_name: Option<String>,
    pub trackers: Vec<String>,
    /// `x.pe` peer addresses to try before any lookup.
    pub peers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    NotMagnet,
    NoInfoHash,
    BadInfoHash,
    BadEscape,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotMagnet => write!(f, "not a magnet link"),
            Error::NoInfoHash => write!(f, "no urn:btih info hash"),
            Error::BadInfoHash => write!(f, "info hash is neither 40 hex nor 32 base32 characters"),
            Error::BadEscape => write!(f, "bad percent escape"),
        }
    }
}

impl std::error::Error for Error {}

impl Magnet {
    pub fn parse(link: &str) -> Result<Magnet, Error> {
        let query = link.strip_prefix("magnet:?").ok_or(Error::NotMagnet)?;
        let mut info_hash = None;
        let mut m = Magnet {
            info_hash: [0; 20],
            display_name: None,
            trackers: Vec::new(),
            peers: Vec::new(),
        };
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let v = percent_decode(v)?;
            match k {
                "xt" => {
                    if let Some(h) = v.strip_prefix("urn:btih:") {
                        if info_hash.is_none() {
                            info_hash = Some(parse_hash(h)?);
                        }
                    }
                }
                "dn" => m.display_name = Some(v),
                "tr" => m.trackers.push(v),
                "x.pe" => m.peers.push(v),
                _ => {}
            }
        }
        m.info_hash = info_hash.ok_or(Error::NoInfoHash)?;
        Ok(m)
    }

    pub fn to_link(&self) -> String {
        let mut s = format!("magnet:?xt=urn:btih:{}", hex::encode(&self.info_hash));
        if let Some(dn) = &self.display_name {
            s.push_str("&dn=");
            s.push_str(&percent_encode(dn));
        }
        for t in &self.trackers {
            s.push_str("&tr=");
            s.push_str(&percent_encode(t));
        }
        for p in &self.peers {
            s.push_str("&x.pe=");
            s.push_str(&percent_encode(p));
        }
        s
    }
}

fn parse_hash(h: &str) -> Result<[u8; 20], Error> {
    let bytes = match h.len() {
        40 => hex::decode(h).ok_or(Error::BadInfoHash)?,
        32 => base32_decode(h).ok_or(Error::BadInfoHash)?,
        _ => return Err(Error::BadInfoHash),
    };
    bytes.try_into().map_err(|_| Error::BadInfoHash)
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        } as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn percent_decode(s: &str) -> Result<String, Error> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = s.get(i + 1..i + 3).ok_or(Error::BadEscape)?;
                out.push(
                    *hex::decode(h)
                        .ok_or(Error::BadEscape)?
                        .first()
                        .ok_or(Error::BadEscape)?,
                );
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| Error::BadEscape)
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "c12fe1c06bba254a9dc9f519b335aa7c1367a88a";

    #[test]
    fn parses_hex_name_trackers_and_peers() {
        let m = Magnet::parse(&format!(
            "magnet:?xt=urn:btih:{HEX}&dn=My%20Video+Clip&tr=http%3A%2F%2F127.0.0.1%3A1%2Fa&x.pe=127.0.0.1:6881"
        ))
        .unwrap();
        assert_eq!(hex::encode(&m.info_hash), HEX);
        assert_eq!(m.display_name.as_deref(), Some("My Video Clip"));
        assert_eq!(m.trackers, vec!["http://127.0.0.1:1/a"]);
        assert_eq!(m.peers, vec!["127.0.0.1:6881"]);
    }

    #[test]
    fn base32_and_hex_name_the_same_hash() {
        // base32 of the 20 bytes behind HEX
        let raw = hex::decode(HEX).unwrap();
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut b32 = String::new();
        let (mut acc, mut bits) = (0u32, 0);
        for byte in &raw {
            acc = (acc << 8) | *byte as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                b32.push(alphabet[((acc >> bits) & 31) as usize] as char);
            }
        }
        assert_eq!(b32.len(), 32);
        let a = Magnet::parse(&format!("magnet:?xt=urn:btih:{HEX}")).unwrap();
        let b = Magnet::parse(&format!("magnet:?xt=urn:btih:{b32}")).unwrap();
        assert_eq!(a.info_hash, b.info_hash);
    }

    #[test]
    fn build_then_parse_is_identity() {
        let m = Magnet {
            info_hash: hex::decode(HEX).unwrap().try_into().unwrap(),
            display_name: Some("a b&c=d".into()),
            trackers: vec!["udp://127.0.0.1:9/announce".into()],
            peers: vec!["127.0.0.1:7000".into(), "127.0.0.1:7001".into()],
        };
        assert_eq!(Magnet::parse(&m.to_link()).unwrap(), m);
    }

    #[test]
    fn rejects_malformed_links() {
        assert_eq!(Magnet::parse("http://x").unwrap_err(), Error::NotMagnet);
        assert_eq!(
            Magnet::parse("magnet:?dn=x").unwrap_err(),
            Error::NoInfoHash
        );
        assert_eq!(
            Magnet::parse("magnet:?xt=urn:btih:abcd").unwrap_err(),
            Error::BadInfoHash
        );
        assert_eq!(
            Magnet::parse(&format!("magnet:?xt=urn:btih:{}", "z".repeat(40))).unwrap_err(),
            Error::BadInfoHash
        );
        assert_eq!(
            Magnet::parse(&format!("magnet:?xt=urn:btih:{HEX}&dn=%zz")).unwrap_err(),
            Error::BadEscape
        );
        assert_eq!(
            Magnet::parse(&format!("magnet:?xt=urn:btih:{HEX}&dn=%4")).unwrap_err(),
            Error::BadEscape
        );
    }

    #[test]
    fn first_btih_wins_and_other_urns_are_skipped() {
        let m = Magnet::parse(&format!(
            "magnet:?xt=urn:btmh:1220aa&xt=urn:btih:{HEX}&xt=urn:btih:{}",
            "0".repeat(40)
        ))
        .unwrap();
        assert_eq!(hex::encode(&m.info_hash), HEX);
    }
}
