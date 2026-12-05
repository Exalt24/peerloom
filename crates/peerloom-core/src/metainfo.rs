//! .torrent metainfo (BEP 3): parsing with strict validation, info hash, piece
//! geometry, piece verification and torrent building.
//!
//! One option goes beyond BEP 3: an info dictionary may carry `pieces sha256`
//! (32 byte digests) instead of `pieces` (20 byte SHA-1 digests). It is not
//! BEP 52, which uses Merkle trees; a standard client rejects such a file for
//! lacking `pieces`.

use crate::bencode::{self, Value};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::fmt;

pub const MAX_PIECE_LENGTH: u64 = 1 << 26;
pub const MAX_PIECES: usize = 1 << 22;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha1,
    Sha256,
}

impl HashAlg {
    pub fn digest_len(self) -> usize {
        match self {
            HashAlg::Sha1 => 20,
            HashAlg::Sha256 => 32,
        }
    }

    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha1 => Sha1::digest(data).to_vec(),
            HashAlg::Sha256 => Sha256::digest(data).to_vec(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Bencode(bencode::Error),
    NotADictionary,
    Missing(&'static str),
    WrongType(&'static str),
    BadName,
    BadPath,
    BadPieceLength,
    BadPieces,
    PieceCountMismatch { expected: usize, found: usize },
    EmptyTorrent,
    TooLarge,
    BothOrNeitherLengthAndFiles,
    HashMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Bencode(e) => write!(f, "bencode: {e}"),
            Error::NotADictionary => write!(f, "top level is not a dictionary"),
            Error::Missing(k) => write!(f, "missing key {k}"),
            Error::WrongType(k) => write!(f, "key {k} has the wrong type"),
            Error::BadName => write!(f, "name is empty or not a safe path component"),
            Error::BadPath => write!(f, "file path is empty or escapes the download folder"),
            Error::BadPieceLength => write!(f, "piece length is zero or too large"),
            Error::BadPieces => write!(f, "pieces length is not a multiple of the digest size"),
            Error::PieceCountMismatch { expected, found } => {
                write!(f, "expected {expected} piece hashes, found {found}")
            }
            Error::EmptyTorrent => write!(f, "torrent holds no data"),
            Error::TooLarge => write!(f, "sizes overflow or exceed limits"),
            Error::BothOrNeitherLengthAndFiles => {
                write!(f, "info needs exactly one of length and files")
            }
            Error::HashMismatch => write!(f, "metadata does not match the info hash"),
        }
    }
}

impl std::error::Error for Error {}

impl From<bencode::Error> for Error {
    fn from(e: bencode::Error) -> Self {
        Error::Bencode(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub path: Vec<String>,
    pub length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub name: String,
    pub piece_length: u64,
    pub alg: HashAlg,
    /// Concatenated digests, `alg.digest_len()` bytes each.
    pub pieces: Vec<u8>,
    pub files: Vec<FileEntry>,
    /// True when the torrent is one file stored under `length`.
    pub single_file: bool,
    pub total_length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metainfo {
    pub announce: Option<String>,
    pub info: Info,
    pub info_hash: [u8; 20],
}

/// A path component that cannot leave the download folder.
pub fn is_safe_component(c: &str) -> bool {
    !c.is_empty() && c != "." && c != ".." && !c.contains(['/', '\\', ':', '\0'])
}

pub fn sha1_of(data: &[u8]) -> [u8; 20] {
    Sha1::digest(data).into()
}

impl Info {
    pub fn num_pieces(&self) -> usize {
        self.pieces.len() / self.alg.digest_len()
    }

    pub fn piece_hash(&self, index: usize) -> Option<&[u8]> {
        let n = self.alg.digest_len();
        self.pieces.get(index * n..index * n + n)
    }

    /// Length of piece `index`: `piece_length` except the last, which is
    /// whatever is left.
    pub fn piece_len_at(&self, index: usize) -> Option<u64> {
        let n = self.num_pieces();
        if index >= n {
            return None;
        }
        if index + 1 == n {
            Some(self.total_length - self.piece_length * (n as u64 - 1))
        } else {
            Some(self.piece_length)
        }
    }

    /// True when `data` is exactly piece `index` and hashes to the listed digest.
    pub fn verify_piece(&self, index: usize, data: &[u8]) -> bool {
        match (self.piece_len_at(index), self.piece_hash(index)) {
            (Some(len), Some(want)) => data.len() as u64 == len && self.alg.hash(data) == want,
            _ => false,
        }
    }

    pub fn to_value(&self) -> Value {
        let mut pairs = vec![
            ("name", Value::bytes(self.name.as_bytes())),
            ("piece length", Value::Int(self.piece_length as i64)),
        ];
        match self.alg {
            HashAlg::Sha1 => pairs.push(("pieces", Value::Bytes(self.pieces.clone()))),
            HashAlg::Sha256 => pairs.push(("pieces sha256", Value::Bytes(self.pieces.clone()))),
        }
        if self.single_file {
            pairs.push(("length", Value::Int(self.total_length as i64)));
        } else {
            let files = self
                .files
                .iter()
                .map(|f| {
                    Value::dict(vec![
                        ("length", Value::Int(f.length as i64)),
                        (
                            "path",
                            Value::List(
                                f.path.iter().map(|c| Value::bytes(c.as_bytes())).collect(),
                            ),
                        ),
                    ])
                })
                .collect();
            pairs.push(("files", Value::List(files)));
        }
        Value::dict(pairs)
    }

    pub fn encode(&self) -> Vec<u8> {
        bencode::encode(&self.to_value())
    }

    pub fn from_value(v: &Value) -> Result<Info, Error> {
        if v.as_dict().is_none() {
            return Err(Error::NotADictionary);
        }
        let name = v
            .get("name")
            .ok_or(Error::Missing("name"))?
            .as_str()
            .ok_or(Error::WrongType("name"))?
            .to_string();
        if !is_safe_component(&name) {
            return Err(Error::BadName);
        }
        let pl = v
            .get("piece length")
            .ok_or(Error::Missing("piece length"))?
            .as_int()
            .ok_or(Error::WrongType("piece length"))?;
        if pl <= 0 || pl as u64 > MAX_PIECE_LENGTH {
            return Err(Error::BadPieceLength);
        }
        let piece_length = pl as u64;

        let (alg, pieces) = match (v.get("pieces"), v.get("pieces sha256")) {
            (Some(p), None) => (HashAlg::Sha1, p),
            (None, Some(p)) => (HashAlg::Sha256, p),
            (None, None) => return Err(Error::Missing("pieces")),
            (Some(_), Some(_)) => return Err(Error::WrongType("pieces")),
        };
        let pieces = pieces
            .as_bytes()
            .ok_or(Error::WrongType("pieces"))?
            .to_vec();
        if pieces.is_empty() || pieces.len() % alg.digest_len() != 0 {
            return Err(Error::BadPieces);
        }

        let (files, single_file) = match (v.get("length"), v.get("files")) {
            (Some(l), None) => {
                let l = l.as_int().ok_or(Error::WrongType("length"))?;
                if l < 0 {
                    return Err(Error::TooLarge);
                }
                (
                    vec![FileEntry {
                        path: vec![name.clone()],
                        length: l as u64,
                    }],
                    true,
                )
            }
            (None, Some(f)) => {
                let list = f.as_list().ok_or(Error::WrongType("files"))?;
                if list.is_empty() {
                    return Err(Error::EmptyTorrent);
                }
                let mut out = Vec::new();
                for entry in list {
                    let length = entry
                        .get("length")
                        .ok_or(Error::Missing("length"))?
                        .as_int()
                        .ok_or(Error::WrongType("length"))?;
                    if length < 0 {
                        return Err(Error::TooLarge);
                    }
                    let path = entry
                        .get("path")
                        .ok_or(Error::Missing("path"))?
                        .as_list()
                        .ok_or(Error::WrongType("path"))?;
                    if path.is_empty() {
                        return Err(Error::BadPath);
                    }
                    let mut comps = Vec::new();
                    for c in path {
                        let c = c.as_str().ok_or(Error::WrongType("path"))?;
                        if !is_safe_component(c) {
                            return Err(Error::BadPath);
                        }
                        comps.push(c.to_string());
                    }
                    out.push(FileEntry {
                        path: comps,
                        length: length as u64,
                    });
                }
                (out, false)
            }
            _ => return Err(Error::BothOrNeitherLengthAndFiles),
        };

        let mut total: u64 = 0;
        for f in &files {
            total = total.checked_add(f.length).ok_or(Error::TooLarge)?;
        }
        if total == 0 {
            return Err(Error::EmptyTorrent);
        }
        let expected = total.div_ceil(piece_length);
        if expected > MAX_PIECES as u64 {
            return Err(Error::TooLarge);
        }
        let found = pieces.len() / alg.digest_len();
        if expected as usize != found {
            return Err(Error::PieceCountMismatch {
                expected: expected as usize,
                found,
            });
        }
        Ok(Info {
            name,
            piece_length,
            alg,
            pieces,
            files,
            single_file,
            total_length: total,
        })
    }

    /// Parse metadata bytes received over BEP 9 and check them against the
    /// info hash the peer was asked about.
    pub fn from_metadata(bytes: &[u8], want_hash: &[u8; 20]) -> Result<Info, Error> {
        if &sha1_of(bytes) != want_hash {
            return Err(Error::HashMismatch);
        }
        Info::from_value(&bencode::decode(bytes)?)
    }
}

impl Metainfo {
    pub fn parse(data: &[u8]) -> Result<Metainfo, Error> {
        let top = bencode::decode(data)?;
        if top.as_dict().is_none() {
            return Err(Error::NotADictionary);
        }
        let (s, e) = bencode::top_level_span(data, b"info")?.ok_or(Error::Missing("info"))?;
        let info = Info::from_value(top.get("info").ok_or(Error::Missing("info"))?)?;
        let announce = match top.get("announce") {
            None => None,
            Some(a) => Some(a.as_str().ok_or(Error::WrongType("announce"))?.to_string()),
        };
        Ok(Metainfo {
            announce,
            info,
            info_hash: sha1_of(&data[s..e]),
        })
    }

    pub fn new(info: Info, announce: Option<String>) -> Metainfo {
        let info_hash = sha1_of(&info.encode());
        Metainfo {
            announce,
            info,
            info_hash,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut pairs = vec![("info", self.info.to_value())];
        if let Some(a) = &self.announce {
            pairs.push(("announce", Value::bytes(a.as_bytes())));
        }
        bencode::encode(&Value::dict(pairs))
    }
}

/// Incremental piece hasher: feed bytes in order, collect one digest per piece.
pub struct PieceHasher {
    alg: HashAlg,
    piece_length: u64,
    buf: Vec<u8>,
    pub digests: Vec<u8>,
}

impl PieceHasher {
    pub fn new(alg: HashAlg, piece_length: u64) -> Self {
        PieceHasher {
            alg,
            piece_length,
            buf: Vec::new(),
            digests: Vec::new(),
        }
    }

    pub fn feed(&mut self, mut data: &[u8]) {
        let pl = self.piece_length as usize;
        while !data.is_empty() {
            let take = (pl - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == pl {
                self.digests.extend(self.alg.hash(&self.buf));
                self.buf.clear();
            }
        }
    }

    pub fn finish(mut self) -> Vec<u8> {
        if !self.buf.is_empty() {
            self.digests.extend(self.alg.hash(&self.buf));
        }
        self.digests
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(files: &[(&[&str], &[u8])], pl: u64, alg: HashAlg, single: bool) -> Metainfo {
        let mut h = PieceHasher::new(alg, pl);
        let mut entries = Vec::new();
        let mut name = "payload".to_string();
        for (path, data) in files {
            h.feed(data);
            entries.push(FileEntry {
                path: path.iter().map(|s| s.to_string()).collect(),
                length: data.len() as u64,
            });
        }
        if single {
            name = files[0].0[0].to_string();
        }
        let total = entries.iter().map(|f| f.length).sum();
        Metainfo::new(
            Info {
                name,
                piece_length: pl,
                alg,
                pieces: h.finish(),
                files: entries,
                single_file: single,
                total_length: total,
            },
            Some("http://127.0.0.1:1/announce".into()),
        )
    }

    #[test]
    fn multi_file_roundtrip_keeps_the_info_hash() {
        let a = vec![7u8; 40_000];
        let b = vec![9u8; 25_000];
        let m = build(
            &[(&["a.bin"], &a), (&["sub", "b.bin"], &b)],
            16_384,
            HashAlg::Sha1,
            false,
        );
        let bytes = m.encode();
        let back = Metainfo::parse(&bytes).unwrap();
        assert_eq!(back, m);
        assert_eq!(back.info.num_pieces(), 4);
        assert_eq!(back.info.piece_len_at(3), Some(65_000 - 3 * 16_384));
        assert_eq!(back.info.piece_len_at(4), None);
    }

    #[test]
    fn info_hash_is_sha1_of_the_raw_info_bytes() {
        let m = build(&[(&["x.bin"], &[1u8; 100])], 64, HashAlg::Sha1, true);
        let bytes = m.encode();
        let (s, e) = bencode::top_level_span(&bytes, b"info").unwrap().unwrap();
        assert_eq!(m.info_hash, sha1_of(&bytes[s..e]));
    }

    #[test]
    fn verify_piece_checks_length_and_digest() {
        let data: Vec<u8> = (0..1000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        let m = build(&[(&["x.bin"], &data)], 256, HashAlg::Sha1, true);
        assert!(m.info.verify_piece(0, &data[..256]));
        assert!(m.info.verify_piece(3, &data[768..]));
        assert!(!m.info.verify_piece(3, &data[768..999]));
        assert!(!m.info.verify_piece(0, &data[256..512]));
        let mut bad = data[..256].to_vec();
        bad[10] ^= 1;
        assert!(!m.info.verify_piece(0, &bad));
        assert!(!m.info.verify_piece(9, &data[..256]));
    }

    #[test]
    fn sha256_option_roundtrips_and_verifies() {
        let data: Vec<u8> = (0..700u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 11) as u8)
            .collect();
        let m = build(&[(&["x.bin"], &data)], 256, HashAlg::Sha256, true);
        let back = Metainfo::parse(&m.encode()).unwrap();
        assert_eq!(back.info.alg, HashAlg::Sha256);
        assert_eq!(back.info.pieces.len(), 3 * 32);
        assert!(back.info.verify_piece(2, &data[512..]));
        assert!(!back.info.verify_piece(2, &data[..188]));
    }

    #[test]
    fn rejects_path_traversal_and_bad_names() {
        for comps in [
            vec!["..", "x"],
            vec!["a/b"],
            vec![""],
            vec!["c:"],
            vec!["a\\b"],
            vec!["."],
        ] {
            let v = Value::dict(vec![
                ("name", Value::bytes("n")),
                ("piece length", Value::Int(16)),
                ("pieces", Value::Bytes(vec![0; 20])),
                (
                    "files",
                    Value::List(vec![Value::dict(vec![
                        ("length", Value::Int(10)),
                        (
                            "path",
                            Value::List(comps.iter().map(|c| Value::bytes(*c)).collect()),
                        ),
                    ])]),
                ),
            ]);
            assert_eq!(
                Info::from_value(&v).unwrap_err(),
                Error::BadPath,
                "{comps:?}"
            );
        }
        let v = Value::dict(vec![
            ("name", Value::bytes("..")),
            ("piece length", Value::Int(16)),
            ("pieces", Value::Bytes(vec![0; 20])),
            ("length", Value::Int(10)),
        ]);
        assert_eq!(Info::from_value(&v).unwrap_err(), Error::BadName);
    }

    fn single(len: i64, pl: i64, pieces: usize) -> Value {
        Value::dict(vec![
            ("name", Value::bytes("n")),
            ("piece length", Value::Int(pl)),
            ("pieces", Value::Bytes(vec![0; pieces * 20])),
            ("length", Value::Int(len)),
        ])
    }

    #[test]
    fn rejects_inconsistent_geometry() {
        assert_eq!(
            Info::from_value(&single(100, 16, 3)).unwrap_err(),
            Error::PieceCountMismatch {
                expected: 7,
                found: 3
            }
        );
        assert_eq!(
            Info::from_value(&single(100, 0, 7)).unwrap_err(),
            Error::BadPieceLength
        );
        assert_eq!(
            Info::from_value(&single(100, -4, 7)).unwrap_err(),
            Error::BadPieceLength
        );
        assert_eq!(
            Info::from_value(&single(100, (MAX_PIECE_LENGTH + 1) as i64, 1)).unwrap_err(),
            Error::BadPieceLength
        );
        assert_eq!(
            Info::from_value(&single(0, 16, 1)).unwrap_err(),
            Error::EmptyTorrent
        );
        assert_eq!(
            Info::from_value(&single(-5, 16, 1)).unwrap_err(),
            Error::TooLarge
        );
        assert!(Info::from_value(&single(100, 16, 7)).is_ok());
    }

    #[test]
    fn rejects_truncated_pieces_string() {
        let v = Value::dict(vec![
            ("name", Value::bytes("n")),
            ("piece length", Value::Int(16)),
            ("pieces", Value::Bytes(vec![0; 19])),
            ("length", Value::Int(10)),
        ]);
        assert_eq!(Info::from_value(&v).unwrap_err(), Error::BadPieces);
    }

    #[test]
    fn rejects_length_and_files_together_or_neither() {
        let mut v = single(100, 16, 7);
        if let Value::Dict(d) = &mut v {
            d.insert(b"files".to_vec(), Value::List(vec![]));
        }
        assert_eq!(
            Info::from_value(&v).unwrap_err(),
            Error::BothOrNeitherLengthAndFiles
        );
        let v = Value::dict(vec![
            ("name", Value::bytes("n")),
            ("piece length", Value::Int(16)),
            ("pieces", Value::Bytes(vec![0; 20])),
        ]);
        assert_eq!(
            Info::from_value(&v).unwrap_err(),
            Error::BothOrNeitherLengthAndFiles
        );
    }

    #[test]
    fn rejects_sizes_that_overflow() {
        let f = |l: i64| {
            Value::dict(vec![
                ("length", Value::Int(l)),
                ("path", Value::List(vec![Value::bytes("a")])),
            ])
        };
        let v = Value::dict(vec![
            ("name", Value::bytes("n")),
            ("piece length", Value::Int(16)),
            ("pieces", Value::Bytes(vec![0; 20])),
            ("files", Value::List(vec![f(i64::MAX), f(i64::MAX), f(10)])),
        ]);
        assert_eq!(Info::from_value(&v).unwrap_err(), Error::TooLarge);
    }

    #[test]
    fn parse_refuses_non_canonical_files_so_the_hash_cannot_drift() {
        let m = build(&[(&["x.bin"], &[1u8; 100])], 64, HashAlg::Sha1, true);
        let mut bytes = m.encode();
        // Insert a leading zero in the piece length integer.
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let fixed = text.replace("12:piece lengthi64e", "12:piece lengthi064e");
        assert_ne!(text, fixed);
        bytes = fixed.into_bytes();
        assert!(Metainfo::parse(&bytes).is_err());
    }

    #[test]
    fn metadata_must_match_the_info_hash() {
        let m = build(&[(&["x.bin"], &[1u8; 100])], 64, HashAlg::Sha1, true);
        let raw = m.info.encode();
        assert_eq!(Info::from_metadata(&raw, &m.info_hash).unwrap(), m.info);
        let mut tampered = raw.clone();
        let last = tampered.len() - 2;
        tampered[last] ^= 1;
        assert_eq!(
            Info::from_metadata(&tampered, &m.info_hash).unwrap_err(),
            Error::HashMismatch
        );
    }

    #[test]
    fn piece_hasher_matches_one_shot_hashing() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        let mut h = PieceHasher::new(HashAlg::Sha1, 300);
        for chunk in data.chunks(77) {
            h.feed(chunk);
        }
        let got = h.finish();
        let mut want = Vec::new();
        for c in data.chunks(300) {
            want.extend(HashAlg::Sha1.hash(c));
        }
        assert_eq!(got, want);
    }
}
