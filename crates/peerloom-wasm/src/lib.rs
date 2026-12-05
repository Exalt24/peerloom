//! WebAssembly build of the bencode decoder, info hash and piece verification
//! from `peerloom-core`, with plain `extern "C"` exports and no glue generator.
//!
//! The host writes bytes into two buffers owned by this module, calls an export
//! and reads the answer back. Each buffer pointer is only valid until the next
//! call to the same allocator export, and `memory.buffer` must be re-read after
//! any call because the memory can grow.
//!
//! Only the export attributes are marked as allowed unsafe code. There is no
//! unsafe block and no raw pointer is ever dereferenced here; the module hands
//! out addresses as integers and the host does the writing.
#![deny(unsafe_code)]

use peerloom_core::bencode;
use peerloom_core::metainfo::Metainfo;
use std::sync::Mutex;

#[derive(Default)]
struct State {
    torrent: Vec<u8>,
    piece: Vec<u8>,
    out: Vec<u8>,
}

static STATE: Mutex<State> = Mutex::new(State {
    torrent: Vec::new(),
    piece: Vec::new(),
    out: Vec::new(),
});

pub const OK: i32 = 1;
pub const MISMATCH: i32 = 0;
pub const BAD_TORRENT: i32 = -1;
pub const BAD_INDEX: i32 = -2;

fn lock() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// True when `data` is one canonical bencode value with nothing after it.
pub fn bencode_is_canonical(data: &[u8]) -> bool {
    bencode::decode(data).is_ok()
}

/// SHA-1 info hash of a .torrent file, or `None` when the file is not valid.
pub fn torrent_info_hash(torrent: &[u8]) -> Option<[u8; 20]> {
    Metainfo::parse(torrent).ok().map(|m| m.info_hash)
}

pub fn torrent_piece_count(torrent: &[u8]) -> Option<usize> {
    Metainfo::parse(torrent).ok().map(|m| m.info.num_pieces())
}

/// Check one piece against the digest in the torrent.
pub fn verify(torrent: &[u8], piece: &[u8], index: u32) -> i32 {
    let Ok(m) = Metainfo::parse(torrent) else {
        return BAD_TORRENT;
    };
    if index as usize >= m.info.num_pieces() {
        return BAD_INDEX;
    }
    if m.info.verify_piece(index as usize, piece) {
        OK
    } else {
        MISMATCH
    }
}

/// Make the torrent buffer `len` bytes long and return its address.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn torrent_buf(len: usize) -> usize {
    let mut s = lock();
    s.torrent = vec![0; len];
    s.torrent.as_ptr() as usize
}

/// Make the piece buffer `len` bytes long and return its address.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn piece_buf(len: usize) -> usize {
    let mut s = lock();
    s.piece = vec![0; len];
    s.piece.as_ptr() as usize
}

/// 1 when the torrent buffer is canonical bencode, otherwise 0.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn check_bencode() -> i32 {
    bencode_is_canonical(&lock().torrent) as i32
}

/// Compute the info hash of the torrent buffer. Returns the address of the 20
/// bytes, or 0 when the torrent is not valid.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn info_hash() -> usize {
    let mut s = lock();
    match torrent_info_hash(&s.torrent) {
        Some(h) => {
            s.out = h.to_vec();
            s.out.as_ptr() as usize
        }
        None => 0,
    }
}

/// Number of pieces in the torrent buffer, or -1.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn piece_count() -> i32 {
    torrent_piece_count(&lock().torrent).map_or(-1, |n| n as i32)
}

/// 1 when the piece buffer is piece `index` of the torrent buffer, 0 when the
/// hash or length differs, -1 when the torrent is invalid, -2 for a bad index.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn verify_piece(index: u32) -> i32 {
    let s = lock();
    verify(&s.torrent, &s.piece, index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use peerloom_core::metainfo::{FileEntry, HashAlg, Info, PieceHasher};

    fn torrent(data: &[u8], pl: u64) -> Vec<u8> {
        let mut h = PieceHasher::new(HashAlg::Sha1, pl);
        h.feed(data);
        Metainfo::new(
            Info {
                name: "clip.bin".into(),
                piece_length: pl,
                alg: HashAlg::Sha1,
                pieces: h.finish(),
                files: vec![FileEntry {
                    path: vec!["clip.bin".into()],
                    length: data.len() as u64,
                }],
                single_file: true,
                total_length: data.len() as u64,
            },
            None,
        )
        .encode()
    }

    fn data() -> Vec<u8> {
        (0..5000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 9) as u8)
            .collect()
    }

    #[test]
    fn verifies_good_pieces_and_refuses_bad_ones() {
        let d = data();
        let t = torrent(&d, 2048);
        assert_eq!(torrent_piece_count(&t), Some(3));
        assert_eq!(verify(&t, &d[..2048], 0), OK);
        assert_eq!(verify(&t, &d[4096..], 2), OK);
        let mut bad = d[..2048].to_vec();
        bad[7] ^= 1;
        assert_eq!(verify(&t, &bad, 0), MISMATCH);
        assert_eq!(verify(&t, &d[..2048], 1), MISMATCH);
        assert_eq!(verify(&t, &d[..2048], 3), BAD_INDEX);
        assert_eq!(verify(b"not a torrent", &d[..2048], 0), BAD_TORRENT);
    }

    #[test]
    fn info_hash_matches_the_native_parse() {
        let d = data();
        let t = torrent(&d, 2048);
        assert_eq!(
            torrent_info_hash(&t),
            Some(Metainfo::parse(&t).unwrap().info_hash)
        );
        assert_eq!(torrent_info_hash(b"de"), None);
    }

    #[test]
    fn canonical_check_rejects_a_leading_zero_and_trailing_bytes() {
        assert!(bencode_is_canonical(b"d3:fooi1ee"));
        assert!(!bencode_is_canonical(b"d3:fooi01ee"));
        assert!(!bencode_is_canonical(b"d3:fooi1eex"));
    }

    #[test]
    fn exports_work_through_the_buffers() {
        let d = data();
        let t = torrent(&d, 2048);
        // Stand in for the host: the exports hand back addresses, so here the
        // buffers are filled through the same lock the exports use.
        torrent_buf(t.len());
        piece_buf(2048);
        {
            let mut s = lock();
            s.torrent.copy_from_slice(&t);
            s.piece.copy_from_slice(&d[..2048]);
        }
        assert_eq!(check_bencode(), 1);
        assert_eq!(piece_count(), 3);
        assert_eq!(verify_piece(0), OK);
        assert_eq!(verify_piece(1), MISMATCH);
        assert_ne!(info_hash(), 0);
    }
}
