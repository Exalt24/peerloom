//! Helpers shared by the unit tests, the integration tests and the demo
//! commands: a temporary folder that cleans up after itself and a small
//! generated payload with its torrent.
#![doc(hidden)]

use crate::create::{build_torrent, generate_payload};
use crate::manager::Download;
use crate::storage::Storage;
use peerloom_core::bitfield::Bitfield;
use peerloom_core::metainfo::{HashAlg, Info, Metainfo};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(label: &str) -> TempDir {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!("peerloom-{}-{label}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub struct Fixture {
    pub dir: TempDir,
    pub meta: Metainfo,
    pub payload: Vec<u8>,
    pub layout: Vec<(Vec<String>, u64)>,
}

/// A two file payload of `total` bytes from `seed`, seeded under `dir/seed`.
pub fn fixture(label: &str, seed: u64, total: u64, piece_length: u64) -> Fixture {
    fixture_with(label, seed, total, piece_length, HashAlg::Sha1)
}

pub fn fixture_with(
    label: &str,
    seed: u64,
    total: u64,
    piece_length: u64,
    alg: HashAlg,
) -> Fixture {
    let dir = TempDir::new(label);
    let first = total / 3;
    let layout = vec![
        (vec!["a".to_string(), "one.bin".to_string()], first),
        (vec!["b".to_string(), "two.bin".to_string()], total - first),
    ];
    let seed_root = dir.path().join("seed");
    generate_payload(&seed_root, "payload", seed, &layout).unwrap();
    let meta = build_torrent(&seed_root, "payload", &layout, piece_length, alg, None).unwrap();
    let mut payload = Vec::new();
    for (path, _) in &layout {
        let full = path
            .iter()
            .fold(seed_root.join("payload"), |p, c| p.join(c));
        payload.extend(fs::read(full).unwrap());
    }
    Fixture {
        dir,
        meta,
        payload,
        layout,
    }
}

impl Fixture {
    pub fn info(&self) -> &Info {
        &self.meta.info
    }

    pub fn info_hash(&self) -> [u8; 20] {
        self.meta.info_hash
    }

    pub fn seed_root(&self) -> PathBuf {
        self.dir.path().join("seed")
    }

    pub fn leech_root(&self) -> PathBuf {
        self.dir.path().join("leech")
    }

    pub fn block(&self, index: usize, begin: u32, length: u32) -> Vec<u8> {
        let start = index as u64 * self.info().piece_length + begin as u64;
        self.payload[start as usize..start as usize + length as usize].to_vec()
    }

    pub fn storage(&self) -> Storage {
        Storage::open(&self.leech_root(), self.info()).unwrap()
    }

    pub fn leech_download(&self, have: Bitfield) -> Download {
        Download::new(self.info().clone(), self.info_hash(), self.storage(), have)
    }

    /// True when every piece the download says it has matches the payload on disk.
    pub fn matches_disk(&self, dl: &Download) -> bool {
        let st = self.storage();
        (0..self.info().num_pieces())
            .filter(|i| dl.have().get(*i))
            .all(|i| {
                let start = i as u64 * self.info().piece_length;
                let len = self.info().piece_len_at(i).unwrap() as usize;
                st.read_piece(i).unwrap() == self.payload[start as usize..start as usize + len]
            })
    }
}
