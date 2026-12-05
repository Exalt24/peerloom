//! Generating a seeded payload and building a torrent from a folder.

use crate::storage::Storage;
use peerloom_core::metainfo::{FileEntry, HashAlg, Info, Metainfo, PieceHasher};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

/// Write `files` (relative path, size) under `root/name`, filled from a seeded
/// generator, so the same seed always yields the same bytes.
pub fn generate_payload(
    root: &Path,
    name: &str,
    seed: u64,
    files: &[(Vec<String>, u64)],
) -> io::Result<()> {
    for (i, (path, size)) in files.iter().enumerate() {
        let full = path.iter().fold(root.join(name), |p, c| p.join(c));
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut rng = ChaCha8Rng::seed_from_u64(seed.wrapping_add(i as u64 * 0x9E37_79B9));
        let mut out = io::BufWriter::new(File::create(full)?);
        let mut left = *size;
        let mut chunk = vec![0u8; 1 << 20];
        while left > 0 {
            let n = left.min(chunk.len() as u64) as usize;
            rng.fill_bytes(&mut chunk[..n]);
            out.write_all(&chunk[..n])?;
            left -= n as u64;
        }
        out.flush()?;
    }
    Ok(())
}

/// The file layout used by the demo: `count` files of near equal size in two folders.
pub fn demo_layout(total_bytes: u64, count: usize) -> Vec<(Vec<String>, u64)> {
    let each = total_bytes / count as u64;
    (0..count)
        .map(|i| {
            let size = if i + 1 == count {
                total_bytes - each * (count as u64 - 1)
            } else {
                each
            };
            let folder = if i % 2 == 0 { "video" } else { "audio" };
            (vec![folder.to_string(), format!("part{i:02}.bin")], size)
        })
        .collect()
}

/// Build a multi-file torrent from the files listed in `layout`, found under `root/name`.
pub fn build_torrent(
    root: &Path,
    name: &str,
    layout: &[(Vec<String>, u64)],
    piece_length: u64,
    alg: HashAlg,
    announce: Option<String>,
) -> io::Result<Metainfo> {
    let mut hasher = PieceHasher::new(alg, piece_length);
    let mut files = Vec::new();
    let mut buf = vec![0u8; 1 << 20];
    for (path, size) in layout {
        let full = path.iter().fold(root.join(name), |p, c| p.join(c));
        let mut f = File::open(&full)?;
        let mut seen = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.feed(&buf[..n]);
            seen += n as u64;
        }
        if seen != *size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file size differs from the layout",
            ));
        }
        files.push(FileEntry {
            path: path.clone(),
            length: *size,
        });
    }
    let total = files.iter().map(|f| f.length).sum();
    let info = Info {
        name: name.to_string(),
        piece_length,
        alg,
        pieces: hasher.finish(),
        files,
        single_file: false,
        total_length: total,
    };
    Ok(Metainfo::new(info, announce))
}

/// Open storage over an existing payload and mark every piece verified.
pub fn open_seed_storage(
    root: &Path,
    info: &Info,
) -> io::Result<(Storage, peerloom_core::bitfield::Bitfield)> {
    let st = Storage::open_existing(root, info)?;
    let have = st.scan_all()?;
    Ok((st, have))
}
