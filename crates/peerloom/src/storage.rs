//! Piece storage on disk, with resume state.
//!
//! Pieces are written into the final files, which are created at full size up
//! front. A small state file beside them lists the pieces already verified.
//! On resume every piece the state file claims is hashed again, so a file that
//! was damaged or truncated since the last run is not trusted.

use peerloom_core::bencode::{self, Value};
use peerloom_core::bitfield::Bitfield;
use peerloom_core::metainfo::Info;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct Storage {
    info: Info,
    paths: Vec<PathBuf>,
    /// Start offset of each file in the concatenated payload.
    starts: Vec<u64>,
    state_path: PathBuf,
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_string())
}

impl Storage {
    /// Open storage under `root`, creating folders and full-size files as needed.
    pub fn open(root: &Path, info: &Info) -> io::Result<Storage> {
        Self::open_inner(root, info, true)
    }

    /// Open a payload that must already exist at the right sizes. A seeder uses
    /// this so a wrong folder is an error and never a resized file.
    pub fn open_existing(root: &Path, info: &Info) -> io::Result<Storage> {
        Self::open_inner(root, info, false)
    }

    fn open_inner(root: &Path, info: &Info, create: bool) -> io::Result<Storage> {
        let base = root.join(&info.name);
        let mut paths = Vec::new();
        let mut starts = Vec::new();
        let mut at = 0u64;
        for f in &info.files {
            let p = if info.single_file {
                base.clone()
            } else {
                f.path.iter().fold(base.clone(), |acc, c| acc.join(c))
            };
            if create {
                if let Some(parent) = p.parent() {
                    fs::create_dir_all(parent)?;
                }
                let file = OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(&p)?;
                if file.metadata()?.len() != f.length {
                    file.set_len(f.length)?;
                }
            } else if fs::metadata(&p)?.len() != f.length {
                return Err(bad(
                    "existing file has a different size than the torrent says",
                ));
            }
            paths.push(p);
            starts.push(at);
            at += f.length;
        }
        Ok(Storage {
            info: info.clone(),
            paths,
            starts,
            state_path: root.join(format!("{}.peerloom-state", info.name)),
        })
    }

    pub fn info(&self) -> &Info {
        &self.info
    }

    /// Visit every file slice that piece bytes `[start, start+len)` touch.
    fn for_slices(
        &self,
        start: u64,
        len: u64,
        mut f: impl FnMut(&Path, u64, usize, usize) -> io::Result<()>,
    ) -> io::Result<()> {
        let end = start + len;
        let mut done = 0usize;
        for (i, file) in self.info.files.iter().enumerate() {
            let fs_ = self.starts[i];
            let fe = fs_ + file.length;
            if fe <= start || fs_ >= end {
                continue;
            }
            let from = start.max(fs_);
            let to = end.min(fe);
            let n = (to - from) as usize;
            f(&self.paths[i], from - fs_, done, n)?;
            done += n;
        }
        Ok(())
    }

    pub fn read_range(&self, start: u64, len: usize) -> io::Result<Vec<u8>> {
        if start + len as u64 > self.info.total_length {
            return Err(bad("read past the end of the payload"));
        }
        let mut out = vec![0u8; len];
        self.for_slices(start, len as u64, |path, off, at, n| {
            let mut file = File::open(path)?;
            file.seek(SeekFrom::Start(off))?;
            file.read_exact(&mut out[at..at + n])
        })?;
        Ok(out)
    }

    pub fn read_piece(&self, index: usize) -> io::Result<Vec<u8>> {
        let len = self
            .info
            .piece_len_at(index)
            .ok_or_else(|| bad("no such piece"))?;
        self.read_range(index as u64 * self.info.piece_length, len as usize)
    }

    pub fn read_block(&self, index: usize, begin: u32, length: u32) -> io::Result<Vec<u8>> {
        let plen = self
            .info
            .piece_len_at(index)
            .ok_or_else(|| bad("no such piece"))?;
        if begin as u64 + length as u64 > plen {
            return Err(bad("block runs past the piece"));
        }
        self.read_range(
            index as u64 * self.info.piece_length + begin as u64,
            length as usize,
        )
    }

    pub fn write_piece(&self, index: usize, data: &[u8]) -> io::Result<()> {
        let len = self
            .info
            .piece_len_at(index)
            .ok_or_else(|| bad("no such piece"))?;
        if data.len() as u64 != len {
            return Err(bad("piece has the wrong length"));
        }
        self.for_slices(
            index as u64 * self.info.piece_length,
            len,
            |path, off, at, n| {
                let mut file = OpenOptions::new().write(true).open(path)?;
                file.seek(SeekFrom::Start(off))?;
                file.write_all(&data[at..at + n])
            },
        )
    }

    /// Hash every piece on disk. A seeder runs this before it serves anything.
    pub fn scan_all(&self) -> io::Result<Bitfield> {
        let n = self.info.num_pieces();
        let mut have = Bitfield::new(n);
        for i in 0..n {
            if self.info.verify_piece(i, &self.read_piece(i)?) {
                have.set(i);
            }
        }
        Ok(have)
    }

    pub fn save_state(&self, info_hash: &[u8; 20], have: &Bitfield) -> io::Result<()> {
        let v = Value::dict(vec![
            ("have", Value::Bytes(have.to_wire())),
            ("info_hash", Value::bytes(*info_hash)),
            ("pieces", Value::Int(have.len() as i64)),
        ]);
        let tmp = self.state_path.with_extension("tmp");
        fs::write(&tmp, bencode::encode(&v))?;
        fs::rename(&tmp, &self.state_path)
    }

    /// Pieces from the state file that still verify. The second number is how
    /// many claimed pieces failed the re-check and were dropped.
    pub fn recover(&self, info_hash: &[u8; 20]) -> (Bitfield, usize) {
        let n = self.info.num_pieces();
        let empty = (Bitfield::new(n), 0);
        let Ok(bytes) = fs::read(&self.state_path) else {
            return empty;
        };
        let Ok(v) = bencode::decode(&bytes) else {
            return empty;
        };
        let same = v.get("info_hash").and_then(Value::as_bytes) == Some(&info_hash[..]);
        let claimed = v
            .get("have")
            .and_then(Value::as_bytes)
            .and_then(|b| Bitfield::from_wire(b, n));
        let (true, Some(claimed)) = (same, claimed) else {
            return empty;
        };
        let mut have = Bitfield::new(n);
        let mut dropped = 0;
        for i in 0..n {
            if !claimed.get(i) {
                continue;
            }
            match self.read_piece(i) {
                Ok(data) if self.info.verify_piece(i, &data) => have.set(i),
                _ => dropped += 1,
            }
        }
        (have, dropped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::fixture;

    #[test]
    fn recover_ignores_a_state_file_written_for_another_torrent() {
        let fx = fixture("state-other", 3, 64 * 1024, 16 * 1024);
        let st = fx.storage();
        let n = fx.info().num_pieces();
        for i in 0..n {
            st.write_piece(
                i,
                &fx.payload[i * 16384..(i * 16384 + 16384).min(fx.payload.len())],
            )
            .unwrap();
        }
        let all = Bitfield::full(n);
        st.save_state(&[1; 20], &all).unwrap();
        let (have, dropped) = st.recover(&[2; 20]);
        assert_eq!(
            (have.count(), dropped),
            (0, 0),
            "a state file for a different info hash is not trusted"
        );
        let (have, dropped) = st.recover(&[1; 20]);
        assert_eq!((have.count(), dropped), (n, 0));
    }

    #[test]
    fn recover_drops_a_claimed_piece_whose_bytes_changed() {
        let fx = fixture("state-damage", 4, 64 * 1024, 16 * 1024);
        let st = fx.storage();
        let n = fx.info().num_pieces();
        for i in 0..n {
            st.write_piece(
                i,
                &fx.payload[i * 16384..(i * 16384 + 16384).min(fx.payload.len())],
            )
            .unwrap();
        }
        st.save_state(&fx.info_hash(), &Bitfield::full(n)).unwrap();
        st.write_piece(1, &vec![0u8; 16384]).unwrap();
        let (have, dropped) = st.recover(&fx.info_hash());
        assert_eq!((have.count(), dropped), (n - 1, 1));
        assert!(!have.get(1));
    }

    #[test]
    fn read_and_write_refuse_ranges_outside_the_payload() {
        let fx = fixture("state-range", 5, 40 * 1024, 16 * 1024);
        let st = fx.storage();
        assert!(st.read_block(0, 16000, 1000).is_err());
        assert!(st.read_piece(99).is_err());
        assert!(st.write_piece(0, &[0u8; 10]).is_err());
        assert!(st.read_range(40 * 1024 - 5, 10).is_err());
        let last = st.read_piece(2).unwrap();
        assert_eq!(last.len(), 40 * 1024 - 32 * 1024);
    }

    #[test]
    fn a_seeder_style_open_refuses_a_file_of_the_wrong_size() {
        let fx = fixture("state-size", 6, 40 * 1024, 16 * 1024);
        let path = fx.seed_root().join("payload").join("a").join("one.bin");
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_len(5).unwrap();
        assert!(Storage::open_existing(&fx.seed_root(), fx.info()).is_err());
    }
}
