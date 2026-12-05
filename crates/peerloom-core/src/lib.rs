//! peerloom-core: the parts of a BitTorrent client that need no sockets and no
//! files, so they also compile to WebAssembly.
//!
//! * `bencode`  strict canonical encoder and decoder
//! * `metainfo` .torrent parsing, info hash, piece verification, torrent building
//! * `magnet`   magnet link parse and build
//! * `bitfield` piece bitmaps in wire order
//! * `picker`   rarest-first selection with endgame
//! * `sign`     Ed25519 signed manifests with replay protection
//! * `polycentric` a signed Polycentric v2 feed post that carries a magnet link
#![forbid(unsafe_code)]

pub mod bencode;
pub mod bitfield;
pub mod hex;
pub mod magnet;
pub mod metainfo;
pub mod picker;
pub mod polycentric;
pub mod sign;
