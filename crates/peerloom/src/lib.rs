//! peerloom: a BitTorrent core over loopback.
//!
//! * `wire`     peer wire messages, handshake and the frame decoder
//! * `storage`  files on disk plus resume state
//! * `manager`  piece manager: rarest first, endgame, hash checks, strikes and bans
//! * `seeder`   a seeder with optional fault injection
//! * `swarm`    the leecher: one thread per peer around a shared manager
//! * `metadata` BEP 9 metadata exchange
//! * `dht`      a Kademlia slice over UDP (BEP 5 KRPC)
//! * `tracker`  HTTP (BEP 3, 23) and UDP (BEP 15) tracker announce, with stand-in trackers
//! * `create`   seeded payload generation and torrent building
//!
//! Hashing, bencode, magnet links, signing and piece picking live in `peerloom-core`.
#![forbid(unsafe_code)]

pub mod app;
pub mod create;
pub mod dht;
pub mod dht_sim;
pub mod krpc;
pub mod manager;
pub mod metadata;
pub mod routing;
pub mod seeder;
pub mod storage;
pub mod swarm;
pub mod testkit;
pub mod tracker;
pub mod wire;
