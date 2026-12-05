//! Command line behind `peerloom`: each subcommand is a function here so the
//! binary stays a few lines and the pieces can be called from tests.

use crate::create::{build_torrent, demo_layout, generate_payload};
use crate::dht::{Mode, Node};
use crate::dht_sim::{self, SimConfig};
use crate::metadata::fetch_metadata;
use crate::seeder::{Fault, Seeder, SeederConfig};
use crate::storage::Storage;
use crate::swarm::{self, peer_id_for, LeechConfig, LeechReport};
use peerloom_core::hex;
use peerloom_core::magnet::Magnet;
use peerloom_core::metainfo::{HashAlg, Info, Metainfo};
use peerloom_core::sign::{self, Manifest, TrustPolicy};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub const EXIT_USAGE: i32 = 2;
pub const EXIT_MANIFEST: i32 = 3;
pub const EXIT_INCOMPLETE: i32 = 4;

pub struct Args {
    values: HashMap<String, Vec<String>>,
    flags: Vec<String>,
}

const BOOLEAN: &[&str] = &["sha256"];

impl Args {
    pub fn parse(raw: &[String]) -> Result<Args, String> {
        let mut values: HashMap<String, Vec<String>> = HashMap::new();
        let mut flags = Vec::new();
        let mut i = 0;
        while i < raw.len() {
            let key = raw[i]
                .strip_prefix("--")
                .ok_or_else(|| format!("unexpected argument {}", raw[i]))?;
            if BOOLEAN.contains(&key) {
                flags.push(key.to_string());
                i += 1;
            } else {
                let v = raw
                    .get(i + 1)
                    .ok_or_else(|| format!("--{key} needs a value"))?;
                values.entry(key.to_string()).or_default().push(v.clone());
                i += 2;
            }
        }
        Ok(Args { values, flags })
    }

    pub fn one(&self, key: &str) -> Option<&str> {
        self.values
            .get(key)
            .and_then(|v| v.last())
            .map(String::as_str)
    }

    pub fn all(&self, key: &str) -> Vec<&str> {
        self.values
            .get(key)
            .map(|v| v.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    pub fn need(&self, key: &str) -> Result<&str, String> {
        self.one(key).ok_or_else(|| format!("--{key} is required"))
    }

    pub fn flag(&self, key: &str) -> bool {
        self.flags.iter().any(|f| f == key)
    }

    pub fn num<T: std::str::FromStr>(&self, key: &str, default: T) -> Result<T, String> {
        match self.one(key) {
            None => Ok(default),
            Some(v) => v
                .parse()
                .map_err(|_| format!("--{key} {v} is not a number")),
        }
    }
}

fn io_err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn sha1_id(label: &str) -> [u8; 20] {
    Sha1::digest(label.as_bytes()).into()
}

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn resolve_v4(s: &str) -> Result<SocketAddrV4, String> {
    s.to_socket_addrs()
        .map_err(io_err)?
        .find_map(|a| match a {
            SocketAddr::V4(v) => Some(v),
            _ => None,
        })
        .ok_or_else(|| format!("{s} is not an IPv4 address"))
}

fn load_torrent(path: &str) -> Result<Metainfo, String> {
    let bytes = fs::read(path).map_err(io_err)?;
    Metainfo::parse(&bytes).map_err(|e| format!("{path}: {e}"))
}

fn parse_fault(spec: &str) -> Result<Fault, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    match parts.as_slice() {
        ["none"] => Ok(Fault::None),
        ["corrupt", pct, seed] => Ok(Fault::Corrupt {
            percent: pct.parse().map_err(|_| "corrupt percent".to_string())?,
            seed: seed.parse().map_err(|_| "corrupt seed".to_string())?,
        }),
        ["drop", n] => Ok(Fault::DropMidPiece {
            after_blocks: n.parse().map_err(|_| "drop count".to_string())?,
        }),
        _ => Err("fault is none, corrupt:PERCENT:SEED or drop:BLOCKS".into()),
    }
}

fn scan_layout(root: &Path, name: &str) -> io::Result<Vec<(Vec<String>, u64)>> {
    fn walk(
        dir: &Path,
        prefix: &mut Vec<String>,
        out: &mut Vec<(Vec<String>, u64)>,
    ) -> io::Result<()> {
        let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            prefix.push(name);
            let meta = e.metadata()?;
            if meta.is_dir() {
                walk(&e.path(), prefix, out)?;
            } else {
                out.push((prefix.clone(), meta.len()));
            }
            prefix.pop();
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(&root.join(name), &mut Vec::new(), &mut out)?;
    Ok(out)
}

// ---- commands ------------------------------------------------------------------------------

pub fn gen_payload(a: &Args) -> Result<(), String> {
    let out = PathBuf::from(a.need("out")?);
    let name = a.one("name").unwrap_or("payload").to_string();
    let seed: u64 = a.num("seed", 42)?;
    let size: u64 = a.num::<u64>("size-mb", 48)? * 1024 * 1024;
    let files: usize = a.num("files", 8)?;
    generate_payload(&out, &name, seed, &demo_layout(size, files)).map_err(io_err)?;
    println!(
        "wrote {files} files, {size} bytes, seed {seed}, under {}",
        out.join(&name).display()
    );
    Ok(())
}

pub fn make_torrent(a: &Args) -> Result<(), String> {
    let root = PathBuf::from(a.need("root")?);
    let name = a.need("name")?;
    let piece: u64 = a.num::<u64>("piece-kib", 256)? * 1024;
    let alg = if a.flag("sha256") {
        HashAlg::Sha256
    } else {
        HashAlg::Sha1
    };
    let layout = scan_layout(&root, name).map_err(io_err)?;
    let meta = build_torrent(
        &root,
        name,
        &layout,
        piece,
        alg,
        a.one("announce").map(str::to_string),
    )
    .map_err(io_err)?;
    fs::write(a.need("out")?, meta.encode()).map_err(io_err)?;
    print_info(&meta);
    Ok(())
}

fn print_info(m: &Metainfo) {
    println!("name         {}", m.info.name);
    println!("info hash    {}", hex::encode(&m.info_hash));
    println!(
        "size         {} bytes in {} files",
        m.info.total_length,
        m.info.files.len()
    );
    println!(
        "pieces       {} of {} bytes ({:?} digests)",
        m.info.num_pieces(),
        m.info.piece_length,
        m.info.alg
    );
    let magnet = Magnet {
        info_hash: m.info_hash,
        display_name: Some(m.info.name.clone()),
        trackers: m.announce.iter().cloned().collect(),
        peers: Vec::new(),
    };
    println!("magnet       {}", magnet.to_link());
}

pub fn info(a: &Args) -> Result<(), String> {
    print_info(&load_torrent(a.need("torrent")?)?);
    Ok(())
}

pub fn keygen(a: &Args) -> Result<(), String> {
    let mut seed = [0u8; 32];
    match a.one("seed") {
        Some(s) => {
            ChaCha8Rng::seed_from_u64(s.parse().map_err(|_| "--seed is a number".to_string())?)
                .fill_bytes(&mut seed)
        }
        None => rand::rngs::OsRng.fill_bytes(&mut seed),
    }
    let key = sign::signing_key_from_seed(seed);
    fs::write(a.need("out")?, hex::encode(&seed)).map_err(io_err)?;
    println!(
        "public key {}",
        hex::encode(&key.verifying_key().to_bytes())
    );
    Ok(())
}

fn load_key(path: &str) -> Result<sign::SigningKey, String> {
    let text = fs::read_to_string(path).map_err(io_err)?;
    let bytes = hex::decode(text.trim()).ok_or("key file is not hex")?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "key file must hold 32 bytes".to_string())?;
    Ok(sign::signing_key_from_seed(seed))
}

pub fn sign_cmd(a: &Args) -> Result<(), String> {
    let meta = load_torrent(a.need("torrent")?)?;
    let key = load_key(a.need("key")?)?;
    let m = Manifest::sign(&key, meta.info_hash, a.num("seq", 1)?);
    fs::write(a.need("out")?, m.encode()).map_err(io_err)?;
    println!(
        "signed {} as publisher {} seq {}",
        hex::encode(&m.info_hash),
        hex::encode(&m.publisher),
        m.seq
    );
    Ok(())
}

fn parse_trust(a: &Args) -> Result<Vec<[u8; 32]>, String> {
    a.all("trust")
        .into_iter()
        .map(|h| {
            hex::decode(h)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| format!("--trust {h} is not a 32 byte hex key"))
        })
        .collect()
}

fn load_seen(path: &str, policy: &mut TrustPolicy) {
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            if let Some((k, s)) = line.split_once(' ') {
                if let (Some(k), Ok(s)) =
                    (hex::decode(k).and_then(|b| b.try_into().ok()), s.parse())
                {
                    policy.remember(k, s);
                }
            }
        }
    }
}

fn save_seen(path: &str, policy: &TrustPolicy) {
    let text: String = policy
        .seen()
        .iter()
        .map(|(k, s)| format!("{} {s}\n", hex::encode(k)))
        .collect();
    let _ = fs::write(path, text);
}

/// Apply the manifest gate. `Ok(())` when no gate was asked for or the manifest passes.
fn check_manifest(a: &Args, info_hash: &[u8; 20]) -> Result<(), String> {
    let trusted = parse_trust(a)?;
    let sig = a.one("sig");
    if trusted.is_empty() && sig.is_none() {
        return Ok(());
    }
    if trusted.is_empty() {
        return Err("--sig needs at least one --trust key".into());
    }
    let sig = sig.ok_or("--trust was given, so a --sig manifest is required")?;
    let manifest = Manifest::decode(&fs::read(sig).map_err(io_err)?).map_err(|e| e.to_string())?;
    let mut policy = TrustPolicy::new(trusted);
    let seen_path = a.one("seen-file");
    if let Some(p) = seen_path {
        load_seen(p, &mut policy);
    }
    policy
        .accept(&manifest, info_hash)
        .map_err(|e| e.to_string())?;
    if let Some(p) = seen_path {
        save_seen(p, &policy);
    }
    println!(
        "manifest accepted: publisher {} seq {}",
        hex::encode(&manifest.publisher),
        manifest.seq
    );
    Ok(())
}

pub fn verify_sig(a: &Args) -> Result<(), String> {
    let meta = load_torrent(a.need("torrent")?)?;
    check_manifest(a, &meta.info_hash)
}

pub fn verify_piece(a: &Args) -> Result<(), String> {
    let meta = load_torrent(a.need("torrent")?)?;
    let idx: usize = a.num("index", 0)?;
    let data = fs::read(a.need("file")?).map_err(io_err)?;
    if meta.info.verify_piece(idx, &data) {
        println!("piece {idx}: hash matches");
        Ok(())
    } else {
        Err(format!("piece {idx}: does not match the torrent"))
    }
}

pub fn dht_sim_cmd(a: &Args) -> Result<(), String> {
    let mut cfg = SimConfig::new(a.num("nodes", 50)?, a.num("seed", 7)?);
    cfg.dead_percent = a.num("dead", 0)?;
    cfg.find_lookups = a.num("lookups", 100)?;
    cfg.rpc_timeout = Duration::from_millis(a.num("timeout-ms", 150)?);
    let report = dht_sim::run(&cfg).map_err(io_err)?;
    println!("{}", report.render());
    Ok(())
}

/// Run a seeder until stdin closes. Prints `READY <port>` once it listens.
pub fn seed(a: &Args) -> Result<(), String> {
    let meta = load_torrent(a.need("torrent")?)?;
    let label = a.one("label").unwrap_or("seed");
    let fault = parse_fault(a.one("fault").unwrap_or("none"))?;
    let port: u16 = a.num("port", 0)?;
    let seeder = Seeder::start(
        SeederConfig {
            info: meta.info.clone(),
            info_hash: meta.info_hash,
            root: PathBuf::from(a.need("root")?),
            peer_id: peer_id_for(label),
            fault,
        },
        SocketAddr::from(([127, 0, 0, 1], port)),
    )
    .map_err(io_err)?;
    let mut _dht_node = None;
    if let Some(boot) = a.one("dht-bootstrap") {
        let node = Node::spawn(
            sha1_id(&format!("dht-{label}")),
            17,
            Duration::from_millis(500),
        )
        .map_err(io_err)?;
        node.join(resolve_v4(boot)?)
            .map_err(|e| format!("DHT join failed: {e}"))?;
        let accepted = node.announce(meta.info_hash, seeder.addr.port());
        println!("announced to {accepted} DHT nodes");
        _dht_node = Some(node);
    }
    println!("READY {}", seeder.addr.port());
    io::stdout().flush().ok();
    let mut line = String::new();
    while io::stdin().lock().read_line(&mut line).map_err(io_err)? > 0 {
        line.clear();
    }
    let s = &seeder.stats;
    use std::sync::atomic::Ordering::Relaxed;
    println!(
        "STATS label={label} connections={} blocks_served={} bytes_served={} corrupt_blocks_sent={} drops_injected={} violations={}",
        s.connections.load(Relaxed),
        s.blocks_served.load(Relaxed),
        s.bytes_served.load(Relaxed),
        s.corrupt_blocks_sent.load(Relaxed),
        s.drops_injected.load(Relaxed),
        s.violations.load(Relaxed)
    );
    Ok(())
}

fn json_report(r: &LeechReport) -> String {
    let peers: Vec<String> = r
        .peers
        .iter()
        .map(|p| {
            format!(
                "    {{\"label\": \"{}\", \"addr\": \"{}\", \"verified_bytes\": {}, \"wasted_bytes\": {}, \"strikes\": {}, \"banned\": {}, \"connections\": {}, \"sessions_lost\": {}}}",
                p.label, p.addr, p.verified_bytes, p.wasted_bytes, p.strikes, p.banned, p.connections, p.sessions_lost
            )
        })
        .collect();
    format!(
        "{{\n  \"complete\": {},\n  \"elapsed_ms\": {},\n  \"total_bytes\": {},\n  \"pieces\": {},\n  \"resumed_pieces\": {},\n  \"dropped_on_resume\": {},\n  \"downloaded_pieces\": {},\n  \"rejected_pieces\": {},\n  \"unrequested_blocks\": {},\n  \"duplicate_blocks\": {},\n  \"peers\": [\n{}\n  ]\n}}\n",
        r.complete,
        r.elapsed.as_millis(),
        r.total_bytes,
        r.pieces,
        r.resumed_pieces,
        r.dropped_on_resume,
        r.downloaded_pieces,
        r.rejected_pieces,
        r.unrequested_blocks,
        r.duplicate_blocks,
        peers.join(",\n")
    )
}

fn print_report(r: &LeechReport) {
    let secs = r.elapsed.as_secs_f64();
    let moved = r.downloaded_pieces as f64 * (r.total_bytes as f64 / r.pieces as f64);
    println!(
        "result       {} in {:.2} s, {} of {} pieces fetched this run ({:.1} MiB/s), {} resumed from disk, {} dropped at resume",
        if r.complete { "complete" } else { "INCOMPLETE" },
        secs,
        r.downloaded_pieces,
        r.pieces,
        mib(moved as u64) / secs.max(0.001),
        r.resumed_pieces,
        r.dropped_on_resume
    );
    println!(
        "rejected     {} pieces failed their hash, {} unrequested blocks, {} duplicate blocks",
        r.rejected_pieces, r.unrequested_blocks, r.duplicate_blocks
    );
    println!(
        "{:<10} {:>12} {:>7} {:>11} {:>7} {:>6} {:>6} {:>6}",
        "peer", "verified", "share", "wasted", "strikes", "banned", "conns", "lost"
    );
    let credited: u64 = r.peers.iter().map(|p| p.verified_bytes).sum();
    for p in &r.peers {
        let share = if credited == 0 {
            0.0
        } else {
            p.verified_bytes as f64 * 100.0 / credited as f64
        };
        println!(
            "{:<10} {:>9.2} MiB {:>6.1}% {:>8.2} MiB {:>7} {:>6} {:>6} {:>6}",
            p.label,
            mib(p.verified_bytes),
            share,
            mib(p.wasted_bytes),
            p.strikes,
            if p.banned { "yes" } else { "no" },
            p.connections,
            p.sessions_lost
        );
    }
}

/// Leech a torrent (or a magnet link) from explicit peers and/or the DHT.
pub fn leech(a: &Args) -> Result<i32, String> {
    let out = PathBuf::from(a.need("out")?);
    let label = a.one("label").unwrap_or("leecher");
    let mut peers: Vec<SocketAddr> = a
        .all("peer")
        .into_iter()
        .map(|p| resolve_v4(p).map(SocketAddr::V4))
        .collect::<Result<_, _>>()?;
    let meta_and_hash: (Option<Metainfo>, [u8; 20]) = match (a.one("torrent"), a.one("magnet")) {
        (Some(t), None) => {
            let m = load_torrent(t)?;
            let h = m.info_hash;
            (Some(m), h)
        }
        (None, Some(link)) => {
            let m = Magnet::parse(link).map_err(|e| e.to_string())?;
            for p in &m.peers {
                peers.push(SocketAddr::V4(resolve_v4(p)?));
            }
            (None, m.info_hash)
        }
        _ => return Err("give exactly one of --torrent and --magnet".into()),
    };
    let info_hash = meta_and_hash.1;
    if let Err(e) = check_manifest(a, &info_hash) {
        println!("manifest rejected: {e}");
        return Ok(EXIT_MANIFEST);
    }

    if let Some(boot) = a.one("dht-bootstrap") {
        let node = Node::spawn(
            sha1_id(&format!("dht-{label}")),
            29,
            Duration::from_millis(500),
        )
        .map_err(io_err)?;
        node.join(resolve_v4(boot)?)
            .map_err(|e| format!("DHT join failed: {e}"))?;
        let want: usize = a.num("min-peers", 1)?;
        let started = Instant::now();
        let mut found = Vec::new();
        let mut rounds = 0;
        let mut queries = 0;
        let mut hops = 0;
        while started.elapsed() < Duration::from_secs(10) {
            let r = node.lookup(info_hash, Mode::GetPeers);
            rounds = r.rounds;
            queries = r.queries;
            hops = r.hops;
            found = r.peers;
            if found.len() >= want {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        println!(
            "dht          found {} peers for {} ({} rounds, {} queries, nearest node {} hops away)",
            found.len(),
            hex::encode(&info_hash),
            rounds,
            queries,
            hops
        );
        peers.extend(found.into_iter().map(SocketAddr::V4));
        node.stop();
    }
    peers.sort();
    peers.dedup();
    if peers.is_empty() {
        return Err("no peers: give --peer, a magnet with x.pe, or --dht-bootstrap".into());
    }

    let meta_info: Info = match meta_and_hash.0 {
        Some(m) => m.info,
        None => {
            let mut got = None;
            for p in &peers {
                match fetch_metadata(*p, info_hash, peer_id_for(label), Duration::from_secs(5)) {
                    Ok(i) => {
                        println!("metadata     fetched {} bytes from {p} and checked against the info hash", i.encode().len());
                        got = Some(i);
                        break;
                    }
                    Err(e) => println!("metadata     {p}: {e}"),
                }
            }
            got.ok_or("no peer could supply the metadata")?
        }
    };
    println!(
        "leech        {} ({} bytes, {} pieces) from {} peer addresses",
        meta_info.name,
        meta_info.total_length,
        meta_info.num_pieces(),
        peers.len()
    );

    let mut cfg = LeechConfig::new(meta_info, info_hash, out, peer_id_for(label));
    cfg.stop_after_new_pieces = a
        .one("stop-after")
        .map(|s| {
            s.parse()
                .map_err(|_| "--stop-after is a number".to_string())
        })
        .transpose()?;
    cfg.deadline = Duration::from_secs(a.num("deadline", 120)?);
    let report = swarm::download(cfg, peers).map_err(io_err)?;
    print_report(&report);
    if let Some(j) = a.one("json") {
        fs::write(j, json_report(&report)).map_err(io_err)?;
    }
    let stopped_on_purpose = a.one("stop-after").is_some();
    Ok(if report.complete || stopped_on_purpose {
        0
    } else {
        EXIT_INCOMPLETE
    })
}

// ---- the demo that runs everything as separate processes ---------------------------------------

struct Child1 {
    child: Child,
    reader: BufReader<std::process::ChildStdout>,
}

fn spawn_seed(
    exe: &Path,
    torrent: &Path,
    root: &Path,
    label: &str,
    fault: &str,
    boot: SocketAddrV4,
) -> Result<(Child1, u16), String> {
    let mut child = Command::new(exe)
        .args([
            "seed",
            "--torrent",
            &torrent.to_string_lossy(),
            "--root",
            &root.to_string_lossy(),
            "--label",
            label,
            "--fault",
            fault,
        ])
        .args(["--dht-bootstrap", &boot.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(io_err)?;
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).map_err(io_err)? == 0 {
            return Err(format!("seed {label} exited before it was ready"));
        }
        if let Some(p) = line.trim().strip_prefix("READY ") {
            let port = p.parse().map_err(|_| "bad READY line".to_string())?;
            return Ok((Child1 { child, reader }, port));
        }
    }
}

fn finish_seed(mut s: Child1) -> String {
    drop(s.child.stdin.take());
    let mut rest = String::new();
    let _ = s.reader.read_to_string(&mut rest);
    let _ = s.child.wait();
    rest.lines()
        .find(|l| l.starts_with("STATS"))
        .unwrap_or("STATS unavailable")
        .to_string()
}

fn run_leech(exe: &Path, args: &[&str]) -> Result<(i32, String), String> {
    let out = Command::new(exe)
        .arg("leech")
        .args(args)
        .output()
        .map_err(io_err)?;
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    Ok((out.status.code().unwrap_or(-1), text))
}

fn indent(s: &str) -> String {
    s.lines().map(|l| format!("  {l}\n")).collect()
}

pub fn swarm_demo(a: &Args) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(io_err)?;
    let size_mb: u64 = a.num("size-mb", 48)?;
    let seed: u64 = a.num("seed", 42)?;
    let work = std::env::temp_dir().join(format!("peerloom-demo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).map_err(io_err)?;
    let result = swarm_demo_in(&exe, &work, size_mb, seed);
    let _ = fs::remove_dir_all(&work);
    result
}

fn swarm_demo_in(exe: &Path, work: &Path, size_mb: u64, seed: u64) -> Result<(), String> {
    println!(
        "== peerloom swarm demo: {size_mb} MiB generated with seed {seed}, all on 127.0.0.1 =="
    );
    let size = size_mb * 1024 * 1024;
    let layout = demo_layout(size, 8);
    generate_payload(&work.join("src"), "media", seed, &layout).map_err(io_err)?;
    let meta = build_torrent(
        &work.join("src"),
        "media",
        &layout,
        256 * 1024,
        HashAlg::Sha1,
        None,
    )
    .map_err(io_err)?;
    let torrent = work.join("media.torrent");
    fs::write(&torrent, meta.encode()).map_err(io_err)?;
    print_info(&meta);

    // Publisher keys: the real one, and an impostor.
    let (good, bad) = (
        sign::signing_key_from_seed([1; 32]),
        sign::signing_key_from_seed([2; 32]),
    );
    let pk = hex::encode(&good.verifying_key().to_bytes());
    fs::write(
        work.join("good.sig"),
        Manifest::sign(&good, meta.info_hash, 1).encode(),
    )
    .map_err(io_err)?;
    fs::write(
        work.join("forged.sig"),
        Manifest::sign(&bad, meta.info_hash, 2).encode(),
    )
    .map_err(io_err)?;
    fs::write(
        work.join("otherhash.sig"),
        Manifest::sign(&good, [9; 20], 2).encode(),
    )
    .map_err(io_err)?;
    println!("publisher    {pk}");

    // DHT: one bootstrap node and twenty background nodes in this process.
    let boot = Node::spawn(sha1_id("bootstrap"), 1, Duration::from_millis(500)).map_err(io_err)?;
    let mut background = Vec::new();
    for i in 0..20 {
        let n = Node::spawn(
            sha1_id(&format!("bg{i}")),
            100 + i,
            Duration::from_millis(500),
        )
        .map_err(io_err)?;
        n.join(boot.addr).map_err(|e| e.to_string())?;
        background.push(n);
    }
    println!(
        "dht          bootstrap {} with {} background nodes",
        boot.addr,
        background.len()
    );

    let plan: [(&str, &str); 5] = [
        ("seedA", "none"),
        ("seedB", "none"),
        ("seedC", "none"),
        ("seedBad", "corrupt:30:5"),
        ("seedDrop", "drop:40"),
    ];
    let mut seeds = Vec::new();
    for (label, fault) in plan {
        let (s, port) = spawn_seed(exe, &torrent, &work.join("src"), label, fault, boot.addr)?;
        println!("seed         {label:<9} 127.0.0.1:{port}  fault {fault}");
        seeds.push((label, s));
    }

    println!(
        "\n== run 1: leecher finds the five seeds through the DHT, signed manifest required =="
    );
    let out1 = work.join("out1");
    let seen = work.join("seen.txt");
    let json = work.join("run1.json");
    let common = |extra: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = [
            "--torrent",
            &torrent.to_string_lossy(),
            "--dht-bootstrap",
            &boot.addr.to_string(),
            "--min-peers",
            "5",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        v.extend(extra.iter().map(|s| s.to_string()));
        v
    };
    let trust_args = |sig: &str| -> Vec<String> {
        vec![
            "--trust".into(),
            pk.clone(),
            "--sig".into(),
            work.join(sig).to_string_lossy().into_owned(),
            "--seen-file".into(),
            seen.to_string_lossy().into_owned(),
        ]
    };
    let mut args1 = common(&[
        "--out",
        &out1.to_string_lossy(),
        "--json",
        &json.to_string_lossy(),
    ]);
    args1.extend(trust_args("good.sig"));
    let refs: Vec<&str> = args1.iter().map(String::as_str).collect();
    let (code, text) = run_leech(exe, &refs)?;
    print!("{}", indent(&text));
    println!("  exit code {code}");
    let check = Storage::open_existing(&out1, &meta.info)
        .and_then(|s| s.scan_all())
        .map_err(io_err)?;
    println!(
        "  independent check of the downloaded files against the torrent: {} of {} pieces verify",
        check.count(),
        check.len()
    );
    for (label, s) in seeds.drain(..) {
        println!(
            "  {}",
            finish_seed(s).replace("STATS ", &format!("{label}: "))
        );
    }
    if code != 0 || !check.is_complete() {
        return Err("run 1 did not finish with a verified payload".into());
    }

    println!("\n== run 2: manifests that must be refused before any connection is made ==");
    for (what, sig) in [
        ("signed by a key that is not trusted", "forged.sig"),
        ("signature names a different info hash", "otherhash.sig"),
        (
            "the good manifest again (replay, seq 1 already accepted)",
            "good.sig",
        ),
    ] {
        let mut args = common(&["--out", &work.join("out2").to_string_lossy()]);
        args.extend(trust_args(sig));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let (code, text) = run_leech(exe, &refs)?;
        println!(
            "  {what}: exit {code}, {}",
            text.lines().last().unwrap_or("")
        );
    }

    println!("\n== run 3: stop after 40 pieces, then resume from the files and state on disk ==");
    let (s_a, port_a) = spawn_seed(exe, &torrent, &work.join("src"), "seedA", "none", boot.addr)?;
    let (s_b, port_b) = spawn_seed(exe, &torrent, &work.join("src"), "seedB", "none", boot.addr)?;
    let out3 = work.join("out3");
    let peers = [format!("127.0.0.1:{port_a}"), format!("127.0.0.1:{port_b}")];
    let mk = |stop: Option<&str>| -> Vec<String> {
        let mut v: Vec<String> = vec![
            "--torrent".into(),
            torrent.to_string_lossy().into_owned(),
            "--out".into(),
            out3.to_string_lossy().into_owned(),
        ];
        for p in &peers {
            v.push("--peer".into());
            v.push(p.clone());
        }
        if let Some(n) = stop {
            v.push("--stop-after".into());
            v.push(n.into());
        }
        v
    };
    for (title, stop) in [
        ("first run, stopped early", Some("40")),
        ("second run, resumed", None),
    ] {
        let args = mk(stop);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let (code, text) = run_leech(exe, &refs)?;
        println!("  {title}: exit {code}");
        print!("{}", indent(&indent(&text)));
    }
    finish_seed(s_a);
    finish_seed(s_b);
    let check = Storage::open_existing(&out3, &meta.info)
        .and_then(|s| s.scan_all())
        .map_err(io_err)?;
    println!(
        "  independent check after the resumed run: {} of {} pieces verify",
        check.count(),
        check.len()
    );
    boot.stop();
    for n in background {
        n.stop();
    }
    Ok(())
}
