//! A local DHT network: `n` nodes on 127.0.0.1, each joining through a random
//! earlier node, then measured with find_node and get_peers lookups.

use crate::dht::{Mode, Node};
use crate::routing::NodeId;
use rand::seq::SliceRandom;
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct SimConfig {
    pub nodes: usize,
    pub seed: u64,
    pub find_lookups: usize,
    pub infohashes: usize,
    pub peer_lookups_per_hash: usize,
    /// Share of nodes stopped after setup, in percent.
    pub dead_percent: usize,
    pub rpc_timeout: Duration,
}

impl SimConfig {
    pub fn new(nodes: usize, seed: u64) -> Self {
        SimConfig {
            nodes,
            seed,
            find_lookups: 100,
            infohashes: 8,
            peer_lookups_per_hash: 5,
            dead_percent: 0,
            rpc_timeout: Duration::from_millis(150),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SimReport {
    pub nodes: usize,
    pub seed: u64,
    pub dead: usize,
    pub table_min: usize,
    pub table_mean: f64,
    pub table_max: usize,
    pub find_ok: usize,
    pub find_total: usize,
    pub peers_ok: usize,
    pub peers_total: usize,
    pub announces_accepted_min: usize,
    pub rounds_mean: f64,
    pub rounds_max: usize,
    pub hops_mean: f64,
    pub hops_max: usize,
    pub queries_mean: f64,
    pub failures_mean: f64,
    pub log2_n: f64,
    /// How many of the find_node lookups needed 0, 1, 2, 3, ... rounds.
    pub rounds_histogram: Vec<usize>,
}

fn random_id(rng: &mut ChaCha8Rng) -> NodeId {
    let mut id = [0u8; 20];
    rng.fill_bytes(&mut id);
    id
}

pub fn run(cfg: &SimConfig) -> io::Result<SimReport> {
    let mut rng = ChaCha8Rng::seed_from_u64(cfg.seed);
    let mut nodes: Vec<Node> = Vec::new();
    for i in 0..cfg.nodes {
        nodes.push(Node::spawn(
            random_id(&mut rng),
            cfg.seed.wrapping_add(i as u64),
            cfg.rpc_timeout,
        )?);
    }
    // Join: each node knows one earlier node, finds itself, then refreshes with one random lookup.
    for i in 1..nodes.len() {
        let via = rng.gen_range(0..i);
        let boot = nodes[via].addr;
        let _ = nodes[i].join(boot);
    }
    for n in &nodes {
        let t = random_id(&mut rng);
        n.lookup(t, Mode::FindNode);
    }
    let table_sizes: Vec<usize> = nodes.iter().map(Node::table_len).collect();

    // Publish peers for a handful of info hashes.
    let mut published: Vec<([u8; 20], u16)> = Vec::new();
    let mut accepted_min = usize::MAX;
    for j in 0..cfg.infohashes {
        let ih = random_id(&mut rng);
        let announcer = rng.gen_range(0..nodes.len());
        let port = 40_000 + j as u16;
        accepted_min = accepted_min.min(nodes[announcer].announce(ih, port));
        published.push((ih, port));
    }

    // Stop some nodes.
    let dead_count = cfg.nodes * cfg.dead_percent / 100;
    let mut order: Vec<usize> = (0..nodes.len()).collect();
    order.shuffle(&mut rng);
    let dead: Vec<usize> = order[..dead_count].to_vec();
    let mut alive: Vec<usize> = order[dead_count..].to_vec();
    alive.sort();
    let mut slots: Vec<Option<Node>> = nodes.into_iter().map(Some).collect();
    for &i in &dead {
        slots[i].take().unwrap().stop();
    }

    let mut find_ok = 0;
    let mut rounds = Vec::new();
    let mut hops = Vec::new();
    let mut queries = Vec::new();
    let mut failures = Vec::new();
    for _ in 0..cfg.find_lookups {
        let a = *alive.choose(&mut rng).unwrap();
        let mut t = *alive.choose(&mut rng).unwrap();
        while t == a && alive.len() > 1 {
            t = *alive.choose(&mut rng).unwrap();
        }
        let target = slots[t].as_ref().unwrap().id;
        let r = slots[a].as_ref().unwrap().lookup(target, Mode::FindNode);
        if r.closest.first().map(|c| c.id) == Some(target) {
            find_ok += 1;
        }
        rounds.push(r.rounds);
        hops.push(r.hops);
        queries.push(r.queries);
        failures.push(r.failures);
    }

    let mut peers_ok = 0;
    let mut peers_total = 0;
    for (ih, port) in &published {
        for _ in 0..cfg.peer_lookups_per_hash {
            let a = *alive.choose(&mut rng).unwrap();
            let r = slots[a].as_ref().unwrap().lookup(*ih, Mode::GetPeers);
            peers_total += 1;
            if r.peers
                .contains(&SocketAddrV4::new(Ipv4Addr::LOCALHOST, *port))
            {
                peers_ok += 1;
            }
        }
    }

    let mean = |v: &[usize]| v.iter().sum::<usize>() as f64 / v.len().max(1) as f64;
    let max_round = rounds.iter().copied().max().unwrap_or(0);
    let mut hist = vec![0usize; max_round + 1];
    for r in &rounds {
        hist[*r] += 1;
    }
    Ok(SimReport {
        nodes: cfg.nodes,
        seed: cfg.seed,
        dead: dead_count,
        table_min: *table_sizes.iter().min().unwrap_or(&0),
        table_mean: mean(&table_sizes),
        table_max: *table_sizes.iter().max().unwrap_or(&0),
        find_ok,
        find_total: cfg.find_lookups,
        peers_ok,
        peers_total,
        announces_accepted_min: if accepted_min == usize::MAX {
            0
        } else {
            accepted_min
        },
        rounds_mean: mean(&rounds),
        rounds_max: max_round,
        hops_mean: mean(&hops),
        hops_max: hops.iter().copied().max().unwrap_or(0),
        queries_mean: mean(&queries),
        failures_mean: mean(&failures),
        log2_n: (cfg.nodes as f64).log2(),
        rounds_histogram: hist,
    })
}

impl SimReport {
    pub fn render(&self) -> String {
        let hist: Vec<String> = self
            .rounds_histogram
            .iter()
            .enumerate()
            .filter(|(_, c)| **c > 0)
            .map(|(r, c)| format!("{r} rounds: {c}"))
            .collect();
        format!(
            "nodes {n} (seed {seed}, {dead} stopped before the lookups)\n  routing table size  min {tmin}  mean {tmean:.1}  max {tmax}\n  find_node           {fo}/{ft} found the exact node\n  get_peers           {po}/{pt} returned the announced peer (fewest accepting nodes on any announce: {acc})\n  rounds per lookup   mean {rm:.2}  max {rx}  ({hist})\n  hops to nearest     mean {hm:.2}  max {hx}\n  queries per lookup  mean {qm:.1}  (timeouts per lookup {fm:.1})\n  log2(n)             {l2:.2}",
            n = self.nodes,
            seed = self.seed,
            dead = self.dead,
            tmin = self.table_min,
            tmean = self.table_mean,
            tmax = self.table_max,
            fo = self.find_ok,
            ft = self.find_total,
            po = self.peers_ok,
            pt = self.peers_total,
            acc = self.announces_accepted_min,
            rm = self.rounds_mean,
            rx = self.rounds_max,
            hist = hist.join(", "),
            hm = self.hops_mean,
            hx = self.hops_max,
            qm = self.queries_mean,
            fm = self.failures_mean,
            l2 = self.log2_n,
        )
    }
}
