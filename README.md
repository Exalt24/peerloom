# peerloom

[![CI](https://github.com/Exalt24/peerloom/actions/workflows/ci.yml/badge.svg)](https://github.com/Exalt24/peerloom/actions/workflows/ci.yml)

A BitTorrent core in Rust with a Kademlia DHT and Ed25519 signed manifests, run as real processes on loopback.

![A terminal replay of the swarm demo: five seeds on 127.0.0.1, one corrupting and one dropping mid piece, then three refused manifests and a stop and resume.](docs/demo.gif)

*Replay of [docs/test-runs/swarm-run.txt](docs/test-runs/swarm-run.txt), the captured output of `peerloom swarm-demo --size-mb 48 --seed 42`.*

In that run a 48 MiB payload (192 pieces) is fetched from five seeds in 0.27 s. One seed corrupts pieces and is banned after two strikes, one drops its connection mid piece four times, and all 192 pieces then verify against the torrent ([swarm-run.txt](docs/test-runs/swarm-run.txt)).

## What it is and why it exists

I wanted hands on work with the parts of peer to peer file distribution that go wrong. A peer can lie. A peer can vanish mid piece. A routing table has to keep working when a quarter of the nodes are gone. A publisher's manifest must not be forgeable or replayable. peerloom implements those parts from the protocol text and tests each against a hostile or broken counterpart. This repository starts every counterpart itself on 127.0.0.1.

It is a client and a seeder (BEP 3, with BEP 9 and 10 for fetching metadata from a peer), a Kademlia DHT slice (BEP 5), and a signing layer of its own. The protocol text it was written against is saved in [docs/vendor-contract](docs/vendor-contract).

## Measured results

Every number below is printed by a command in this repository and saved in the file named next to it.

| What | Result | Source |
|---|---|---|
| Swarm, 48 MiB, 5 seeds (3 honest, 1 corrupting, 1 dropping) | complete in 0.27 s, 2 pieces rejected by hash, corrupt seed banned after 2 strikes, dropping seed lost 4 connections, 192 of 192 pieces verify afterwards | [swarm-run.txt](docs/test-runs/swarm-run.txt) |
| Share of the bytes, same run | seedA 40.5%, seedB 28.0%, seedC 24.4%, seedDrop 5.0%, seedBad 2.1% | [swarm-run.txt](docs/test-runs/swarm-run.txt) |
| Three manifests refused before any connection | untrusted key, a signature over another info hash, a replay of an accepted sequence number: all exit code 3 | [swarm-run.txt](docs/test-runs/swarm-run.txt) |
| Stop after 40 pieces, then resume | 41 pieces on disk, 151 fetched on the second run, 192 of 192 verify | [swarm-run.txt](docs/test-runs/swarm-run.txt) |
| DHT, 50 nodes | find_node found the exact node 100 of 100 times, get_peers returned the announced peer 40 of 40 times, 3.16 rounds per lookup on average (at most 4), nearest node 1.44 hops away on average | [dht-run.txt](docs/test-runs/dht-run.txt) |
| DHT, 200 nodes | 100 of 100 and 40 of 40, 3.74 rounds on average (at most 5) against log2(n) of 7.64 | [dht-run.txt](docs/test-runs/dht-run.txt) |
| DHT, 50 nodes with 12 stopped | 100 of 100 and 40 of 40, 4.19 rounds on average (at most 7), 2.5 timeouts per lookup | [dht-run.txt](docs/test-runs/dht-run.txt) |
| Seeded simulation, 200 worlds | the 198 worlds that contained an honest source all completed; 390 pieces rejected by hash, 43 corrupt peers banned, 194 invalid and 22 unrequested blocks refused | [unit-and-simulation-run.txt](docs/test-runs/unit-and-simulation-run.txt) |
| Mutation pass | 53 mutants, 53 caught by a test, 0 survived | [mutation-run.txt](docs/test-runs/mutation-run.txt) |
| WebAssembly core in headless Chromium | 12 of 12 checks match the native build | [wasm-browser-run.txt](docs/test-runs/wasm-browser-run.txt) |

The DHT numbers come from threads and UDP on one machine, so a repeat run moves in the second decimal place; the saved file is one run. The 200 node run is outside the 20 to 50 node range the DHT tests target and is there to show how the round count grows.

## What is in it

```text
crates/peerloom-core    bencode (strict canonical check), metainfo and info hash, SHA-1 and an
                        optional SHA-256 piece option, magnet links, bitfield, rarest first picker,
                        Ed25519 manifest signing with a trust policy and replay protection
crates/peerloom         peer wire codec (refuses oversize frames), piece manager, storage and resume,
                        seeder with fault injection, swarm client, BEP 9 metadata fetch,
                        KRPC and the Kademlia node, DHT simulator, the command line
crates/peerloom-wasm    the core's bencode, info hash and piece check compiled to wasm32
wasm/                   a page and a Playwright script that run that module in headless Chromium
scripts/mutants.py      the mutation pass, 53 mutants
```

- **Bencode** decoding is strict: a leading zero, `-0`, unsorted or duplicate dictionary keys, trailing bytes and nesting past 64 levels are all refused, so the bytes that are hashed are the bytes that are canonical. The info hash is the SHA-1 of the exact top level `info` span.
- **Piece manager** does no I/O. It picks the rarest piece a peer has, asks one peer per piece until endgame, refuses any block it did not request, verifies each piece by hash before it is written, and on a failure re-requests from another peer. A peer that sole authored two bad pieces is banned. A piece that failed after blocks from several peers blames nobody and is retried from one peer.
- **Resume** reads a state file, then re-hashes every piece it claims, so a file changed on disk after the state was saved is dropped and fetched again.
- **DHT** has 160 prefix length buckets of 8, iterative lookups with three queries in flight, tokens that rotate (the current and previous secret are both accepted), a capped peer store, `implied_port`, and a bucket that replaces a node that stopped answering.
- **Signed manifests** carry an Ed25519 signature over a domain separated message holding the info hash and a sequence number. The client refuses an untrusted key, a signature for another info hash, and a sequence number that is not above the last accepted one, which it can persist between runs.

## Run it

You need Rust 1.82 or newer. Nothing is downloaded at run time and nothing leaves 127.0.0.1.

```text
cargo build --release
./target/release/peerloom swarm-demo --size-mb 48 --seed 42
```

The output matches the file under the GIF apart from ports, timings and the share of bytes per seed. The other commands are listed by running `peerloom` with no arguments: `gen-payload`, `make-torrent`, `info`, `keygen`, `sign`, `verify-sig`, `verify-piece`, `seed`, `leech` and `dht-sim`. A DHT network of 50 nodes:

```text
./target/release/peerloom dht-sim --nodes 50 --seed 7
```

## Tests

```text
cargo test --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
python scripts/mutants.py
```

`cargo test` runs 112 tests ([unit-and-simulation-run.txt](docs/test-runs/unit-and-simulation-run.txt)): the codec and parser unit tests, 11 socket tests against seeders that corrupt, drop, send oversize frames or answer for the wrong info hash, 9 DHT tests over real UDP, and the seeded simulation. The simulation builds 200 random worlds of honest, partial, corrupting, flaky, silent and spamming peers, replies in random order, and checks after every step that each request is in range and aligned, that every piece marked done is on disk and equals the payload, and that no honest peer is banned. The mutation script removes or weakens one guard at a time and requires a test to fail. `fmt` and `clippy` results are in [static-checks.txt](docs/test-runs/static-checks.txt). CI runs the format check, clippy, the tests and a wasm32 build on Linux.

The browser check is run by hand and is not part of CI:

```text
cargo build --release -p peerloom-wasm --target wasm32-unknown-unknown
node wasm/check.cjs target/release/peerloom target/wasm32-unknown-unknown/release/peerloom_wasm.wasm docs
```

It needs Node with Playwright and a Chromium install. The page it serves from 127.0.0.1 and the table it produces are in [docs/wasm-check.png](docs/wasm-check.png).

![The WebAssembly build of the core running in headless Chromium: twelve checks, each expected value against the value the wasm module returned.](docs/wasm-check.png)

*The twelve checks of the browser run, copied from the page.*

## Limits and not done

- Loopback only. No real swarm, no tracker, no public DHT bootstrap and no NAT traversal were used or written; every peer is a process this repository starts.
- The seeder unchokes every peer; there is no tit for tat or choking strategy.
- The DHT does not ping questionable nodes before evicting them, has no persistent routing table and does not implement BEP 42 node id restrictions.
- No tracker client (BEP 3 announce, BEP 15 UDP trackers are saved as text only), no uTP, no encryption, no web seeds and no BEP 52 v2 torrents. The SHA-256 option hashes pieces with SHA-256 in a v1 shaped torrent and is not BEP 52.
- No interoperability test against another BitTorrent client has been run.
- The WebAssembly module covers bencode, the info hash and piece verification. It does not do networking.
- The 112 tests and the mutation pass show these guards hold; they are not a proof of the whole protocol.

## Stack

Rust, `sha1`, `sha2`, `ed25519-dalek`, `rand`, WebAssembly (wasm32), Playwright for the browser check, GitHub Actions on Linux.

## License

MIT, see [LICENSE](LICENSE).
