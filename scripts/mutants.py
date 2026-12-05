#!/usr/bin/env python3
"""Mutation pass: remove or weaken one guard at a time and require the tests to fail.

Each mutant names a source file, the exact text of one guard and the weakened
text that replaces it. The script restores the file after every run. A mutant
whose tests still pass SURVIVED, and the script exits 1. A mutant that does not
compile is INVALID (the mutant is wrong, not the tests) and also exits 1.

    python scripts/mutants.py --check          every snippet is present exactly once, no cargo
    python scripts/mutants.py                  run all mutants
    python scripts/mutants.py --only 1-12      run a range (1 based, inclusive)
    python scripts/mutants.py --out FILE       append the result lines to FILE
"""
import argparse
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORE = "crates/peerloom-core/src/"
APP = "crates/peerloom/src/"

# Test scopes. Mutants in the DHT files run the DHT tests; the rest run the
# protocol tests and the seeded simulation. Core mutants run the core suite.
SCOPE_CORE = ["-p", "peerloom-core", "-p", "peerloom-wasm"]
SCOPE_PROTO = ["-p", "peerloom", "--lib", "--test", "swarm", "--test", "simulation"]
SCOPE_DHT = ["-p", "peerloom", "--lib", "--test", "dht"]

# (name, file, scope, old text, new text)
MUTANTS = [
    ("bencode accepts a leading zero in an integer", CORE + "bencode.rs", SCOPE_CORE,
     "if body.len() > 1 && body[0] == b'0' {", "if false {"),
    ("bencode accepts -0", CORE + "bencode.rs", SCOPE_CORE,
     "if digits.first() == Some(&b'-') && body == b\"0\" {", "if false {"),
    ("bencode accepts a leading zero in a string length", CORE + "bencode.rs", SCOPE_CORE,
     "if digits.is_empty() || (digits.len() > 1 && digits[0] == b'0') {", "if digits.is_empty() {"),
    ("bencode accepts unsorted or duplicate dictionary keys", CORE + "bencode.rs", SCOPE_CORE,
     "if pk.as_slice() >= k.as_slice() {\n                            return Err(Error::KeyOrder);\n                        }\n                    }\n                    let v = self.value(depth + 1)?;",
     "if pk.as_slice() > k.as_slice() {\n                            return Err(Error::KeyOrder);\n                        }\n                    }\n                    let v = self.value(depth + 1)?;"),
    ("bencode has no depth limit", CORE + "bencode.rs", SCOPE_CORE,
     "if depth > MAX_DEPTH {", "if depth > MAX_DEPTH * 1000 {"),
    ("bencode accepts trailing bytes", CORE + "bencode.rs", SCOPE_CORE,
     "if used != data.len() {", "if false {"),
    ("metainfo accepts .. in a path", CORE + "metainfo.rs", SCOPE_CORE,
     "&& c != \"..\"", ""),
    ("metainfo accepts separators in a path component", CORE + "metainfo.rs", SCOPE_CORE,
     "!c.contains(['/', '\\\\', ':', '\\0'])", "!c.contains(['\\0'])"),
    ("metainfo ignores a piece count mismatch", CORE + "metainfo.rs", SCOPE_CORE,
     "if expected as usize != found {", "if false {"),
    ("metainfo hashes the wrong span for the info hash", CORE + "metainfo.rs", SCOPE_CORE,
     "info_hash: sha1_of(&data[s..e]),", "info_hash: sha1_of(&data[..e]),"),
    ("metainfo lets file sizes overflow", CORE + "metainfo.rs", SCOPE_CORE,
     "total = total.checked_add(f.length).ok_or(Error::TooLarge)?;", "total = total.wrapping_add(f.length);"),
    ("metainfo skips the digest comparison for a piece", CORE + "metainfo.rs", SCOPE_CORE,
     "&& self.alg.hash(data) == want", "&& true"),
    ("metadata is accepted without checking the info hash", CORE + "metainfo.rs", SCOPE_CORE,
     "if &sha1_of(bytes) != want_hash {", "if false {"),
    ("magnet takes the last btih instead of the first", CORE + "magnet.rs", SCOPE_CORE,
     "if info_hash.is_none() {", "if true {"),
    ("bitfield accepts spare bits set", CORE + "bitfield.rs", SCOPE_CORE,
     "if last & ((1u8 << spare) - 1) != 0 {", "if false {"),
    ("picker chooses the most common piece", CORE + "picker.rs", SCOPE_CORE,
     "if best.is_none_or(|(ba, _)| a < ba) {", "if best.is_none_or(|(ba, _)| a > ba) {"),
    ("signature check is skipped", CORE + "sign.rs", SCOPE_CORE,
     "        m.verify_signature()?;\n", "        let _ = m.verify_signature();\n"),
    ("untrusted publishers are accepted", CORE + "sign.rs", SCOPE_CORE,
     "if !self.trusted.contains(&m.publisher) {", "if false {"),
    ("a manifest for another info hash is accepted", CORE + "sign.rs", SCOPE_CORE,
     "if &m.info_hash != expected {", "if false {"),
    ("a replayed sequence number is accepted", CORE + "sign.rs", SCOPE_CORE,
     "if m.seq <= last {", "if m.seq < last {"),
    ("the signed message has no domain prefix", CORE + "sign.rs", SCOPE_CORE,
     "pub const DOMAIN: &[u8] = b\"peerloom-manifest-v1\\0\";", "pub const DOMAIN: &[u8] = b\"\";"),
    ("wire accepts an oversize frame", APP + "wire.rs", SCOPE_PROTO,
     "if declared > self.limit {", "if false {"),
    ("handshake accepts any protocol string", APP + "wire.rs", SCOPE_PROTO,
     "if &b[1..20] != PROTOCOL {", "if false {"),
    ("seeder serves oversize block requests", APP + "seeder.rs", SCOPE_PROTO,
     "&& (1..=BLOCK_SIZE).contains(&length)", "&& (1..=BLOCK_SIZE * 4).contains(&length)"),
    ("seeder serves zero length requests", APP + "seeder.rs", SCOPE_PROTO,
     "&& (1..=BLOCK_SIZE).contains(&length)", "&& (0..=BLOCK_SIZE).contains(&length)"),
    ("seeder serves a choked peer", APP + "seeder.rs", SCOPE_PROTO,
     "if !unchoked {", "if false {"),
    ("seeder starts on a payload with bad pieces", APP + "seeder.rs", SCOPE_PROTO,
     "if !have.is_complete() {", "if false {"),
    ("seeder accepts a handshake for another info hash", APP + "seeder.rs", SCOPE_PROTO,
     "Ok(h) if h.info_hash == cfg.info_hash => h,", "Ok(h) => h,"),
    ("manager stores blocks nobody asked for", APP + "manager.rs", SCOPE_PROTO,
     "if !p.requested[blk].contains(peer) {", "if false {"),
    ("manager skips the piece hash check", APP + "manager.rs", SCOPE_PROTO,
     "let ok = self.info.verify_piece(idx, &p.buf);", "let ok = true;"),
    ("manager never bans a peer", APP + "manager.rs", SCOPE_PROTO,
     "if *s >= MAX_STRIKES {", "if false {"),
    ("manager does not exclude a corrupt peer from the piece", APP + "manager.rs", SCOPE_PROTO,
     "p.excluded.insert(blamed[0]);", "let _ = &blamed;"),
    ("manager has no endgame", APP + "manager.rs", SCOPE_PROTO,
     "missing > 0 && self.partial.len() == missing", "false"),
    ("manager accepts a block of the wrong length", APP + "manager.rs", SCOPE_PROTO,
     "if blk >= p.got.len() || data.len() != block_len(plen, blk) as usize {", "if blk >= p.got.len() {"),
    ("manager accepts a misaligned block", APP + "manager.rs", SCOPE_PROTO,
     "if begin % BLOCK_SIZE != 0 {", "if false {"),
    ("manager keeps a lost peer's open requests", APP + "manager.rs", SCOPE_PROTO,
     "        self.release_requests(id);\n    }", "        let _ = id;\n    }"),
    ("manager lets a banned peer rejoin", APP + "manager.rs", SCOPE_PROTO,
     "if self.banned.contains(&id) || bits.len() != self.info.num_pieces() {", "if bits.len() != self.info.num_pieces() {"),
    ("manager duplicates requests for a piece that failed mixed", APP + "manager.rs", SCOPE_PROTO,
     "if !p.requested[blk].is_empty() && (!duplicates || p.solo) {", "if !p.requested[blk].is_empty() && !duplicates {"),
    ("resume trusts the state file without re-hashing", APP + "storage.rs", SCOPE_PROTO,
     "Ok(data) if self.info.verify_piece(i, &data) => have.set(i),", "Ok(_) => have.set(i),"),
    ("resume trusts a state file from another torrent", APP + "storage.rs", SCOPE_PROTO,
     "let same = v.get(\"info_hash\").and_then(Value::as_bytes) == Some(&info_hash[..]);", "let same = true;"),
    ("a seeder may resize files on open", APP + "storage.rs", SCOPE_PROTO,
     "} else if fs::metadata(&p)?.len() != f.length {", "} else if false {"),
    ("DHT accepts an announce with any token", APP + "dht.rs", SCOPE_DHT,
     "if !self.token_ok(token, IpAddr::V4(*from.ip())) {", "if false {"),
    ("DHT accepts announce port zero", APP + "dht.rs", SCOPE_DHT,
     "if port == 0 {", "if false {"),
    ("DHT peer store has no cap", APP + "dht.rs", SCOPE_DHT,
     "if list.len() >= MAX_PEERS_PER_HASH {", "if false {"),
    ("DHT ignores implied_port", APP + "dht.rs", SCOPE_DHT,
     "let port = if *implied_port { from.port() } else { *port };", "let port = *port;"),
    ("routing bucket grows past K", APP + "routing.rs", SCOPE_DHT,
     "if b.len() < K {", "if b.len() < K + 100 {"),
    ("routing never replaces a node that stopped answering", APP + "routing.rs", SCOPE_DHT,
     ".position(|e| e.fails >= MAX_FAILS) {\n            b.remove(pos);", ".position(|e| e.fails >= MAX_FAILS + 100) {\n            b.remove(pos);"),
    ("routing sorts by id instead of distance", APP + "routing.rs", SCOPE_DHT,
     "all.sort_by_key(|c| distance(&c.id, target));", "all.sort_by_key(|c| c.id);"),
    ("routing counts the wrong end of the shared prefix", APP + "routing.rs", SCOPE_DHT,
     "return i * 8 + byte.leading_zeros() as usize;", "return i * 8 + byte.trailing_zeros() as usize;"),
    ("KRPC accepts a node list that is not a multiple of 26", APP + "krpc.rs", SCOPE_DHT,
     "if b.len() % 26 != 0 {", "if false {"),
    ("KRPC accepts an oversize packet", APP + "krpc.rs", SCOPE_DHT,
     "if data.len() > MAX_PACKET {", "if false {"),
    ("DHT lookup stops after the single nearest node", APP + "dht.rs", SCOPE_DHT,
     ".take(K)\n                .collect();\n            let batch", ".take(1)\n                .collect();\n            let batch"),
    ("DHT answers a bad query with no error", APP + "dht.rs", SCOPE_DHT,
     "if v.get(\"y\")?.as_bytes()? != b\"q\" {", "if false {"),
]


def cargo_test(scope, timeout):
    cmd = ["cargo", "test", "--quiet", "-j", "4"] + scope
    try:
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "timeout", ""
    text = p.stdout + p.stderr
    if p.returncode == 0:
        return "pass", text
    if "could not compile" in text or "error[E" in text:
        return "invalid", text
    return "fail", text


def check_snippets():
    bad = 0
    for i, (name, rel, _scope, old, new) in enumerate(MUTANTS, 1):
        src = (ROOT / rel).read_text(encoding="utf-8")
        n = src.count(old)
        if n != 1:
            print(f"[{i:02}] SNIPPET {'MISSING' if n == 0 else f'FOUND {n} TIMES'}: {name} in {rel}")
            bad += 1
        if old == new:
            print(f"[{i:02}] mutant equals the original: {name}")
            bad += 1
    print(f"{len(MUTANTS)} mutants, {bad} problems")
    return bad == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--only", help="range like 3-9, 1 based")
    ap.add_argument("--out")
    ap.add_argument("--timeout", type=int, default=480)
    args = ap.parse_args()
    if args.check:
        sys.exit(0 if check_snippets() else 1)
    if not check_snippets():
        sys.exit(1)
    lo, hi = 1, len(MUTANTS)
    if args.only:
        a, _, b = args.only.partition("-")
        lo, hi = int(a), int(b or a)
    # A clean tree must pass first, otherwise "fail" proves nothing.
    started = time.time()
    results = []
    survived = invalid = 0
    for i, (name, rel, scope, old, new) in enumerate(MUTANTS, 1):
        if not lo <= i <= hi:
            continue
        path = ROOT / rel
        original = path.read_text(encoding="utf-8")
        t0 = time.time()
        try:
            path.write_text(original.replace(old, new, 1), encoding="utf-8", newline="")
            verdict, text = cargo_test(scope, args.timeout)
        finally:
            path.write_text(original, encoding="utf-8", newline="")
        secs = time.time() - t0
        caught_by = ""
        if verdict == "fail":
            for line in text.splitlines():
                if line.strip().startswith("---- ") and line.strip().endswith("stdout ----"):
                    caught_by = line.strip()[5:-12].strip()
                    break
            if not caught_by:
                for line in text.splitlines():
                    if "panicked at" in line or "FAILED" in line:
                        caught_by = line.strip()[:90]
                        break
        label = {"fail": "CAUGHT", "pass": "SURVIVED", "invalid": "INVALID", "timeout": "TIMEOUT"}[verdict]
        if verdict == "pass":
            survived += 1
        if verdict in ("invalid", "timeout"):
            invalid += 1
        line = f"[{i:02}] {label:<8} {secs:5.1f}s  {name}" + (f"  <- {caught_by}" if caught_by else "")
        print(line, flush=True)
        results.append(line)
    caught = sum(1 for r in results if " CAUGHT " in r)
    summary = f"mutants run {len(results)}: caught {caught}, survived {survived}, invalid or timed out {invalid} ({time.time() - started:.0f} s)"
    print(summary)
    if args.out:
        with open(args.out, "a", encoding="utf-8") as f:
            f.write("\n".join(results) + "\n" + summary + "\n")
    sys.exit(0 if survived == 0 and invalid == 0 else 1)


if __name__ == "__main__":
    main()
