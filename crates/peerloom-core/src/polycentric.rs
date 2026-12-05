//! A signed Polycentric feed post that carries a magnet link.
//!
//! Harbor publishes with the Polycentric protocol, whose v2 messages are
//! protobuf (`protos/polycentric/v2` in the futo-org/Harbor repository). This
//! module writes and reads the slice of them a media post needs, with a small
//! hand-written protobuf codec and no generated code, so it also compiles to
//! WebAssembly:
//!
//! * `Content` with a `Post` whose `Link` holds the magnet link
//! * `Event` that references the content only by its `ContentDigest`
//!   (SHA-256 of the serialized `Content`) and names the signing `PublicKey`
//! * `SignedEvent`, an Ed25519 signature over the exact `event_bytes`
//!
//! What it checks on the way in: the signature over the stored bytes, the
//! digest of the content, the collection, the key type, then a policy of
//! trusted signers and a rising sequence number per signer. What it does not
//! do: build identity documents, Merkle proofs or `previous_root`, and it has
//! not been run against a Harbor server. The shapes follow the public protos
//! and the data model page of the protocol docs.

use crate::magnet::Magnet;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;

/// Collection 2 is the Polycentric feed in `event_key.proto`.
pub const COLLECTION_FEED: i32 = 2;
const KEY_TYPE_ED25519: u64 = 1;
const DIGEST_SHA256: u64 = 1;
/// Largest `SignedEvent` or `Content` this module will parse.
pub const MAX_MESSAGE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostError {
    Malformed(&'static str),
    TooLarge,
    BadSignature,
    UnsupportedKeyType(u64),
    UnsupportedDigest(u64),
    DigestMismatch,
    WrongCollection(i32),
    NotAPost,
    NoMagnet,
    UntrustedSigner,
    WrongContent,
    Replay { last_accepted: u64 },
}

impl fmt::Display for PostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PostError::Malformed(w) => write!(f, "malformed protobuf: {w}"),
            PostError::TooLarge => write!(f, "message larger than {MAX_MESSAGE} bytes"),
            PostError::BadSignature => write!(f, "signature does not verify"),
            PostError::UnsupportedKeyType(t) => write!(f, "unsupported key type {t}"),
            PostError::UnsupportedDigest(t) => write!(f, "unsupported digest type {t}"),
            PostError::DigestMismatch => write!(f, "content does not match the signed digest"),
            PostError::WrongCollection(c) => write!(f, "collection {c} is not the feed"),
            PostError::NotAPost => write!(f, "content is not a post"),
            PostError::NoMagnet => write!(f, "post carries no magnet link"),
            PostError::UntrustedSigner => write!(f, "signer key is not trusted"),
            PostError::WrongContent => write!(f, "post names a different info hash"),
            PostError::Replay { last_accepted } => {
                write!(f, "sequence not above last accepted {last_accepted}")
            }
        }
    }
}

impl std::error::Error for PostError {}

// ---- protobuf wire format -------------------------------------------------------------------

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_tag(out: &mut Vec<u8>, field: u32, wire: u8) {
    put_varint(out, (u64::from(field) << 3) | u64::from(wire));
}

/// Proto3 leaves a zero or empty field out, so does this.
fn put_uint(out: &mut Vec<u8>, field: u32, v: u64) {
    if v != 0 {
        put_tag(out, field, 0);
        put_varint(out, v);
    }
}

fn put_bytes(out: &mut Vec<u8>, field: u32, b: &[u8]) {
    if !b.is_empty() {
        put_tag(out, field, 2);
        put_varint(out, b.len() as u64);
        out.extend_from_slice(b);
    }
}

/// A nested message is written even when empty only if the caller says so.
fn put_message(out: &mut Vec<u8>, field: u32, body: &[u8]) {
    put_tag(out, field, 2);
    put_varint(out, body.len() as u64);
    out.extend_from_slice(body);
}

#[derive(Debug, Clone, Copy)]
enum Field<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    fn varint(&mut self) -> Result<u64, PostError> {
        let mut v: u64 = 0;
        for i in 0..10 {
            let b = *self
                .data
                .get(self.pos)
                .ok_or(PostError::Malformed("varint cut short"))?;
            self.pos += 1;
            if i == 9 && b > 1 {
                return Err(PostError::Malformed("varint overflows 64 bits"));
            }
            v |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(PostError::Malformed("varint longer than 10 bytes"))
    }

    fn take(&mut self, n: u64) -> Result<&'a [u8], PostError> {
        let n = usize::try_from(n).map_err(|_| PostError::Malformed("length too large"))?;
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.data.len())
            .ok_or(PostError::Malformed("field runs past the end"))?;
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    /// The next known field. Fixed-width fields are skipped, groups are refused.
    fn next(&mut self) -> Result<Option<(u32, Field<'a>)>, PostError> {
        loop {
            if self.pos == self.data.len() {
                return Ok(None);
            }
            let tag = self.varint()?;
            let field =
                u32::try_from(tag >> 3).map_err(|_| PostError::Malformed("field number"))?;
            if field == 0 {
                return Err(PostError::Malformed("field number zero"));
            }
            match tag & 7 {
                0 => return Ok(Some((field, Field::Varint(self.varint()?)))),
                2 => {
                    let n = self.varint()?;
                    return Ok(Some((field, Field::Bytes(self.take(n)?))));
                }
                1 => {
                    self.take(8)?;
                }
                5 => {
                    self.take(4)?;
                }
                _ => return Err(PostError::Malformed("unsupported wire type")),
            }
        }
    }
}

// ---- the messages ----------------------------------------------------------------------------

/// The application that wrote the event, signed as part of it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Application {
    pub name: String,
    pub id: String,
    pub version: String,
    pub url: String,
}

/// What to put in a media post.
#[derive(Debug, Clone)]
pub struct PostSpec<'a> {
    /// The identity string of the `EventKey` (the protocol derives it from an identity document, which this module does not build).
    pub identity: &'a str,
    pub sequence: u64,
    pub identity_sequence: u64,
    pub created_at_ms: u64,
    /// Signature of the signer's previous event in this collection, empty for the first.
    pub previous_signature: &'a [u8],
    pub text: &'a str,
    pub link_title: &'a str,
    pub magnet: &'a Magnet,
    pub application: Option<&'a Application>,
}

/// A signed event and the content its digest covers, as they travel together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPost {
    pub signed_event: Vec<u8>,
    pub content: Vec<u8>,
}

fn encode_content(spec: &PostSpec) -> Vec<u8> {
    let mut link = Vec::new();
    put_bytes(&mut link, 1, spec.link_title.as_bytes());
    put_bytes(&mut link, 4, spec.magnet.to_link().as_bytes());
    let mut post = Vec::new();
    put_bytes(&mut post, 1, spec.text.as_bytes());
    put_message(&mut post, 5, &link);
    let mut content = Vec::new();
    put_message(&mut content, 2, &post);
    content
}

fn encode_public_key(key: &[u8; 32]) -> Vec<u8> {
    let mut pk = Vec::new();
    put_uint(&mut pk, 1, KEY_TYPE_ED25519);
    put_bytes(&mut pk, 2, key);
    pk
}

fn encode_event(spec: &PostSpec, signer: &[u8; 32], digest: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::new();
    put_uint(&mut key, 1, COLLECTION_FEED as u64);
    put_bytes(&mut key, 2, spec.identity.as_bytes());
    put_message(&mut key, 3, &encode_public_key(signer));
    put_uint(&mut key, 4, spec.sequence);

    let mut cd = Vec::new();
    put_uint(&mut cd, 1, DIGEST_SHA256);
    put_bytes(&mut cd, 2, digest);

    let mut ev = Vec::new();
    put_message(&mut ev, 1, &key);
    put_uint(&mut ev, 2, spec.identity_sequence);
    put_bytes(&mut ev, 4, spec.previous_signature);
    put_message(&mut ev, 6, &cd);
    put_uint(&mut ev, 7, spec.created_at_ms);
    if let Some(app) = spec.application {
        let mut a = Vec::new();
        put_bytes(&mut a, 1, app.name.as_bytes());
        put_bytes(&mut a, 2, app.id.as_bytes());
        put_bytes(&mut a, 3, app.version.as_bytes());
        put_bytes(&mut a, 4, app.url.as_bytes());
        put_message(&mut ev, 9, &a);
    }
    ev
}

/// Write a post that carries `spec.magnet` and sign it with `key`.
pub fn sign_media_post(key: &SigningKey, spec: &PostSpec) -> SignedPost {
    let content = encode_content(spec);
    let digest: [u8; 32] = Sha256::digest(&content).into();
    let event_bytes = encode_event(spec, &key.verifying_key().to_bytes(), &digest);
    let signature = key.sign(&event_bytes).to_bytes();
    let mut signed = Vec::new();
    put_bytes(&mut signed, 1, &signature);
    put_bytes(&mut signed, 2, &event_bytes);
    SignedPost {
        signed_event: signed,
        content,
    }
}

/// A post that passed every check except the trust policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPost {
    pub signer: [u8; 32],
    pub identity: String,
    pub sequence: u64,
    pub created_at_ms: u64,
    pub text: String,
    pub magnet: Magnet,
    pub signature: [u8; 64],
}

struct ParsedEvent {
    collection: i32,
    identity: String,
    key_type: u64,
    signer: Vec<u8>,
    sequence: u64,
    digest_type: u64,
    digest: Vec<u8>,
    created_at_ms: u64,
}

fn utf8(b: &[u8]) -> Result<String, PostError> {
    String::from_utf8(b.to_vec()).map_err(|_| PostError::Malformed("text is not UTF-8"))
}

fn parse_event(bytes: &[u8]) -> Result<ParsedEvent, PostError> {
    let mut e = ParsedEvent {
        collection: 0,
        identity: String::new(),
        key_type: 0,
        signer: Vec::new(),
        sequence: 0,
        digest_type: 0,
        digest: Vec::new(),
        created_at_ms: 0,
    };
    let mut r = Reader::new(bytes);
    while let Some((f, v)) = r.next()? {
        match (f, v) {
            (1, Field::Bytes(k)) => {
                let mut kr = Reader::new(k);
                while let Some((kf, kv)) = kr.next()? {
                    match (kf, kv) {
                        (1, Field::Varint(c)) => {
                            e.collection = i32::try_from(c)
                                .map_err(|_| PostError::Malformed("collection out of range"))?
                        }
                        (2, Field::Bytes(s)) => e.identity = utf8(s)?,
                        (3, Field::Bytes(pk)) => {
                            let mut pr = Reader::new(pk);
                            while let Some((pf, pv)) = pr.next()? {
                                match (pf, pv) {
                                    (1, Field::Varint(t)) => e.key_type = t,
                                    (2, Field::Bytes(b)) => e.signer = b.to_vec(),
                                    _ => {}
                                }
                            }
                        }
                        (4, Field::Varint(s)) => e.sequence = s,
                        _ => {}
                    }
                }
            }
            (6, Field::Bytes(cd)) => {
                let mut cr = Reader::new(cd);
                while let Some((cf, cv)) = cr.next()? {
                    match (cf, cv) {
                        (1, Field::Varint(t)) => e.digest_type = t,
                        (2, Field::Bytes(b)) => e.digest = b.to_vec(),
                        _ => {}
                    }
                }
            }
            (7, Field::Varint(t)) => e.created_at_ms = t,
            _ => {}
        }
    }
    Ok(e)
}

/// Returns the text and the first link url of the post inside `Content`.
fn parse_content(bytes: &[u8]) -> Result<(String, Option<String>), PostError> {
    let mut r = Reader::new(bytes);
    let mut post = None;
    while let Some((f, v)) = r.next()? {
        if let (2, Field::Bytes(p)) = (f, v) {
            post = Some(p);
        }
    }
    let post = post.ok_or(PostError::NotAPost)?;
    let (mut text, mut url) = (String::new(), None);
    let mut pr = Reader::new(post);
    while let Some((f, v)) = pr.next()? {
        match (f, v) {
            (1, Field::Bytes(t)) => text = utf8(t)?,
            (5, Field::Bytes(l)) if url.is_none() => {
                let mut lr = Reader::new(l);
                while let Some((lf, lv)) = lr.next()? {
                    if let (4, Field::Bytes(u)) = (lf, lv) {
                        url = Some(utf8(u)?);
                    }
                }
            }
            _ => {}
        }
    }
    Ok((text, url))
}

/// Check a signed event against its content and return what it says.
pub fn verify_media_post(signed_event: &[u8], content: &[u8]) -> Result<VerifiedPost, PostError> {
    if signed_event.len() > MAX_MESSAGE || content.len() > MAX_MESSAGE {
        return Err(PostError::TooLarge);
    }
    let (mut sig, mut event_bytes) = (None, None);
    let mut r = Reader::new(signed_event);
    while let Some((f, v)) = r.next()? {
        match (f, v) {
            (1, Field::Bytes(b)) => sig = Some(b),
            (2, Field::Bytes(b)) => event_bytes = Some(b),
            _ => {}
        }
    }
    let sig = sig.ok_or(PostError::Malformed("no signature"))?;
    let event_bytes = event_bytes.ok_or(PostError::Malformed("no event bytes"))?;
    let ev = parse_event(event_bytes)?;

    if ev.key_type != KEY_TYPE_ED25519 {
        return Err(PostError::UnsupportedKeyType(ev.key_type));
    }
    let signer: [u8; 32] = ev
        .signer
        .as_slice()
        .try_into()
        .map_err(|_| PostError::Malformed("public key is not 32 bytes"))?;
    let signature: [u8; 64] = sig
        .try_into()
        .map_err(|_| PostError::Malformed("signature is not 64 bytes"))?;
    let vk = VerifyingKey::from_bytes(&signer).map_err(|_| PostError::BadSignature)?;
    vk.verify_strict(event_bytes, &Signature::from_bytes(&signature))
        .map_err(|_| PostError::BadSignature)?;

    if ev.digest_type != DIGEST_SHA256 {
        return Err(PostError::UnsupportedDigest(ev.digest_type));
    }
    if ev.digest.as_slice() != Sha256::digest(content).as_slice() {
        return Err(PostError::DigestMismatch);
    }
    if ev.collection != COLLECTION_FEED {
        return Err(PostError::WrongCollection(ev.collection));
    }
    let (text, url) = parse_content(content)?;
    let magnet = url
        .and_then(|u| Magnet::parse(&u).ok())
        .ok_or(PostError::NoMagnet)?;
    Ok(VerifiedPost {
        signer,
        identity: ev.identity,
        sequence: ev.sequence,
        created_at_ms: ev.created_at_ms,
        text,
        magnet,
        signature,
    })
}

/// Which signers a swarm trusts for media posts and the highest sequence accepted from each.
#[derive(Debug, Default)]
pub struct PostPolicy {
    trusted: Vec<[u8; 32]>,
    last_seq: HashMap<[u8; 32], u64>,
}

impl PostPolicy {
    pub fn new(trusted: Vec<[u8; 32]>) -> Self {
        PostPolicy {
            trusted,
            last_seq: HashMap::new(),
        }
    }

    /// Highest accepted sequence per signer, for saving between runs.
    pub fn seen(&self) -> Vec<([u8; 32], u64)> {
        let mut v: Vec<_> = self.last_seq.iter().map(|(k, s)| (*k, *s)).collect();
        v.sort();
        v
    }

    pub fn remember(&mut self, signer: [u8; 32], seq: u64) {
        let e = self.last_seq.entry(signer).or_insert(0);
        *e = (*e).max(seq);
    }

    /// Accept a verified post, optionally only for `expected`. State changes only on success.
    pub fn accept(
        &mut self,
        p: &VerifiedPost,
        expected: Option<&[u8; 20]>,
    ) -> Result<(), PostError> {
        if !self.trusted.contains(&p.signer) {
            return Err(PostError::UntrustedSigner);
        }
        if expected.is_some_and(|h| h != &p.magnet.info_hash) {
            return Err(PostError::WrongContent);
        }
        if let Some(&last) = self.last_seq.get(&p.signer) {
            if p.sequence <= last {
                return Err(PostError::Replay {
                    last_accepted: last,
                });
            }
        }
        self.last_seq.insert(p.signer, p.sequence);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::signing_key_from_seed;

    fn magnet(b: u8) -> Magnet {
        Magnet {
            info_hash: [b; 20],
            display_name: Some("clip.mp4".into()),
            trackers: vec!["http://127.0.0.1:6969/announce".into()],
            peers: vec![],
        }
    }

    fn spec<'a>(m: &'a Magnet, seq: u64, prev: &'a [u8]) -> PostSpec<'a> {
        PostSpec {
            identity: "identity-1",
            sequence: seq,
            identity_sequence: 1,
            created_at_ms: 1_700_000_000_123,
            previous_signature: prev,
            text: "new upload",
            link_title: "clip.mp4",
            magnet: m,
            application: None,
        }
    }

    fn key(n: u8) -> SigningKey {
        signing_key_from_seed([n; 32])
    }

    #[test]
    fn varints_match_the_protobuf_reference_examples() {
        // From the protobuf encoding guide: field 1 varint 150 is 08 96 01.
        let mut out = Vec::new();
        put_uint(&mut out, 1, 150);
        assert_eq!(out, [0x08, 0x96, 0x01]);
        let mut r = Reader::new(&out);
        assert!(matches!(r.next(), Ok(Some((1, Field::Varint(150))))));
        // 300 is ac 02, u64::MAX is nine 0xff then 0x01.
        let mut out = Vec::new();
        put_varint(&mut out, 300);
        assert_eq!(out, [0xac, 0x02]);
        let mut out = Vec::new();
        put_varint(&mut out, u64::MAX);
        assert_eq!(out.len(), 10);
        assert_eq!(Reader::new(&out).varint(), Ok(u64::MAX));
    }

    #[test]
    fn a_varint_that_overflows_or_never_ends_is_refused() {
        let over = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
        assert!(Reader::new(&over).varint().is_err());
        let endless = [0x80; 11];
        assert!(Reader::new(&endless).varint().is_err());
        assert!(Reader::new(&[0x80]).varint().is_err());
    }

    #[test]
    fn a_length_that_runs_past_the_end_is_refused() {
        // field 2, length 5, only 2 bytes follow
        let data = [0x12, 0x05, 1, 2];
        assert!(Reader::new(&data).next().is_err());
    }

    #[test]
    fn groups_and_field_zero_are_refused_and_fixed_width_fields_skipped() {
        assert!(Reader::new(&[0x0b]).next().is_err()); // start group, field 1
        assert!(Reader::new(&[0x00, 0x01]).next().is_err()); // field 0
        let mut data = vec![0x0d, 1, 2, 3, 4]; // field 1 fixed32
        data.extend_from_slice(&[0x10, 0x07]); // field 2 varint 7
        assert!(matches!(
            Reader::new(&data).next(),
            Ok(Some((2, Field::Varint(7))))
        ));
    }

    #[test]
    fn a_signed_post_round_trips_with_its_magnet_link() {
        let m = magnet(7);
        let k = key(1);
        let p = sign_media_post(&k, &spec(&m, 3, b"prev"));
        let v = verify_media_post(&p.signed_event, &p.content).unwrap();
        assert_eq!(v.signer, k.verifying_key().to_bytes());
        assert_eq!(v.identity, "identity-1");
        assert_eq!(v.sequence, 3);
        assert_eq!(v.created_at_ms, 1_700_000_000_123);
        assert_eq!(v.text, "new upload");
        assert_eq!(v.magnet, m);
    }

    #[test]
    fn the_application_block_is_signed_with_the_event() {
        let m = magnet(7);
        let app = Application {
            name: "peerloom".into(),
            id: "dev.peerloom".into(),
            version: "0.2.0".into(),
            url: "https://github.com/Exalt24/peerloom".into(),
        };
        let mut s = spec(&m, 1, b"");
        s.application = Some(&app);
        let with = sign_media_post(&key(1), &s);
        let without = sign_media_post(&key(1), &spec(&m, 1, b""));
        assert!(with.signed_event.len() > without.signed_event.len());
        assert!(verify_media_post(&with.signed_event, &with.content).is_ok());
    }

    #[test]
    fn flipping_any_byte_of_the_event_breaks_it() {
        let m = magnet(7);
        let p = sign_media_post(&key(1), &spec(&m, 3, b""));
        for i in 0..p.signed_event.len() {
            let mut t = p.signed_event.clone();
            t[i] ^= 0x01;
            assert!(
                verify_media_post(&t, &p.content).is_err(),
                "flip at byte {i} was accepted"
            );
        }
    }

    #[test]
    fn flipping_any_byte_of_the_content_breaks_the_digest() {
        let m = magnet(7);
        let p = sign_media_post(&key(1), &spec(&m, 3, b""));
        for i in 0..p.content.len() {
            let mut t = p.content.clone();
            t[i] ^= 0x01;
            assert!(
                verify_media_post(&p.signed_event, &t).is_err(),
                "content flip at byte {i} was accepted"
            );
        }
        let mut longer = p.content.clone();
        longer.push(0);
        assert_eq!(
            verify_media_post(&p.signed_event, &longer),
            Err(PostError::DigestMismatch)
        );
    }

    #[test]
    fn a_content_swap_to_another_magnet_is_caught_by_the_digest() {
        let (a, b) = (magnet(7), magnet(8));
        let pa = sign_media_post(&key(1), &spec(&a, 3, b""));
        let pb = sign_media_post(&key(1), &spec(&b, 3, b""));
        assert_eq!(
            verify_media_post(&pa.signed_event, &pb.content),
            Err(PostError::DigestMismatch)
        );
    }

    #[test]
    fn a_signature_from_another_key_is_refused() {
        let m = magnet(7);
        let p = sign_media_post(&key(1), &spec(&m, 3, b""));
        // Re-sign the same event bytes with a different key and keep the first key's name in the event.
        let mut r = Reader::new(&p.signed_event);
        let mut event_bytes = Vec::new();
        while let Some((f, v)) = r.next().unwrap() {
            if let (2, Field::Bytes(b)) = (f, v) {
                event_bytes = b.to_vec();
            }
        }
        let forged_sig = key(2).sign(&event_bytes).to_bytes();
        let mut forged = Vec::new();
        put_bytes(&mut forged, 1, &forged_sig);
        put_bytes(&mut forged, 2, &event_bytes);
        assert_eq!(
            verify_media_post(&forged, &p.content),
            Err(PostError::BadSignature)
        );
    }

    #[test]
    fn an_unknown_key_type_or_digest_type_is_refused_not_guessed() {
        let m = magnet(7);
        let k = key(1);
        let content = encode_content(&spec(&m, 1, b""));
        let digest: [u8; 32] = Sha256::digest(&content).into();
        let good = encode_event(&spec(&m, 1, b""), &k.verifying_key().to_bytes(), &digest);
        let ev = parse_event(&good).unwrap();
        assert_eq!(ev.key_type, 1);
        // Hand-build an event with key type 2 and one with digest type 2.
        let bad_key_type = {
            let mut pk = Vec::new();
            put_uint(&mut pk, 1, 2);
            put_bytes(&mut pk, 2, &k.verifying_key().to_bytes());
            let mut key_msg = Vec::new();
            put_uint(&mut key_msg, 1, 2);
            put_message(&mut key_msg, 3, &pk);
            let mut e = Vec::new();
            put_message(&mut e, 1, &key_msg);
            e
        };
        let sign_wrap = |event: &[u8]| {
            let mut s = Vec::new();
            put_bytes(&mut s, 1, &k.sign(event).to_bytes());
            put_bytes(&mut s, 2, event);
            s
        };
        assert_eq!(
            verify_media_post(&sign_wrap(&bad_key_type), &content),
            Err(PostError::UnsupportedKeyType(2))
        );
        let bad_digest = {
            let mut cd = Vec::new();
            put_uint(&mut cd, 1, 2);
            put_bytes(&mut cd, 2, &digest);
            let mut e = good.clone();
            put_message(&mut e, 6, &cd);
            e
        };
        // The later field 6 replaces the earlier one when parsed.
        assert_eq!(
            verify_media_post(&sign_wrap(&bad_digest), &content),
            Err(PostError::UnsupportedDigest(2))
        );
    }

    #[test]
    fn a_post_in_another_collection_is_refused() {
        let m = magnet(7);
        let k = key(1);
        let content = encode_content(&spec(&m, 1, b""));
        let digest: [u8; 32] = Sha256::digest(&content).into();
        let mut key_msg = Vec::new();
        put_uint(&mut key_msg, 1, 5);
        put_message(
            &mut key_msg,
            3,
            &encode_public_key(&k.verifying_key().to_bytes()),
        );
        let mut cd = Vec::new();
        put_uint(&mut cd, 1, 1);
        put_bytes(&mut cd, 2, &digest);
        let mut ev = Vec::new();
        put_message(&mut ev, 1, &key_msg);
        put_message(&mut ev, 6, &cd);
        let mut signed = Vec::new();
        put_bytes(&mut signed, 1, &k.sign(&ev).to_bytes());
        put_bytes(&mut signed, 2, &ev);
        assert_eq!(
            verify_media_post(&signed, &content),
            Err(PostError::WrongCollection(5))
        );
    }

    #[test]
    fn content_with_no_magnet_or_no_post_is_refused() {
        let k = key(1);
        let wrap = |content: Vec<u8>| {
            let digest: [u8; 32] = Sha256::digest(&content).into();
            let m = magnet(7);
            let ev = encode_event(&spec(&m, 1, b""), &k.verifying_key().to_bytes(), &digest);
            let mut s = Vec::new();
            put_bytes(&mut s, 1, &k.sign(&ev).to_bytes());
            put_bytes(&mut s, 2, &ev);
            (s, content)
        };
        // A post with a plain web link.
        let mut link = Vec::new();
        put_bytes(&mut link, 4, b"https://example.com/");
        let mut post = Vec::new();
        put_bytes(&mut post, 1, b"hello");
        put_message(&mut post, 5, &link);
        let mut c = Vec::new();
        put_message(&mut c, 2, &post);
        let (s, c) = wrap(c);
        assert_eq!(verify_media_post(&s, &c), Err(PostError::NoMagnet));
        // Content that holds some other body (field 3, a delete) and no post.
        let mut c = Vec::new();
        put_message(&mut c, 3, &[0x0a, 0x00]);
        let (s, c) = wrap(c);
        assert_eq!(verify_media_post(&s, &c), Err(PostError::NotAPost));
    }

    #[test]
    fn an_oversize_message_is_refused_before_parsing() {
        let big = vec![0u8; MAX_MESSAGE + 1];
        assert_eq!(verify_media_post(&big, b""), Err(PostError::TooLarge));
        assert_eq!(verify_media_post(b"", &big), Err(PostError::TooLarge));
    }

    #[test]
    fn the_policy_wants_a_trusted_signer_the_right_hash_and_a_rising_sequence() {
        let (k, other) = (key(1), key(2));
        let m = magnet(7);
        let post = |key: &SigningKey, seq| {
            let p = sign_media_post(key, &spec(&m, seq, b""));
            verify_media_post(&p.signed_event, &p.content).unwrap()
        };
        let mut policy = PostPolicy::new(vec![k.verifying_key().to_bytes()]);
        assert_eq!(
            policy.accept(&post(&other, 1), None),
            Err(PostError::UntrustedSigner)
        );
        assert_eq!(
            policy.accept(&post(&k, 1), Some(&[9; 20])),
            Err(PostError::WrongContent)
        );
        // Neither refusal consumed sequence 1.
        assert_eq!(policy.accept(&post(&k, 1), Some(&[7; 20])), Ok(()));
        assert_eq!(
            policy.accept(&post(&k, 1), None),
            Err(PostError::Replay { last_accepted: 1 })
        );
        assert_eq!(policy.accept(&post(&k, 2), None), Ok(()));
        policy.remember(k.verifying_key().to_bytes(), 10);
        assert_eq!(
            policy.accept(&post(&k, 10), None),
            Err(PostError::Replay { last_accepted: 10 })
        );
    }

    #[test]
    fn random_bytes_never_panic_the_parser() {
        let mut x: u32 = 0x1234_5678;
        for len in 0..200usize {
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            let _ = verify_media_post(&data, &data);
            let _ = parse_content(&data);
        }
    }
}
