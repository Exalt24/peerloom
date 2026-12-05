//! Signed manifests: a publisher's Ed25519 signature over an info hash.
//!
//! A swarm built on this only starts a download when the manifest names an
//! info hash it was asked for, was signed by a publisher it trusts, and carries
//! a sequence number higher than any it accepted before from that publisher.
//! The signed message is domain separated, so a signature made for another
//! purpose with the same key never verifies here.

use crate::bencode::{self, Value};
use ed25519_dalek::{Signature, Signer};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use std::collections::HashMap;
use std::fmt;

pub const DOMAIN: &[u8] = b"peerloom-manifest-v1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub publisher: [u8; 32],
    pub info_hash: [u8; 20],
    pub seq: u64,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    Malformed,
    UntrustedPublisher,
    WrongContent,
    BadSignature,
    Replay { last_accepted: u64 },
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignError::Malformed => write!(f, "manifest is malformed"),
            SignError::UntrustedPublisher => write!(f, "publisher key is not trusted"),
            SignError::WrongContent => write!(f, "manifest names a different info hash"),
            SignError::BadSignature => write!(f, "signature does not verify"),
            SignError::Replay { last_accepted } => {
                write!(f, "sequence not above last accepted {last_accepted}")
            }
        }
    }
}

impl std::error::Error for SignError {}

fn message(publisher: &[u8; 32], info_hash: &[u8; 20], seq: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 32 + 20 + 8);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(publisher);
    m.extend_from_slice(info_hash);
    m.extend_from_slice(&seq.to_be_bytes());
    m
}

pub fn signing_key_from_seed(seed: [u8; 32]) -> SigningKey {
    SigningKey::from_bytes(&seed)
}

impl Manifest {
    pub fn sign(key: &SigningKey, info_hash: [u8; 20], seq: u64) -> Manifest {
        let publisher = key.verifying_key().to_bytes();
        let sig = key.sign(&message(&publisher, &info_hash, seq));
        Manifest {
            publisher,
            info_hash,
            seq,
            signature: sig.to_bytes(),
        }
    }

    /// Check the signature alone, with no trust or replay policy.
    pub fn verify_signature(&self) -> Result<(), SignError> {
        let vk = VerifyingKey::from_bytes(&self.publisher).map_err(|_| SignError::BadSignature)?;
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&message(&self.publisher, &self.info_hash, self.seq), &sig)
            .map_err(|_| SignError::BadSignature)
    }

    pub fn encode(&self) -> Vec<u8> {
        bencode::encode(&Value::dict(vec![
            ("info_hash", Value::bytes(self.info_hash)),
            ("publisher", Value::bytes(self.publisher)),
            ("seq", Value::Int(self.seq as i64)),
            ("sig", Value::bytes(self.signature)),
        ]))
    }

    pub fn decode(data: &[u8]) -> Result<Manifest, SignError> {
        let v = bencode::decode(data).map_err(|_| SignError::Malformed)?;
        let field = |k: &str| {
            v.get(k)
                .and_then(Value::as_bytes)
                .ok_or(SignError::Malformed)
        };
        let seq = v
            .get("seq")
            .and_then(Value::as_int)
            .ok_or(SignError::Malformed)?;
        if seq < 0 {
            return Err(SignError::Malformed);
        }
        Ok(Manifest {
            info_hash: field("info_hash")?
                .try_into()
                .map_err(|_| SignError::Malformed)?,
            publisher: field("publisher")?
                .try_into()
                .map_err(|_| SignError::Malformed)?,
            seq: seq as u64,
            signature: field("sig")?.try_into().map_err(|_| SignError::Malformed)?,
        })
    }
}

/// Which publishers a swarm trusts, and the highest sequence it accepted from each.
#[derive(Debug, Default)]
pub struct TrustPolicy {
    trusted: Vec<[u8; 32]>,
    last_seq: HashMap<[u8; 32], u64>,
}

impl TrustPolicy {
    pub fn new(trusted: Vec<[u8; 32]>) -> Self {
        TrustPolicy {
            trusted,
            last_seq: HashMap::new(),
        }
    }

    /// Highest accepted sequence per publisher, for saving between runs.
    pub fn seen(&self) -> Vec<([u8; 32], u64)> {
        let mut v: Vec<_> = self.last_seq.iter().map(|(k, s)| (*k, *s)).collect();
        v.sort();
        v
    }

    /// Restore a saved sequence number.
    pub fn remember(&mut self, publisher: [u8; 32], seq: u64) {
        let e = self.last_seq.entry(publisher).or_insert(0);
        *e = (*e).max(seq);
    }

    /// Accept a manifest for `expected` or say why not. State changes only on success.
    pub fn accept(&mut self, m: &Manifest, expected: &[u8; 20]) -> Result<(), SignError> {
        if !self.trusted.contains(&m.publisher) {
            return Err(SignError::UntrustedPublisher);
        }
        if &m.info_hash != expected {
            return Err(SignError::WrongContent);
        }
        m.verify_signature()?;
        if let Some(&last) = self.last_seq.get(&m.publisher) {
            if m.seq <= last {
                return Err(SignError::Replay {
                    last_accepted: last,
                });
            }
        }
        self.last_seq.insert(m.publisher, m.seq);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> SigningKey {
        signing_key_from_seed([n; 32])
    }

    const IH: [u8; 20] = [7; 20];

    #[test]
    fn a_trusted_signature_over_the_right_hash_is_accepted() {
        let k = key(1);
        let mut policy = TrustPolicy::new(vec![k.verifying_key().to_bytes()]);
        let m = Manifest::sign(&k, IH, 1);
        assert_eq!(policy.accept(&m, &IH), Ok(()));
    }

    #[test]
    fn tampering_with_any_signed_field_fails() {
        let k = key(1);
        let pk = k.verifying_key().to_bytes();
        let good = Manifest::sign(&k, IH, 5);

        let mut t = good.clone();
        t.info_hash[0] ^= 1;
        assert_eq!(t.verify_signature(), Err(SignError::BadSignature));
        // and a policy asked about that tampered hash rejects the signature
        assert_eq!(
            TrustPolicy::new(vec![pk]).accept(&t, &t.info_hash),
            Err(SignError::BadSignature)
        );

        let mut t = good.clone();
        t.seq += 1;
        assert_eq!(t.verify_signature(), Err(SignError::BadSignature));

        let mut t = good.clone();
        t.signature[10] ^= 0x40;
        assert_eq!(t.verify_signature(), Err(SignError::BadSignature));

        let mut t = good;
        t.publisher = key(2).verifying_key().to_bytes();
        assert_eq!(t.verify_signature(), Err(SignError::BadSignature));
    }

    #[test]
    fn a_valid_signature_from_an_untrusted_key_is_refused() {
        let trusted = key(1);
        let mallory = key(9);
        let mut policy = TrustPolicy::new(vec![trusted.verifying_key().to_bytes()]);
        let m = Manifest::sign(&mallory, IH, 1);
        assert_eq!(m.verify_signature(), Ok(()));
        assert_eq!(policy.accept(&m, &IH), Err(SignError::UntrustedPublisher));
    }

    #[test]
    fn a_signature_for_another_info_hash_is_wrong_content() {
        let k = key(1);
        let mut policy = TrustPolicy::new(vec![k.verifying_key().to_bytes()]);
        let m = Manifest::sign(&k, [8; 20], 1);
        assert_eq!(policy.accept(&m, &IH), Err(SignError::WrongContent));
    }

    #[test]
    fn replay_and_rollback_are_refused_but_newer_is_accepted() {
        let k = key(1);
        let mut policy = TrustPolicy::new(vec![k.verifying_key().to_bytes()]);
        assert_eq!(policy.accept(&Manifest::sign(&k, IH, 5), &IH), Ok(()));
        assert_eq!(
            policy.accept(&Manifest::sign(&k, IH, 5), &IH),
            Err(SignError::Replay { last_accepted: 5 })
        );
        assert_eq!(
            policy.accept(&Manifest::sign(&k, IH, 4), &IH),
            Err(SignError::Replay { last_accepted: 5 })
        );
        assert_eq!(policy.accept(&Manifest::sign(&k, IH, 6), &IH), Ok(()));
    }

    #[test]
    fn a_failed_attempt_does_not_advance_the_sequence() {
        let k = key(1);
        let mut policy = TrustPolicy::new(vec![k.verifying_key().to_bytes()]);
        let mut bad = Manifest::sign(&k, IH, 100);
        bad.signature[0] ^= 1;
        assert!(policy.accept(&bad, &IH).is_err());
        assert_eq!(policy.accept(&Manifest::sign(&k, IH, 1), &IH), Ok(()));
    }

    #[test]
    fn a_saved_sequence_blocks_a_replay_in_a_later_run() {
        let k = key(1);
        let pk = k.verifying_key().to_bytes();
        let mut first = TrustPolicy::new(vec![pk]);
        first.accept(&Manifest::sign(&k, IH, 3), &IH).unwrap();
        let saved = first.seen();
        assert_eq!(saved, vec![(pk, 3)]);
        let mut second = TrustPolicy::new(vec![pk]);
        for (p, s) in saved {
            second.remember(p, s);
        }
        assert_eq!(
            second.accept(&Manifest::sign(&k, IH, 3), &IH),
            Err(SignError::Replay { last_accepted: 3 })
        );
        assert_eq!(second.accept(&Manifest::sign(&k, IH, 4), &IH), Ok(()));
    }

    #[test]
    fn a_signature_made_without_the_domain_prefix_does_not_verify() {
        let k = key(1);
        let pk = k.verifying_key().to_bytes();
        let mut raw = Vec::new();
        raw.extend_from_slice(&pk);
        raw.extend_from_slice(&IH);
        raw.extend_from_slice(&1u64.to_be_bytes());
        let m = Manifest {
            publisher: pk,
            info_hash: IH,
            seq: 1,
            signature: k.sign(&raw).to_bytes(),
        };
        assert_eq!(m.verify_signature(), Err(SignError::BadSignature));
    }

    #[test]
    fn encode_decode_roundtrip_and_malformed_input() {
        let m = Manifest::sign(&key(3), IH, 42);
        assert_eq!(Manifest::decode(&m.encode()), Ok(m.clone()));
        assert_eq!(Manifest::decode(b"de"), Err(SignError::Malformed));
        assert_eq!(Manifest::decode(b"garbage"), Err(SignError::Malformed));
        let short = bencode::encode(&Value::dict(vec![
            ("info_hash", Value::bytes([1u8; 19])),
            ("publisher", Value::bytes(m.publisher)),
            ("seq", Value::Int(1)),
            ("sig", Value::bytes(m.signature)),
        ]));
        assert_eq!(Manifest::decode(&short), Err(SignError::Malformed));
        let neg = bencode::encode(&Value::dict(vec![
            ("info_hash", Value::bytes(IH)),
            ("publisher", Value::bytes(m.publisher)),
            ("seq", Value::Int(-1)),
            ("sig", Value::bytes(m.signature)),
        ]));
        assert_eq!(Manifest::decode(&neg), Err(SignError::Malformed));
    }
}
