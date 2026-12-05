//! Strict bencode (BEP 3).
//!
//! The decoder accepts only the canonical encoding: no leading zeros, no `-0`,
//! dictionary keys strictly ascending as raw bytes, no trailing bytes. That is
//! what lets an info hash be computed from a re-encoded dictionary without
//! changing it, and it is what BEP 3 asks clients to enforce.

use std::collections::BTreeMap;
use std::fmt;

/// Deepest list or dictionary nesting the decoder will follow.
pub const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Dict(BTreeMap<Vec<u8>, Value>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Eof,
    BadInteger,
    BadLength,
    BadByte(u8),
    KeyOrder,
    TooDeep,
    Trailing(usize),
    KeyNotString,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Eof => write!(f, "input ended inside a value"),
            Error::BadInteger => write!(f, "malformed integer"),
            Error::BadLength => write!(f, "malformed string length"),
            Error::BadByte(b) => write!(f, "unexpected byte 0x{b:02x}"),
            Error::KeyOrder => write!(f, "dictionary keys not strictly ascending"),
            Error::TooDeep => write!(f, "nesting deeper than {MAX_DEPTH}"),
            Error::Trailing(n) => write!(f, "{n} bytes after the value"),
            Error::KeyNotString => write!(f, "dictionary key is not a string"),
        }
    }
}

impl std::error::Error for Error {}

impl Value {
    pub fn bytes(b: impl Into<Vec<u8>>) -> Value {
        Value::Bytes(b.into())
    }

    pub fn dict(pairs: Vec<(&str, Value)>) -> Value {
        Value::Dict(
            pairs
                .into_iter()
                .map(|(k, v)| (k.as_bytes().to_vec(), v))
                .collect(),
        )
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        self.as_bytes().and_then(|b| std::str::from_utf8(b).ok())
    }

    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(l) => Some(l),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&BTreeMap<Vec<u8>, Value>> {
        match self {
            Value::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_dict().and_then(|d| d.get(key.as_bytes()))
    }
}

/// Encode a value. Dictionaries come out sorted because `BTreeMap` is.
pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(v, &mut out);
    out
}

pub fn encode_into(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Int(i) => {
            out.push(b'i');
            out.extend_from_slice(i.to_string().as_bytes());
            out.push(b'e');
        }
        Value::Bytes(b) => {
            out.extend_from_slice(b.len().to_string().as_bytes());
            out.push(b':');
            out.extend_from_slice(b);
        }
        Value::List(l) => {
            out.push(b'l');
            for x in l {
                encode_into(x, out);
            }
            out.push(b'e');
        }
        Value::Dict(d) => {
            out.push(b'd');
            for (k, x) in d {
                out.extend_from_slice(k.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(k);
                encode_into(x, out);
            }
            out.push(b'e');
        }
    }
}

/// Decode exactly one value that fills the whole input.
pub fn decode(data: &[u8]) -> Result<Value, Error> {
    let (v, used) = decode_prefix(data)?;
    if used != data.len() {
        return Err(Error::Trailing(data.len() - used));
    }
    Ok(v)
}

/// Decode one value from the front of `data` and report how many bytes it used.
/// Needed by BEP 9, where a bencoded header is followed by raw metadata bytes.
pub fn decode_prefix(data: &[u8]) -> Result<(Value, usize), Error> {
    let mut p = Parser { data, pos: 0 };
    let v = p.value(0)?;
    Ok((v, p.pos))
}

/// Byte range of the value stored under `key` in the top-level dictionary of
/// `data`, validated strictly on the way. Used to hash the info dictionary as
/// it appears in the file.
pub fn top_level_span(data: &[u8], key: &[u8]) -> Result<Option<(usize, usize)>, Error> {
    let mut p = Parser { data, pos: 0 };
    if p.peek()? != b'd' {
        return Err(Error::BadByte(p.peek()?));
    }
    p.pos += 1;
    let mut prev: Option<Vec<u8>> = None;
    let mut found = None;
    while p.peek()? != b'e' {
        let k = p.string()?;
        if let Some(pk) = &prev {
            if pk.as_slice() >= k.as_slice() {
                return Err(Error::KeyOrder);
            }
        }
        let start = p.pos;
        p.value(1)?;
        if k == key {
            found = Some((start, p.pos));
        }
        prev = Some(k);
    }
    p.pos += 1;
    if p.pos != data.len() {
        return Err(Error::Trailing(data.len() - p.pos));
    }
    Ok(found)
}

struct Parser<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Result<u8, Error> {
        self.data.get(self.pos).copied().ok_or(Error::Eof)
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        match self.peek()? {
            b'i' => {
                self.pos += 1;
                self.int().map(Value::Int)
            }
            b'l' => {
                self.pos += 1;
                let mut items = Vec::new();
                while self.peek()? != b'e' {
                    items.push(self.value(depth + 1)?);
                }
                self.pos += 1;
                Ok(Value::List(items))
            }
            b'd' => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                let mut prev: Option<Vec<u8>> = None;
                while self.peek()? != b'e' {
                    if !self.peek()?.is_ascii_digit() {
                        return Err(Error::KeyNotString);
                    }
                    let k = self.string()?;
                    if let Some(pk) = &prev {
                        if pk.as_slice() >= k.as_slice() {
                            return Err(Error::KeyOrder);
                        }
                    }
                    let v = self.value(depth + 1)?;
                    prev = Some(k.clone());
                    map.insert(k, v);
                }
                self.pos += 1;
                Ok(Value::Dict(map))
            }
            b'0'..=b'9' => self.string().map(Value::Bytes),
            other => Err(Error::BadByte(other)),
        }
    }

    fn int(&mut self) -> Result<i64, Error> {
        let start = self.pos;
        while self.peek()? != b'e' {
            self.pos += 1;
        }
        let digits = &self.data[start..self.pos];
        self.pos += 1;
        parse_canonical_int(digits)
    }

    fn string(&mut self) -> Result<Vec<u8>, Error> {
        let start = self.pos;
        while self.peek()?.is_ascii_digit() {
            self.pos += 1;
        }
        let digits = &self.data[start..self.pos];
        if digits.is_empty() || (digits.len() > 1 && digits[0] == b'0') {
            return Err(Error::BadLength);
        }
        if self.peek()? != b':' {
            return Err(Error::BadLength);
        }
        self.pos += 1;
        let len: usize = std::str::from_utf8(digits)
            .map_err(|_| Error::BadLength)?
            .parse()
            .map_err(|_| Error::BadLength)?;
        let end = self.pos.checked_add(len).ok_or(Error::BadLength)?;
        if end > self.data.len() {
            return Err(Error::Eof);
        }
        let s = self.data[self.pos..end].to_vec();
        self.pos = end;
        Ok(s)
    }
}

fn parse_canonical_int(digits: &[u8]) -> Result<i64, Error> {
    let body = digits.strip_prefix(b"-").unwrap_or(digits);
    if body.is_empty() || !body.iter().all(u8::is_ascii_digit) {
        return Err(Error::BadInteger);
    }
    if body.len() > 1 && body[0] == b'0' {
        return Err(Error::BadInteger);
    }
    if digits.first() == Some(&b'-') && body == b"0" {
        return Err(Error::BadInteger);
    }
    std::str::from_utf8(digits)
        .map_err(|_| Error::BadInteger)?
        .parse()
        .map_err(|_| Error::BadInteger)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha8Rng;

    #[test]
    fn spec_examples_decode_and_reencode() {
        for (text, check) in [
            (&b"4:spam"[..], Value::bytes("spam")),
            (b"i3e", Value::Int(3)),
            (b"i-3e", Value::Int(-3)),
            (b"i0e", Value::Int(0)),
            (
                b"l4:spam4:eggse",
                Value::List(vec![Value::bytes("spam"), Value::bytes("eggs")]),
            ),
            (
                b"d3:cow3:moo4:spam4:eggse",
                Value::dict(vec![
                    ("cow", Value::bytes("moo")),
                    ("spam", Value::bytes("eggs")),
                ]),
            ),
            (
                b"d4:spaml1:a1:bee",
                Value::dict(vec![(
                    "spam",
                    Value::List(vec![Value::bytes("a"), Value::bytes("b")]),
                )]),
            ),
        ] {
            let v = decode(text).unwrap();
            assert_eq!(v, check);
            assert_eq!(encode(&v), text);
        }
    }

    #[test]
    fn rejects_non_canonical_integers() {
        for bad in [
            &b"i-0e"[..],
            b"i03e",
            b"i-03e",
            b"ie",
            b"i-e",
            b"i1x2e",
            b"i 1e",
        ] {
            assert!(decode(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn rejects_integer_that_does_not_fit() {
        assert_eq!(
            decode(b"i99999999999999999999e").unwrap_err(),
            Error::BadInteger
        );
    }

    #[test]
    fn rejects_bad_string_lengths() {
        assert!(decode(b"04:spam").is_err());
        assert!(decode(b"5:spam").is_err());
        assert!(decode(b":spam").is_err());
        assert!(decode(b"4spam").is_err());
        assert!(decode(b"99999999999999999999999:x").is_err());
    }

    #[test]
    fn rejects_unsorted_and_duplicate_keys() {
        assert_eq!(decode(b"d1:b1:x1:a1:ye").unwrap_err(), Error::KeyOrder);
        assert_eq!(decode(b"d1:a1:x1:a1:ye").unwrap_err(), Error::KeyOrder);
    }

    #[test]
    fn rejects_integer_dictionary_key() {
        assert_eq!(decode(b"di1e1:xe").unwrap_err(), Error::KeyNotString);
    }

    #[test]
    fn rejects_trailing_bytes_and_truncation() {
        assert_eq!(decode(b"i1ex").unwrap_err(), Error::Trailing(1));
        assert_eq!(decode(b"l4:spam").unwrap_err(), Error::Eof);
        assert_eq!(decode(b"").unwrap_err(), Error::Eof);
    }

    #[test]
    fn depth_limit_stops_a_stack_bomb() {
        let mut deep = vec![b'l'; MAX_DEPTH + 5];
        deep.extend(vec![b'e'; MAX_DEPTH + 5]);
        assert_eq!(decode(&deep).unwrap_err(), Error::TooDeep);
        let mut ok = vec![b'l'; MAX_DEPTH];
        ok.extend(vec![b'e'; MAX_DEPTH]);
        assert!(decode(&ok).is_ok());
    }

    #[test]
    fn decode_prefix_reports_consumed_bytes() {
        let (v, used) = decode_prefix(b"d3:fooi1eeRAWBYTES").unwrap();
        assert_eq!(used, 10);
        assert_eq!(v.get("foo"), Some(&Value::Int(1)));
    }

    #[test]
    fn top_level_span_finds_the_raw_value() {
        let data = b"d4:infod1:ai1ee4:zzzzi5ee";
        let (s, e) = top_level_span(data, b"info").unwrap().unwrap();
        assert_eq!(&data[s..e], b"d1:ai1ee");
        assert_eq!(top_level_span(data, b"nope").unwrap(), None);
        assert!(top_level_span(b"d1:b1:x1:a1:ye", b"a").is_err());
    }

    fn random_value(rng: &mut ChaCha8Rng, depth: usize) -> Value {
        let pick = if depth >= 4 {
            rng.gen_range(0..2)
        } else {
            rng.gen_range(0..4)
        };
        match pick {
            0 => Value::Int(rng.gen_range(-1_000_000_000_000i64..1_000_000_000_000)),
            1 => {
                let n = rng.gen_range(0..40);
                Value::Bytes((0..n).map(|_| rng.gen()).collect())
            }
            2 => Value::List(
                (0..rng.gen_range(0..5))
                    .map(|_| random_value(rng, depth + 1))
                    .collect(),
            ),
            _ => Value::Dict(
                (0..rng.gen_range(0..5))
                    .map(|_| {
                        let k: Vec<u8> = (0..rng.gen_range(0..6)).map(|_| rng.gen()).collect();
                        (k, random_value(rng, depth + 1))
                    })
                    .collect(),
            ),
        }
    }

    #[test]
    fn seeded_roundtrip_property() {
        let mut rng = ChaCha8Rng::seed_from_u64(0xB3C0DE);
        for _ in 0..2000 {
            let v = random_value(&mut rng, 0);
            let bytes = encode(&v);
            assert_eq!(decode(&bytes).unwrap(), v);
        }
    }

    #[test]
    fn seeded_mutation_property_accepted_input_is_canonical() {
        // Whatever the decoder accepts must re-encode to the identical bytes,
        // and no input may make it panic.
        let mut rng = ChaCha8Rng::seed_from_u64(0xFA11);
        let mut accepted = 0u32;
        for _ in 0..4000 {
            let v = random_value(&mut rng, 0);
            let mut bytes = encode(&v);
            for _ in 0..rng.gen_range(0..4) {
                if bytes.is_empty() {
                    break;
                }
                let i = rng.gen_range(0..bytes.len());
                match rng.gen_range(0..3) {
                    0 => bytes[i] = rng.gen(),
                    1 => bytes.insert(i, rng.gen()),
                    _ => {
                        bytes.remove(i);
                    }
                }
            }
            if let Ok(v2) = decode(&bytes) {
                accepted += 1;
                assert_eq!(encode(&v2), bytes);
            }
        }
        assert!(accepted > 100, "mutations should sometimes stay valid");
    }
}
