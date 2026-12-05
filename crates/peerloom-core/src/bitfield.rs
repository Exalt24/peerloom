//! Piece bitmap in BEP 3 wire order: the first byte holds pieces 0 to 7, high
//! bit first, and spare bits at the end are zero.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bitfield {
    bits: Vec<u8>,
    len: usize,
}

impl Bitfield {
    pub fn new(len: usize) -> Self {
        Bitfield {
            bits: vec![0; len.div_ceil(8)],
            len,
        }
    }

    pub fn full(len: usize) -> Self {
        let mut b = Bitfield::new(len);
        for i in 0..len {
            b.set(i);
        }
        b
    }

    /// Parse a wire bitfield. Wrong byte count or any spare bit set is refused.
    pub fn from_wire(bytes: &[u8], len: usize) -> Option<Self> {
        if bytes.len() != len.div_ceil(8) {
            return None;
        }
        let spare = bytes.len() * 8 - len;
        if spare > 0 {
            let last = *bytes.last()?;
            if last & ((1u8 << spare) - 1) != 0 {
                return None;
            }
        }
        Some(Bitfield {
            bits: bytes.to_vec(),
            len,
        })
    }

    pub fn to_wire(&self) -> Vec<u8> {
        self.bits.clone()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, i: usize) -> bool {
        i < self.len && self.bits[i / 8] & (0x80 >> (i % 8)) != 0
    }

    pub fn set(&mut self, i: usize) {
        if i < self.len {
            self.bits[i / 8] |= 0x80 >> (i % 8);
        }
    }

    pub fn clear(&mut self, i: usize) {
        if i < self.len {
            self.bits[i / 8] &= !(0x80 >> (i % 8));
        }
    }

    pub fn count(&self) -> usize {
        (0..self.len).filter(|&i| self.get(i)).count()
    }

    pub fn is_complete(&self) -> bool {
        self.count() == self.len
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_order_is_high_bit_first() {
        let mut b = Bitfield::new(10);
        b.set(0);
        b.set(9);
        assert_eq!(b.to_wire(), vec![0b1000_0000, 0b0100_0000]);
        assert!(b.get(0) && b.get(9) && !b.get(1));
        assert_eq!(b.count(), 2);
    }

    #[test]
    fn from_wire_refuses_spare_bits_and_wrong_length() {
        assert!(Bitfield::from_wire(&[0xff, 0xc0], 10).is_some());
        assert!(Bitfield::from_wire(&[0xff, 0xc1], 10).is_none());
        assert!(Bitfield::from_wire(&[0xff], 10).is_none());
        assert!(Bitfield::from_wire(&[0xff, 0xc0, 0], 10).is_none());
        assert!(Bitfield::from_wire(&[], 0).is_some());
    }

    #[test]
    fn out_of_range_is_ignored() {
        let mut b = Bitfield::new(3);
        b.set(7);
        assert_eq!(b.count(), 0);
        assert!(!b.get(7));
        assert!(Bitfield::full(3).is_complete());
    }
}
