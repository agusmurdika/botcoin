use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fmt;
use std::ops::{Add, BitAnd, Not, Shl, Shr, Sub};

/// Double SHA-256 hash (`SHA256(SHA256(bytes))`), matching Bitcoin Core's PoW and Merkle primitive.
pub fn sha256d(bytes: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(bytes);
    let second = Sha256::digest(first);
    second.into()
}

/// Convenience hex-encoded SHA-256d helper.
pub fn hex_hash(bytes: &[u8]) -> String {
    hex::encode(sha256d(bytes))
}

/// 32-byte digest represented in big-endian display order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn sha256d(bytes: &[u8]) -> Self {
        Self(sha256d(bytes))
    }

    pub fn from_hex(s: &str) -> Result<Self, hex::FromHexError> {
        let bytes = hex::decode(s)?;
        if bytes.len() != 32 {
            return Err(hex::FromHexError::InvalidStringLength);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 32]
    }

    pub fn to_u256(&self) -> U256 {
        U256::from_be_bytes(self.0)
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash256({})", self.to_hex())
    }
}

impl Serialize for Hash256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Hash256 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Unsigned 256-bit integer stored as 4 little-endian `u64` limbs (`limbs[0]` is least significant).
/// Used for exact PoW target comparison, compact `nBits` encoding, difficulty retargeting,
/// and cumulative chainwork calculation.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    pub fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let w3 = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
        let w2 = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        let w1 = u64::from_be_bytes(bytes[16..24].try_into().unwrap());
        let w0 = u64::from_be_bytes(bytes[24..32].try_into().unwrap());
        Self([w0, w1, w2, w3])
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    pub fn from_hex(s: &str) -> Result<Self, hex::FromHexError> {
        let h = Hash256::from_hex(s)?;
        Ok(Self::from_be_bytes(h.0))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.to_be_bytes())
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn bits(&self) -> u32 {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return (i as u32) * 64 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    pub fn bit(&self, idx: usize) -> bool {
        if idx >= 256 {
            return false;
        }
        ((self.0[idx / 64] >> (idx % 64)) & 1) == 1
    }

    pub fn set_bit(&mut self, idx: usize) {
        if idx < 256 {
            self.0[idx / 64] |= 1u64 << (idx % 64);
        }
    }

    pub fn low_u64(&self) -> u64 {
        self.0[0]
    }

    /// Convert to an approximate `f64` for RPC difficulty / network hashrate reporting.
    pub fn to_f64_lossy(&self) -> f64 {
        let mut val = 0.0f64;
        for i in (0..4).rev() {
            val = val * 18_446_744_073_709_551_616.0 + (self.0[i] as f64);
        }
        val
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = (self.0[i] as u128) + (rhs.0[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        if carry != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    pub fn saturating_add(self, rhs: Self) -> Self {
        self.checked_add(rhs).unwrap_or(Self::MAX)
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let lhs = self.0[i] as u128;
            let sub = (rhs.0[i] as u128) + borrow;
            if lhs >= sub {
                out[i] = (lhs - sub) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + lhs - sub) as u64;
                borrow = 1;
            }
        }
        if borrow != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    /// Exact `(self * mul) / div` using 320-bit intermediate arithmetic to avoid overflow
    /// during difficulty retarget calculations. Saturates at `U256::MAX` if quotient > 256 bits.
    pub fn mul_div_u64(self, mul: u64, div: u64) -> Self {
        assert!(div != 0, "division by zero");
        let mut prod = [0u64; 5];
        let mut carry = 0u128;
        for i in 0..4 {
            let p = (self.0[i] as u128) * (mul as u128) + carry;
            prod[i] = p as u64;
            carry = p >> 64;
        }
        prod[4] = carry as u64;

        let mut quot = [0u64; 5];
        let mut rem = 0u128;
        let d = div as u128;
        for i in (0..5).rev() {
            let cur = (rem << 64) | (prod[i] as u128);
            quot[i] = (cur / d) as u64;
            rem = cur % d;
        }
        if quot[4] != 0 {
            Self::MAX
        } else {
            Self([quot[0], quot[1], quot[2], quot[3]])
        }
    }

    /// Exact unsigned 256-bit division (`self / rhs`). Panics if `rhs == 0`.
    pub fn div_exact(self, rhs: Self) -> Self {
        assert!(!rhs.is_zero(), "U256 division by zero");
        if self < rhs {
            return Self::ZERO;
        }
        if rhs == Self::ONE {
            return self;
        }
        let mut q = Self::ZERO;
        let mut rem = Self::ZERO;
        for i in (0..256).rev() {
            rem = rem << 1;
            if self.bit(i) {
                rem.0[0] |= 1;
            }
            if rem >= rhs {
                rem = rem - rhs;
                q.set_bit(i);
            }
        }
        q
    }

    /// Decode Bitcoin-style compact target representation (`nBits`).
    /// Returns `(target, negative, overflow)` matching `arith_uint256::SetCompact` in Bitcoin Core.
    pub fn from_compact(compact: u32) -> (Self, bool, bool) {
        let size = (compact >> 24) as usize;
        let mut word = compact & 0x007f_ffff;
        let target = if size <= 3 {
            word >>= 8 * (3 - size);
            Self::from_u64(word as u64)
        } else {
            Self::from_u64(word as u64) << (8 * (size - 3))
        };
        let negative = word != 0 && (compact & 0x0080_0000) != 0;
        let overflow = word != 0
            && ((size > 34) || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
        (target, negative, overflow)
    }

    /// Encode target to Bitcoin-style compact `nBits`, matching `arith_uint256::GetCompact`.
    pub fn to_compact(&self) -> u32 {
        let mut size = self.bits().div_ceil(8);
        let mut compact: u32 = if size <= 3 {
            (self.low_u64() << (8 * (3 - size))) as u32
        } else {
            let shifted = *self >> (8 * (size - 3));
            shifted.low_u64() as u32
        };
        // Avoid setting the sign bit (0x0080_0000).
        if (compact & 0x0080_0000) != 0 {
            compact >>= 8;
            size += 1;
        }
        debug_assert_eq!(compact & !0x007f_ffff, 0);
        debug_assert!(size < 256);
        compact | (size << 24)
    }

    /// Compute expected work for a compact target `bits`:
    /// `2^256 / (target + 1) == (~target / (target + 1)) + 1` (exact Bitcoin Core `GetBitsProof`).
    pub fn block_work(bits: u32) -> Self {
        let (target, negative, overflow) = Self::from_compact(bits);
        if negative || overflow || target.is_zero() {
            return Self::ZERO;
        }
        let denom = match target.checked_add(Self::ONE) {
            Some(v) => v,
            None => return Self::ONE,
        };
        (!target).div_exact(denom).saturating_add(Self::ONE)
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Add for U256 {
    type Output = Self;
    fn add(self, rhs: Self) -> Self::Output {
        self.checked_add(rhs).expect("U256 addition overflow")
    }
}

impl Sub for U256 {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self::Output {
        self.checked_sub(rhs).expect("U256 subtraction underflow")
    }
}

impl Not for U256 {
    type Output = Self;
    fn not(self) -> Self::Output {
        Self([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }
}

impl BitAnd for U256 {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self::Output {
        Self([
            self.0[0] & rhs.0[0],
            self.0[1] & rhs.0[1],
            self.0[2] & rhs.0[2],
            self.0[3] & rhs.0[3],
        ])
    }
}

impl Shl<usize> for U256 {
    type Output = Self;
    fn shl(self, rhs: usize) -> Self::Output {
        if rhs >= 256 {
            return Self::ZERO;
        }
        let word_shift = rhs / 64;
        let bit_shift = rhs % 64;
        let mut out = [0u64; 4];
        for i in word_shift..4 {
            out[i] = self.0[i - word_shift] << bit_shift;
            if bit_shift > 0 && i > word_shift {
                out[i] |= self.0[i - word_shift - 1] >> (64 - bit_shift);
            }
        }
        Self(out)
    }
}

impl Shr<u32> for U256 {
    type Output = Self;
    fn shr(self, rhs: u32) -> Self::Output {
        let rhs = rhs as usize;
        if rhs >= 256 {
            return Self::ZERO;
        }
        let word_shift = rhs / 64;
        let bit_shift = rhs % 64;
        let mut out = [0u64; 4];
        for i in 0..(4 - word_shift) {
            out[i] = self.0[i + word_shift] >> bit_shift;
            if bit_shift > 0 && i + word_shift + 1 < 4 {
                out[i] |= self.0[i + word_shift + 1] << (64 - bit_shift);
            }
        }
        Self(out)
    }
}

impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "U256(0x{})", self.to_hex())
    }
}

impl Serialize for U256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for U256 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}
