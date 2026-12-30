// Written for Graviola by Joe Birr-Pixton, 2026.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

//! Parts of ML-KEM that are shared between parameter sets.
//!
//! This is the polynomial arithmetic, encoding and sampling which does not
//! depend on the module rank `k`, nor on the ciphertext compression widths
//! `du` and `dv`.
//!
//! Everything that does depend on those lives with its parameter set:
//! see [`mlkem768`](super::mlkem768).

use core::fmt;
use core::marker::PhantomData;

use crate::low::{self, ct_select_i16};

pub(super) mod sample_ntt;

/// A K-PKE message.
#[doc(hidden)]
pub struct Message(pub [u8; 32]);

impl Drop for Message {
    fn drop(&mut self) {
        low::zeroise(&mut self.0);
    }
}

/// K-PKE randomness input.
pub(super) struct KpkeRandomness(pub(super) [u8; 32]);

/// An ML-KEM shared secret.
pub struct SharedSecret(pub(super) [u8; 32]);

impl AsRef<[u8; 32]> for SharedSecret {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SharedSecret").finish_non_exhaustive()
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        low::zeroise(&mut self.0);
    }
}

/// Tracks what the values in a `Coeffs` mean.
pub(super) trait Domain: Clone {}

/// Coefficients in normal domain.
#[derive(Clone)]
pub(super) struct Normal;
impl Domain for Normal {}

/// Coefficients in NTT domain.
#[derive(Clone)]
pub(super) struct Ntt;
impl Domain for Ntt {}

/// Multiplication cache values.
#[derive(Clone)]
pub(super) struct MulCache;
impl Domain for MulCache {}

#[derive(Clone, Debug)]
#[repr(align(32))]
pub(super) struct Coeffs<const C: usize, D: Domain>(
    pub(super) [i16; C],
    pub(super) PhantomData<D>,
);

impl<const C: usize, D: Domain> Coeffs<C, D> {
    pub(super) const fn zero() -> Self {
        Self([0; C], PhantomData)
    }

    /// Reduce coefficients into [0, Q)
    pub(super) fn reduce_in_place(&mut self) {
        const { assert!(C.is_multiple_of(N)) };

        for k in self.0.as_chunks_mut().0 {
            low::mlkem_reduce(k);
        }
    }
}

impl<const C: usize> Coeffs<C, Ntt> {
    pub(super) fn reorder(&mut self) {
        const { assert!(C.is_multiple_of(N)) };

        for ch in self.0.as_chunks_mut().0 {
            low::mlkem_unpack(ch);
        }
    }

    /// Transpose a `K` by `K` matrix of polynomials.
    pub(super) fn transpose<const K: usize>(mut self) -> Self {
        const { assert!(C == K * K * N) };

        let (chunks, _) = self.0.as_chunks_mut::<N>();

        for i in 0..K {
            for j in (i + 1)..K {
                chunks.swap(i * K + j, j * K + i);
            }
        }

        self
    }

    /// This is `ByteDecode_12(bytes)`, for each polynomial.
    pub(super) fn from_bytes<const B: usize>(bytes: &[u8; B]) -> Self {
        const { assert!(C.is_multiple_of(N) && B * 2 == C * 3) };

        let mut r = Self::zero();

        let (r_chunks, _) = r.0.as_chunks_mut();
        let (b_chunks, _) = bytes.as_chunks();

        for (rr, bb) in r_chunks.iter_mut().zip(b_chunks.iter()) {
            low::mlkem_frombytes(rr, bb);
            low::mlkem_reduce(rr);
        }

        r
    }

    /// This is `ByteEncode_12(self)`, for each polynomial.
    pub(super) fn to_bytes<const B: usize>(&self) -> [u8; B] {
        const { assert!(C.is_multiple_of(N) && B * 2 == C * 3) };

        let mut r = [0u8; B];

        let (c_chunks, _) = self.0.as_chunks();
        let (r_chunks, _) = r.as_chunks_mut();

        for (rr, cc) in r_chunks.iter_mut().zip(c_chunks.iter()) {
            low::mlkem_tobytes(rr, cc);
        }

        r
    }

    pub(super) fn mul_cache<const M: usize>(&self) -> Coeffs<M, MulCache> {
        const { assert!(C.is_multiple_of(N) && M * 2 == C) };

        let mut r = Coeffs::zero();

        let (m, _) = self.0.as_chunks();
        let (rr, _) = r.0.as_chunks_mut();

        for (rr, m) in rr.iter_mut().zip(m.iter()) {
            low::mlkem_mulcache_compute(rr, m);
        }

        r
    }

    pub(super) fn inverse_ntt(mut self) -> Coeffs<C, Normal> {
        const { assert!(C.is_multiple_of(N)) };

        for ch in self.0.as_chunks_mut().0 {
            low::mlkem_intt(ch);
        }
        Coeffs(self.0, PhantomData)
    }
}

/// `Compress_1(x)` for eight coefficients in `[0, Q)`
fn compress_1_x8(coeffs: &[i16; 8]) -> u8 {
    let mut r = 0;

    for (i, x) in coeffs.iter().enumerate() {
        debug_assert!((0..Q).contains(x));
        let x = (*x as u64) << 1;
        let x = x + Q_HALF as u64;
        let x = x * 80635;
        let x = x >> 28;
        r |= ((x & 1) as u8) << i;
    }

    r
}

impl Coeffs<N, Normal> {
    /// This is `Decompress_1(ByteDecode_1(m))`
    ///
    /// `ByteDecode_1` is just `BytesToBits`.
    /// `Decompress_1` maps set bits to Q/2.
    pub(super) fn from_message_bits(m: Message) -> Self {
        let mut r = Self::zero();

        for (i, byte) in m.0.iter().enumerate() {
            for bit in 0..8 {
                r.0[i * 8 + bit] = ct_select_i16(byte >> bit & 1, Q_HALF, 0);
            }
        }

        r
    }

    /// This is `ByteEncode_1(Compress_1(m))`
    pub(super) fn to_message_bits(&self) -> Message {
        let mut r = Message([0; 32]);

        for (i, r) in r.0.iter_mut().enumerate() {
            *r = compress_1_x8(&self.0[i * 8..(i + 1) * 8].try_into().unwrap());
        }

        r
    }
}

impl<const C: usize> Coeffs<C, Normal> {
    /// NTT of each polynomial
    pub(super) fn ntt(mut self) -> Coeffs<C, Ntt> {
        const { assert!(C.is_multiple_of(N)) };

        for ch in self.0.as_chunks_mut().0 {
            low::mlkem_ntt(ch);
        }
        Coeffs(self.0, PhantomData)
    }

    /// Simple addition
    pub(super) fn add(mut self, term: &Self) -> Self {
        for (ss, tt) in self.0.iter_mut().zip(term.0.iter()) {
            *ss += *tt;
        }
        self.reduce_in_place();
        self
    }

    /// Simple subtraction
    pub(super) fn sub(mut self, term: &Self) -> Self {
        for (ss, tt) in self.0.iter_mut().zip(term.0.iter()) {
            *ss -= *tt;
        }
        self.reduce_in_place();
        self
    }
}

pub(super) fn sample_cbd2(buf: &[u8; 128], out: &mut [i16; 256]) {
    let (buf_chunks, _) = buf.as_chunks::<4>();
    let (out_chunks, _) = out.as_chunks_mut::<8>();
    for (in_bytes, out_coeffs) in buf_chunks.iter().zip(out_chunks.iter_mut()) {
        let t = u32::from_le_bytes(*in_bytes);
        let d = (t & 0x5555_5555) + ((t >> 1) & 0x5555_5555);

        for (j, coeff) in out_coeffs.iter_mut().enumerate() {
            let a = ((d >> (4 * j)) & 0x3) as i16;
            let b = ((d >> (4 * j + 2)) & 0x3) as i16;
            *coeff = a - b;
        }
    }
}

pub(super) const Q: i16 = 3329;
pub(super) const Q_HALF: i16 = (Q + 1) / 2;
pub(super) const N: usize = 256;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_secret_debug() {
        assert_eq!(format!("{:?}", SharedSecret([0u8; 32])), "SharedSecret(..)");
    }

    #[test]
    fn compress_1_x8_exhaustive() {
        for x in 0..Q {
            // `Compress_1(x) = round((2 / q) * x) mod 2`, in exact integer arithmetic.
            let expected = ((4 * x as u32 + Q as u32) / (2 * Q as u32) % 2) as u8;

            // `Compress_1(0)` is zero, so this isolates each position in turn.
            for i in 0..8 {
                let mut coeffs = [0; 8];
                coeffs[i] = x;
                assert_eq!(compress_1_x8(&coeffs), expected << i, "x = {x}, i = {i}");
            }

            assert_eq!(compress_1_x8(&[x; 8]), expected * 0xff, "x = {x}");
        }
    }
}
