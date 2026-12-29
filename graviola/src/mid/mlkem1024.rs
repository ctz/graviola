// Written for Graviola by Joe Birr-Pixton, 2026.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

//! ML-KEM-1024 as standardised by FIPS-203.

use super::mlkem::{Coeffs, N, Normal, Q, Q_HALF};

mod sample_ntt;

/// `Compress_5(x) = round((2^5 / q) * x) mod 2^5`, for x in [0, Q)
///
/// Division-free so no variable-time division instruction is emitted
/// (cf. KyberSlash); the constant is exact over the whole input range.
fn compress_5(x: i16) -> u8 {
    debug_assert!((0..Q).contains(&x));
    let c = x as u64;
    let c = c << 5;
    let c = c + Q_HALF as u64;
    let c = c * 80635;
    let c = c >> 28;
    let c = c & 0x1f;
    c as u8
}

/// `Decompress_5(y) = round((q / 2^5) * y)`, for y in [0, 2^5)
fn decompress_5(y: u16) -> i16 {
    debug_assert!(y < 32);
    let d = y as u32;
    let d = d * (Q as u32);
    let d = d + 16;
    let d = d >> 5;
    d as i16
}

/// `Compress_11(x) = round((2^11 / q) * x) mod 2^11`, for x in [0, Q)
fn compress_11(x: i16) -> u16 {
    debug_assert!((0..Q).contains(&x));
    let c = x as u64;
    let c = c << 11;
    let c = c + Q_HALF as u64;
    let c = c * 5160669;
    let c = c >> 34;
    let c = c & 0x7ff;
    c as u16
}

/// `Decompress_11(y) = round((q / 2^11) * y)`, for y in [0, 2^11)
fn decompress_11(y: u16) -> i16 {
    debug_assert!(y < 2048);
    let d = y as u32;
    let d = d * (Q as u32);
    let d = d + 1024;
    let d = d >> 11;
    d as i16
}

impl Coeffs<{ K * N }, Normal> {
    /// This is `ByteEncode_11(Compress_11(u))`
    ///
    /// Each group of eight coefficients becomes eleven bytes,
    /// little-endian bit order per `BitsToBytes`.
    fn compress_into_bytes_du_11(&self, c_1: &mut [u8; 1408]) {
        let (octets, _) = self.0.as_chunks::<8>();
        let (out_chunks, _) = c_1.as_chunks_mut::<11>();

        for (octet, out) in octets.iter().zip(out_chunks.iter_mut()) {
            let t = octet.map(compress_11);

            out[0] = t[0] as u8;
            out[1] = ((t[0] >> 8) | (t[1] << 3)) as u8;
            out[2] = ((t[1] >> 5) | (t[2] << 6)) as u8;
            out[3] = (t[2] >> 2) as u8;
            out[4] = ((t[2] >> 10) | (t[3] << 1)) as u8;
            out[5] = ((t[3] >> 7) | (t[4] << 4)) as u8;
            out[6] = ((t[4] >> 4) | (t[5] << 7)) as u8;
            out[7] = (t[5] >> 1) as u8;
            out[8] = ((t[5] >> 9) | (t[6] << 2)) as u8;
            out[9] = ((t[6] >> 6) | (t[7] << 5)) as u8;
            out[10] = (t[7] >> 3) as u8;
        }
    }

    /// This is `Decompress_11(ByteDecode_11(c_1))`
    ///
    /// The inverse of [`Self::compress_into_bytes_du_11`]: each group of
    /// eleven bytes yields eight eleven-bit values, little-endian bit order.
    fn decompress_from_bytes_du_11(c_1: &[u8; 1408]) -> Self {
        let mut r = Self::zero();

        let (in_chunks, _) = c_1.as_chunks::<11>();
        let (octets, _) = r.0.as_chunks_mut::<8>();

        for (inp, octet) in in_chunks.iter().zip(octets.iter_mut()) {
            let inp = inp.map(u16::from);

            let t = [
                inp[0] | ((inp[1] & 0x7) << 8),
                (inp[1] >> 3) | ((inp[2] & 0x3f) << 5),
                (inp[2] >> 6) | (inp[3] << 2) | ((inp[4] & 0x1) << 10),
                (inp[4] >> 1) | ((inp[5] & 0xf) << 7),
                (inp[5] >> 4) | ((inp[6] & 0x7f) << 4),
                (inp[6] >> 7) | (inp[7] << 1) | ((inp[8] & 0x3) << 9),
                (inp[8] >> 2) | ((inp[9] & 0x1f) << 6),
                (inp[9] >> 5) | (inp[10] << 3),
            ];

            *octet = t.map(decompress_11);
        }

        r
    }
}

impl Coeffs<N, Normal> {
    /// This is `ByteEncode_5(Compress_5(v))`
    ///
    /// Each group of eight coefficients becomes five bytes,
    /// little-endian bit order per `BitsToBytes`.
    fn compress_into_bytes_dv_5(&self, c_2: &mut [u8; 160]) {
        let (octets, _) = self.0.as_chunks::<8>();
        let (out_chunks, _) = c_2.as_chunks_mut::<5>();

        for (octet, out) in octets.iter().zip(out_chunks.iter_mut()) {
            let t = octet.map(compress_5);

            out[0] = t[0] | (t[1] << 5);
            out[1] = (t[1] >> 3) | (t[2] << 2) | (t[3] << 7);
            out[2] = (t[3] >> 1) | (t[4] << 4);
            out[3] = (t[4] >> 4) | (t[5] << 1) | (t[6] << 6);
            out[4] = (t[6] >> 2) | (t[7] << 3);
        }
    }

    /// This is `Decompress_5(ByteDecode_5(c_2))`
    ///
    /// The inverse of [`Self::compress_into_bytes_dv_5`]: each group of
    /// five bytes yields eight five-bit values, little-endian bit order.
    fn decompress_from_bytes_dv_5(c_2: &[u8; 160]) -> Self {
        let mut r = Self::zero();

        let (in_chunks, _) = c_2.as_chunks::<5>();
        let (octets, _) = r.0.as_chunks_mut::<8>();

        for (inp, octet) in in_chunks.iter().zip(octets.iter_mut()) {
            let inp = inp.map(u16::from);

            let t = [
                inp[0] & 0x1f,
                (inp[0] >> 5) | ((inp[1] & 0x3) << 3),
                (inp[1] >> 2) & 0x1f,
                (inp[1] >> 7) | ((inp[2] & 0xf) << 1),
                (inp[2] >> 4) | ((inp[3] & 0x1) << 4),
                (inp[3] >> 1) & 0x1f,
                (inp[3] >> 6) | ((inp[4] & 0x7) << 2),
                inp[4] >> 3,
            ];

            *octet = t.map(decompress_5);
        }

        r
    }
}

const K: usize = 4;
const DU: usize = 11;
const DV: usize = 5;

#[cfg(test)]
mod tests {
    use super::*;

    /// `Compress_d(x) = round((2^d / q) * x) mod 2^d`, in exact integer arithmetic.
    fn compress_reference(x: i16, d: u32) -> u16 {
        let (x, q) = (x as u32, Q as u32);
        (((x << (d + 1)) + q) / (2 * q) % (1 << d)) as u16
    }

    /// `Decompress_d(y) = round((q / 2^d) * y)`, in exact integer arithmetic.
    fn decompress_reference(y: u16, d: u32) -> i16 {
        let (y, q) = (y as u32, Q as u32);
        ((2 * q * y + (1 << d)) / (1 << (d + 1))) as i16
    }

    /// `ByteEncode_d(values)`: each value contributes `d` bits, least significant first.
    fn byte_encode_reference<const B: usize>(values: &[u16], d: usize) -> [u8; B] {
        assert_eq!(values.len() * d, B * 8);
        let mut bytes = [0u8; B];
        for (i, value) in values.iter().enumerate() {
            for bit in 0..d {
                let position = i * d + bit;
                bytes[position / 8] |= ((value >> bit & 1) as u8) << (position % 8);
            }
        }
        bytes
    }

    #[test]
    fn compress_5_exhaustive() {
        for x in 0..Q {
            assert_eq!(compress_5(x) as u16, compress_reference(x, 5), "x = {x}");
        }
    }

    #[test]
    fn compress_11_exhaustive() {
        for x in 0..Q {
            assert_eq!(compress_11(x), compress_reference(x, 11), "x = {x}");
        }
    }

    #[test]
    fn decompress_5_exhaustive() {
        for y in 0..1 << 5 {
            assert_eq!(decompress_5(y), decompress_reference(y, 5), "y = {y}");
        }
    }

    #[test]
    fn decompress_11_exhaustive() {
        for y in 0..1 << 11 {
            assert_eq!(decompress_11(y), decompress_reference(y, 11), "y = {y}");
        }
    }

    #[test]
    fn du_11_bytes_round_trip() {
        // Every eleven-bit value appears at every position.
        for offset in 0..1 << 11 {
            let values: [u16; K * N] = core::array::from_fn(|i| ((i + offset) % (1 << 11)) as u16);
            let bytes = byte_encode_reference::<{ 32 * DU * K }>(&values, DU);

            let coeffs = Coeffs::decompress_from_bytes_du_11(&bytes);
            for (coeff, value) in coeffs.0.iter().zip(values) {
                assert_eq!(*coeff, decompress_reference(value, 11));
            }

            let mut round_trip = [0u8; 32 * DU * K];
            coeffs.compress_into_bytes_du_11(&mut round_trip);
            assert_eq!(round_trip, bytes, "offset = {offset}");
        }
    }

    #[test]
    fn dv_5_bytes_round_trip() {
        // Every five-bit value appears at every position.
        for offset in 0..1 << 5 {
            let values: [u16; N] = core::array::from_fn(|i| ((i + offset) % (1 << 5)) as u16);
            let bytes = byte_encode_reference::<{ 32 * DV }>(&values, DV);

            let coeffs = Coeffs::decompress_from_bytes_dv_5(&bytes);
            for (coeff, value) in coeffs.0.iter().zip(values) {
                assert_eq!(*coeff, decompress_reference(value, 5));
            }

            let mut round_trip = [0u8; 32 * DV];
            coeffs.compress_into_bytes_dv_5(&mut round_trip);
            assert_eq!(round_trip, bytes, "offset = {offset}");
        }
    }
}
