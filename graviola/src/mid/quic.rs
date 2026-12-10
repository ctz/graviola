// Written for Graviola by Joe Birr-Pixton, 2025.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

//! QUIC-specific cryptography.
//!
//! This module deliberately exposes only the header protection operation
//! defined by QUIC, rather than general-purpose AES block encryption or
//! ChaCha20 keystream generation.
//!
//! See [RFC9001](https://datatracker.ietf.org/doc/html/rfc9001#section-5.4).

use crate::Error;
use crate::low::chacha20::ChaCha20;
use crate::low::{AesKey, Entry, zeroise};

/// QUIC header protection using AES-128 or AES-256.
///
/// See [RFC9001 section 5.4.3](https://datatracker.ietf.org/doc/html/rfc9001#section-5.4.3).
pub struct AesHeaderProtection(AesKey);

impl AesHeaderProtection {
    /// Create a new `AesHeaderProtection` from a 128-bit or 256-bit key.
    ///
    /// Returns [`Error::WrongLength`] if `key` is not 16 or 32 bytes long.
    /// AES-192 is not supported.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        let _entry = Entry::new_secret();

        if !matches!(key.len(), 16 | 32) {
            return Err(Error::WrongLength);
        }

        Ok(Self(AesKey::new(key)))
    }

    /// Generate the five-byte QUIC header protection mask for `sample`.
    ///
    /// `sample` is the 16-byte header protection sample defined by
    /// [RFC9001 section 5.4.2](https://datatracker.ietf.org/doc/html/rfc9001#section-5.4.2):
    /// it starts four bytes after the start of the packet number field.
    pub fn new_mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        let _entry = Entry::new_secret();

        let mut block = *sample;
        self.0.encrypt_block(&mut block);

        let mut mask = [0u8; 5];
        mask.copy_from_slice(&block[..5]);
        mask
    }

    /// Apply header protection to `first` and `packet_number`.
    ///
    /// `sample` is the header protection sample; see [`Self::new_mask`].
    ///
    /// `first` is the first byte of the QUIC packet header. The number of
    /// bytes modified depends on whether this is a long or short header.
    ///
    /// `packet_number` is the packet number field. The number of bytes
    /// modified is taken from the bottom two bits of the (unprotected)
    /// first byte.
    pub fn encrypt_in_place(
        &self,
        sample: &[u8; 16],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        cipher_in_place::<true>(&self.new_mask(sample), first, packet_number)
    }

    /// Remove header protection from `first` and `packet_number`.
    ///
    /// `sample` is the header protection sample; see [`Self::new_mask`].
    ///
    /// `first` is the first byte of the QUIC packet header. The number of
    /// bytes modified depends on whether this is a long or short header.
    ///
    /// `packet_number` is the packet number field. The number of bytes
    /// modified is taken from the bottom two bits of the first byte, after
    /// unmasking.
    pub fn decrypt_in_place(
        &self,
        sample: &[u8; 16],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        cipher_in_place::<false>(&self.new_mask(sample), first, packet_number)
    }
}

/// QUIC header protection using ChaCha20.
///
/// See [RFC9001 section 5.4.4](https://datatracker.ietf.org/doc/html/rfc9001#section-5.4.4).
pub struct ChaCha20HeaderProtection([u8; 32]);

impl ChaCha20HeaderProtection {
    /// Create a new `ChaCha20HeaderProtection` from a 256-bit key.
    ///
    /// Returns [`Error::WrongLength`] if `key` is not 32 bytes long.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        let _entry = Entry::new_secret();

        let key = key.try_into().map_err(|_| Error::WrongLength)?;
        Ok(Self(key))
    }

    /// Generate the five-byte QUIC header protection mask for `sample`.
    ///
    /// `sample` is the 16-byte header protection sample defined by
    /// [RFC9001 section 5.4.2](https://datatracker.ietf.org/doc/html/rfc9001#section-5.4.2):
    /// it starts four bytes after the start of the packet number field.
    pub fn new_mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        let _entry = Entry::new_secret();

        // ChaCha20 uses the first four bytes of its 16-byte input as a
        // little-endian block counter and the remainder as the nonce, which
        // is exactly the construction RFC9001 section 5.4.4 requires here.
        let mut mask = [0u8; 5];
        ChaCha20::new(&self.0, sample).cipher(&mut mask);
        mask
    }

    /// Apply header protection to `first` and `packet_number`.
    ///
    /// `sample` is the header protection sample; see [`Self::new_mask`].
    ///
    /// `first` is the first byte of the QUIC packet header. The number of
    /// bytes modified depends on whether this is a long or short header.
    ///
    /// `packet_number` is the packet number field. The number of bytes
    /// modified is taken from the bottom two bits of the (unprotected)
    /// first byte.
    pub fn encrypt_in_place(
        &self,
        sample: &[u8; 16],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        cipher_in_place::<true>(&self.new_mask(sample), first, packet_number)
    }

    /// Remove header protection from `first` and `packet_number`.
    ///
    /// `sample` is the header protection sample; see [`Self::new_mask`].
    ///
    /// `first` is the first byte of the QUIC packet header. The number of
    /// bytes modified depends on whether this is a long or short header.
    ///
    /// `packet_number` is the packet number field. The number of bytes
    /// modified is taken from the bottom two bits of the first byte, after
    /// unmasking.
    pub fn decrypt_in_place(
        &self,
        sample: &[u8; 16],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        cipher_in_place::<false>(&self.new_mask(sample), first, packet_number)
    }
}

impl Drop for ChaCha20HeaderProtection {
    fn drop(&mut self) {
        zeroise(&mut self.0);
    }
}

/// Apply a header protection mask, as described in RFC9001 section 5.4.1.
///
/// Returns [`Error::InvalidPacketNumber`] without modifying `first` or
/// `packet_number` if the packet number field is shorter than the length
/// encoded in the header.
fn cipher_in_place<const ENCRYPT: bool>(
    mask: &[u8; 5],
    first: &mut u8,
    packet_number: &mut [u8],
) -> Result<(), Error> {
    const LONG_HEADER_FORM: u8 = 0x80;

    // Long headers mask the low four bits of the first byte; short headers
    // mask the low five.
    let first_mask = match *first & LONG_HEADER_FORM == LONG_HEADER_FORM {
        true => 0x0f,
        false => 0x1f,
    };

    // When encrypting, the packet number length is encoded in the plaintext
    // first byte. When decrypting, it must be read after unmasking.
    let pn_len = if ENCRYPT {
        (*first & 0x03) as usize + 1
    } else {
        ((*first ^ (mask[0] & first_mask)) & 0x03) as usize + 1
    };

    if packet_number.len() < pn_len {
        return Err(Error::InvalidPacketNumber);
    }

    *first ^= mask[0] & first_mask;

    for (pn, m) in packet_number.iter_mut().zip(&mask[1..]).take(pn_len) {
        *pn ^= *m;
    }

    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    // Known-answer tests from RFC9001 appendix A, plus the AES-256
    // known-answer test from FIPS-197 (RFC9001 has no AES-256 header
    // protection example, since Initial keys are always AES-128).

    #[test]
    fn aes128_mask_client_initial() {
        let k = AesHeaderProtection::new(
            b"\x9f\x50\x44\x9e\x04\xa0\xe8\x10\x28\x3a\x1e\x99\x33\xad\xed\xd2",
        )
        .unwrap();

        let sample = [
            0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8, 0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23,
            0xdc, 0x9b,
        ];

        assert_eq!(k.new_mask(&sample), [0x43, 0x7b, 0x9a, 0xec, 0x36]);
    }

    #[test]
    fn aes128_mask_server_initial() {
        let k = AesHeaderProtection::new(
            b"\xc2\x06\xb8\xd9\xb9\xf0\xf3\x76\x44\x43\x0b\x49\x0e\xea\xa3\x14",
        )
        .unwrap();

        let sample = [
            0x2c, 0xd0, 0x99, 0x1c, 0xd2, 0x5b, 0x0a, 0xac, 0x40, 0x6a, 0x58, 0x16, 0xb6, 0x39,
            0x41, 0x00,
        ];

        assert_eq!(k.new_mask(&sample), [0x2e, 0xc0, 0xd8, 0x35, 0x6a]);
    }

    #[test]
    fn aes256_mask_fips197() {
        // FIPS-197 appendix C.3.
        let k = AesHeaderProtection::new(&[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ])
        .unwrap();

        let sample = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];

        // AES-256(sample) = 8ea2b7ca516745bfeafc49904b496089
        assert_eq!(k.new_mask(&sample), [0x8e, 0xa2, 0xb7, 0xca, 0x51]);
    }

    #[test]
    fn chacha20_mask_short_header() {
        let k = ChaCha20HeaderProtection::new(
            b"\x25\xa2\x82\xb9\xe8\x2f\x06\xf2\x1f\x48\x89\x17\xa4\xfc\x8f\x1b\
              \x73\x57\x36\x85\x60\x85\x97\xd0\xef\xcb\x07\x6b\x0a\xb7\xa7\xa4",
        )
        .unwrap();

        let sample = [
            0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80, 0x57, 0x5d, 0x79, 0x99, 0xc2, 0x5a,
            0x5b, 0xfb,
        ];

        assert_eq!(k.new_mask(&sample), [0xae, 0xfe, 0xfe, 0x7d, 0x03]);
    }

    #[test]
    fn aes_client_initial_in_place() {
        let k = AesHeaderProtection::new(
            b"\x9f\x50\x44\x9e\x04\xa0\xe8\x10\x28\x3a\x1e\x99\x33\xad\xed\xd2",
        )
        .unwrap();

        let mut packet_0 = 0xc3;
        let mut packet_number = [0x00, 0x00, 0x00, 0x02];
        let sample = [
            0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8, 0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23,
            0xdc, 0x9b,
        ];

        k.encrypt_in_place(&sample, &mut packet_0, &mut packet_number)
            .unwrap();
        assert_eq!(packet_0, 0xc0);
        assert_eq!(packet_number, [0x7b, 0x9a, 0xec, 0x34]);

        k.decrypt_in_place(&sample, &mut packet_0, &mut packet_number)
            .unwrap();
        assert_eq!(packet_0, 0xc3);
        assert_eq!(packet_number, [0x00, 0x00, 0x00, 0x02]);
    }

    #[test]
    fn aes_server_initial_in_place() {
        let k = AesHeaderProtection::new(
            b"\xc2\x06\xb8\xd9\xb9\xf0\xf3\x76\x44\x43\x0b\x49\x0e\xea\xa3\x14",
        )
        .unwrap();

        let mut packet_0 = 0xc1;
        let mut packet_number = [0x00, 0x01];
        let sample = [
            0x2c, 0xd0, 0x99, 0x1c, 0xd2, 0x5b, 0x0a, 0xac, 0x40, 0x6a, 0x58, 0x16, 0xb6, 0x39,
            0x41, 0x00,
        ];

        k.encrypt_in_place(&sample, &mut packet_0, &mut packet_number)
            .unwrap();
        assert_eq!(packet_0, 0xcf);
        assert_eq!(packet_number, [0xc0, 0xd9]);

        k.decrypt_in_place(&sample, &mut packet_0, &mut packet_number)
            .unwrap();
        assert_eq!(packet_0, 0xc1);
        assert_eq!(packet_number, [0x00, 0x01]);
    }

    #[test]
    fn chacha20_short_header_in_place() {
        let k = ChaCha20HeaderProtection::new(
            b"\x25\xa2\x82\xb9\xe8\x2f\x06\xf2\x1f\x48\x89\x17\xa4\xfc\x8f\x1b\
              \x73\x57\x36\x85\x60\x85\x97\xd0\xef\xcb\x07\x6b\x0a\xb7\xa7\xa4",
        )
        .unwrap();

        let mut packet_0 = 0x42;
        let mut packet_number = [0x00, 0xbf, 0xf4];
        let sample = [
            0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80, 0x57, 0x5d, 0x79, 0x99, 0xc2, 0x5a,
            0x5b, 0xfb,
        ];

        k.encrypt_in_place(&sample, &mut packet_0, &mut packet_number)
            .unwrap();
        assert_eq!(packet_0, 0x4c);
        assert_eq!(packet_number, [0xfe, 0x41, 0x89]);

        k.decrypt_in_place(&sample, &mut packet_0, &mut packet_number)
            .unwrap();
        assert_eq!(packet_0, 0x42);
        assert_eq!(packet_number, [0x00, 0xbf, 0xf4]);
    }

    #[test]
    fn rejects_truncated_packet_number() {
        let k = ChaCha20HeaderProtection::new(&[0x42; 32]).unwrap();
        let sample = [0x77; 16];

        // Encrypt: the header declares a four-byte packet number, but the
        // caller only supplied one byte.
        let mut first = 0x7b;
        let mut packet_number = [0x11];
        assert_eq!(
            k.encrypt_in_place(&sample, &mut first, &mut packet_number),
            Err(Error::InvalidPacketNumber)
        );
        assert_eq!(first, 0x7b, "the first byte must stay untouched on error");
        assert_eq!(packet_number, [0x11], "the packet number must stay untouched");

        // Decrypt: unmasking reveals a four-byte packet number, same short slice.
        let mask = k.new_mask(&sample);
        let plain_first = 0x43;
        let masked_first = plain_first ^ (mask[0] & 0x1f);
        let mut first = masked_first;
        assert_eq!(
            k.decrypt_in_place(&sample, &mut first, &mut packet_number),
            Err(Error::InvalidPacketNumber)
        );
        assert_eq!(first, masked_first, "the first byte must stay untouched on error");
        assert_eq!(packet_number, [0x11], "the packet number must stay untouched");
    }

    #[test]
    fn rejects_bad_key_lengths() {
        assert_eq!(AesHeaderProtection::new(&[]).err(), Some(Error::WrongLength));
        assert_eq!(
            AesHeaderProtection::new(&[0u8; 15]).err(),
            Some(Error::WrongLength)
        );
        assert_eq!(
            AesHeaderProtection::new(&[0u8; 24]).err(),
            Some(Error::WrongLength)
        );
        assert_eq!(
            AesHeaderProtection::new(&[0u8; 33]).err(),
            Some(Error::WrongLength)
        );

        assert_eq!(
            ChaCha20HeaderProtection::new(&[0u8; 16]).err(),
            Some(Error::WrongLength)
        );
        assert_eq!(
            ChaCha20HeaderProtection::new(&[0u8; 33]).err(),
            Some(Error::WrongLength)
        );
    }
}
