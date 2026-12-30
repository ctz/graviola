// Written for Graviola by Joe Birr-Pixton, 2026.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

//! ML-KEM-1024 as standardised by FIPS-203.
//!
//! ```
//! # fn main() -> Result<(), graviola::Error> {
//! use graviola::key_agreement::mlkem1024::{DecapKey, EncapKey};
//!
//! // The recipient generates a key pair, and sends the encoded
//! // encapsulation key to the sender.
//! let decap_key = DecapKey::generate()?;
//! let encap_key_bytes = decap_key.encapsulation_key().as_bytes();
//!
//! // The sender decodes the encapsulation key, encapsulates a fresh
//! // shared secret, and sends the ciphertext back to the recipient.
//! let encap_key = EncapKey::from_bytes(&encap_key_bytes)?;
//! let (sender_secret, ciphertext) = encap_key.encaps()?;
//!
//! // The recipient decapsulates the ciphertext, recovering the same
//! // shared secret.
//! let recipient_secret = decap_key.decaps(&ciphertext);
//!
//! assert_eq!(sender_secret.as_ref(), recipient_secret.as_ref());
//! # Ok(())
//! # }
//! ```

use core::marker::PhantomData;

use super::mlkem::{Coeffs, KpkeRandomness, N, Normal, Ntt, Q, Q_HALF, sample_cbd2};
pub use super::mlkem::{Message, SharedSecret};
use crate::{Error, low};
use crate::{
    low::{ct_copy, ct_equal},
    mid::{
        rng::{RandomSource, SystemRandom},
        sha3,
    },
};

mod sample_ntt;

/// An ML-KEM-1024 decapsulation key.
pub struct DecapKey {
    ek_pke: EncapKey,
    transpose_a_hat: Coeffs<{ K * K * N }, Ntt>,
    dk_pke: [u8; K * 384],
    h_ek: [u8; 32],
    z: [u8; 32],
}

impl DecapKey {
    /// Generate a random [`DecapKey`] (which contains the corresponding [`EncapKey`]).
    ///
    /// This fails only if random material generation fails.
    pub fn generate() -> Result<Self, Error> {
        let _entry = low::Entry::new_secret();
        let mut seed = [0u8; 64];
        SystemRandom.fill(&mut seed)?;
        Ok(Self::keygen_internal(&seed))
    }

    /// Decapsulate ciphertext `c`, yielding a [`SharedSecret`].
    pub fn decaps(self, c: &Ciphertext) -> SharedSecret {
        let _entry = low::Entry::new_secret();
        self.decaps_internal(c)
    }

    /// Return the corresponding [`EncapKey`].
    pub fn encapsulation_key(&self) -> EncapKey {
        let _entry = low::Entry::new_public();
        self.ek_pke.clone()
    }

    /// Encode the key as bytes.
    ///
    /// This is used for testing.
    #[doc(hidden)]
    pub fn as_bytes(&self) -> [u8; K * 768 + 96] {
        let _entry = low::Entry::new_secret();
        let mut out = [0u8; K * 768 + 96];
        out[..K * 384].copy_from_slice(&self.dk_pke);
        out[K * 384..K * 768].copy_from_slice(&self.ek_pke.t_hat);
        out[K * 768..K * 768 + 32].copy_from_slice(&self.ek_pke.rho);
        out[K * 768 + 32..K * 768 + 64].copy_from_slice(&self.h_ek);
        out[K * 768 + 64..].copy_from_slice(&self.z);
        out
    }

    #[doc(hidden)]
    pub fn keygen_internal(seed: &[u8; 64]) -> Self {
        // Preliminaries: split seed into d and z.
        let (d, z) = seed.split_at(32);
        let d = d.try_into().unwrap();
        let z = z.try_into().unwrap();

        // 1. (ekPKE, dkPKE) <- K-PKE.KeyGen(d)
        // 2. ek <- ekPKE
        let (ek_pke, transpose_a_hat, dk_pke) = Self::kpke_keygen(&d);

        // 3. dk <- (dkPKE || ek || H(ek) || z)
        // 4. return (ek, dk)
        let mut h = sha3::Sha3_256Context::new();
        h.update(&ek_pke.t_hat);
        h.update(&ek_pke.rho);
        let h_ek = h.finish();

        Self {
            dk_pke,
            ek_pke,
            transpose_a_hat,
            h_ek,
            z,
        }
    }

    #[doc(hidden)]
    pub fn decaps_internal(&self, c: &Ciphertext) -> SharedSecret {
        // Steps 1. - 4. are not relevant for us.
        // 5. m' <- K-PKE.Decrypt(dkPKE, c)
        let m_prime = self.kpke_decrypt(c);

        // 6. (K', r') <- G(m' || h)
        let mut g = sha3::Sha3_512Context::new();
        g.update(&m_prime.0);
        g.update(&self.h_ek);
        let kr_prime = g.finish();
        let (k_prime, r_prime) = kr_prime.split_at(32);
        let r_prime = KpkeRandomness(r_prime.try_into().unwrap());

        // 7. K‾ <- J(z || c)
        let mut k_bar = SharedSecret([0u8; 32]);
        sha3::Shake256::new(&[&self.z, &c.0]).read(&mut k_bar.0);

        // 8. c' <- K-PKE.Encrypt(ekPKE, m', r')
        let c_prime = self
            .ek_pke
            .kpke_encrypt(&self.transpose_a_hat, m_prime, r_prime);

        // 9. - 11. if c != c' then K' <- K‾
        // 12. return K'
        let mut k_prime = k_prime.try_into().unwrap();
        ct_copy(ct_equal(&c.0, &c_prime.0), &mut k_prime, &k_bar.0);
        SharedSecret(k_prime)
    }

    /// This is Algorithm 13: K-PKE.KeyGen(d) -> (ek_PKE, dk_PKE)
    ///
    /// Additionally returns transpose(A^), for use in re-encryption during decapsulation.
    fn kpke_keygen(d: &[u8; 32]) -> (EncapKey, Coeffs<{ K * K * N }, Ntt>, [u8; K * 384]) {
        // 1. (𝜌, 𝜎) <- G(d || k)
        let mut g = sha3::Sha3_512Context::new();
        g.update(d);
        g.update(&[K_BYTE]);
        let g = g.finish();
        let (rho, sigma) = g.split_at(32);
        let rho: [u8; 32] = rho.try_into().unwrap();
        let sigma = sigma.try_into().unwrap();

        // 3. - 7.
        let a_hat = Coeffs::<{ K * K * N }, Ntt>::sample_poly(&rho);

        // 8. - 15.
        let (s, e) = Coeffs::<{ K * N }, Normal>::sample_poly_cbd_dual(sigma);

        // 16. ŝ <- NTT(s)
        let mut s_hat = s.ntt();

        // 17. ê <- NTT(e)
        let e_hat = e.ntt();

        // 18. t^ = A^ ∘ ŝ + ê
        let t_hat = a_hat.mul_add(&s_hat, &e_hat);

        let encap = EncapKey {
            t_hat: t_hat.to_bytes(),
            rho,
        };

        s_hat.reduce_in_place();
        let decap = s_hat.to_bytes();

        (encap, a_hat.transpose::<K>(), decap)
    }

    /// This is Algorithm 15: K-PKE.Decrypt(dk_PKE, c)
    fn kpke_decrypt(&self, c: &Ciphertext) -> Message {
        // 1. c_1 <- c[0 ∶ 32 * du * k]
        // 2. c_2 <- c[32 * du * k ∶ 32 * (du * k + dv)]
        let (c_1, c_2) = c.0.split_at(32 * DU * K);

        // 3. u' <- Decompress_du(ByteDecode_du(c1))
        let u_prime = Coeffs::decompress_from_bytes_du_11(c_1.try_into().unwrap());
        // 4. v' <- Decompress_dv(ByteDecode_dv(c2))
        let v_prime = Coeffs::decompress_from_bytes_dv_5(c_2.try_into().unwrap());

        // 5. s^ <- ByteDecode_12(dk_PKE)
        let s_hat = Coeffs::<{ K * N }, Ntt>::from_bytes(&self.dk_pke);

        // 6. w <- v' - NTT-1(transpose(s^) * NTT(u'))
        let w = v_prime.sub(&s_hat.mul_and_inverse_ntt(&u_prime.ntt()));

        // 7. m <- ByteEncode_1(Compress_1(w))
        w.to_message_bits()
    }
}

impl Drop for DecapKey {
    fn drop(&mut self) {
        low::zeroise(&mut self.dk_pke);
        low::zeroise(&mut self.z);
    }
}

/// An ML-KEM-1024 encapsulation key.
#[derive(Clone)]
pub struct EncapKey {
    t_hat: [u8; K * 384],
    rho: [u8; 32],
}

impl EncapKey {
    /// Create a new [`EncapKey`] from bytes.
    pub fn from_bytes(input: &[u8; K * 384 + 32]) -> Result<Self, Error> {
        let _entry = low::Entry::new_public();
        let (t_hat, rho) = input.split_at(K * 384);
        let t_hat = t_hat.try_into().unwrap();
        let rho = rho.try_into().unwrap();

        // 2. (Modulus check) Perform the computation
        //
        //   test <- ByteEncode_12(ByteDecode_12(ek[0 ∶ 384k]))
        //
        // If test != ek[0 ∶ 384k], then input checking failed.
        if t_hat != Coeffs::<{ K * N }, Ntt>::from_bytes(&t_hat).to_bytes() {
            return Err(Error::OutOfRange);
        }

        Ok(Self { t_hat, rho })
    }

    /// Encapsulate a random shared secret, returning the shared secret and a ciphertext.
    ///
    /// The ciphertext can be returned to the holder of the [`DecapKey`] who can then
    /// derive the same [`SharedSecret`].
    pub fn encaps(self) -> Result<(SharedSecret, Ciphertext), Error> {
        let _entry = low::Entry::new_secret();
        let mut m = Message([0; 32]);
        SystemRandom.fill(&mut m.0)?;
        Ok(self.encaps_internal(m))
    }

    /// Encode the [`EncapKey`] as bytes.
    pub fn as_bytes(&self) -> [u8; K * 384 + 32] {
        let _entry = low::Entry::new_public();
        let mut out = [0u8; K * 384 + 32];
        out[..K * 384].copy_from_slice(&self.t_hat);
        out[K * 384..].copy_from_slice(&self.rho);
        out
    }

    #[doc(hidden)]
    pub fn encaps_internal(self, m: Message) -> (SharedSecret, Ciphertext) {
        // 1. (K, r) <- G(m || H(ek))
        let mut h = sha3::Sha3_256Context::new();
        h.update(&self.t_hat);
        h.update(&self.rho);
        let h_ek = h.finish();

        let mut g = sha3::Sha3_512Context::new();
        g.update(&m.0);
        g.update(&h_ek);
        let kr = g.finish();
        let (k, r) = kr.split_at(32);
        let k = k.try_into().unwrap();
        let r = KpkeRandomness(r.try_into().unwrap());

        // 2. c <- K-PKE.Encrypt(ek, m, r)
        //  (steps 4. - 8. of K-PKE.Encrypt: expand transpose(A^) from 𝜌)
        let transpose_a_hat = Coeffs::<{ K * K * N }, Ntt>::sample_poly_transposed(&self.rho);
        let c = self.kpke_encrypt(&transpose_a_hat, m, r);
        (SharedSecret(k), c)
    }

    /// `transpose_a_hat` must be the matrix expanded from `self.rho`.
    fn kpke_encrypt(
        &self,
        transpose_a_hat: &Coeffs<{ K * K * N }, Ntt>,
        m: Message,
        r: KpkeRandomness,
    ) -> Ciphertext {
        // 2. t^ <- ByteDecode12(ekPKE[0 ∶ 384k])
        let t_hat = Coeffs::<{ K * N }, Ntt>::from_bytes(&self.t_hat);

        // 3. 𝜌 <- ekPKE[384k ∶ 384k + 32]
        //  - only required for a_hat expansion
        // 4. - 8. rolled into transpose_a_hat (supplied by caller).

        // 9. - 12.
        // 13. - 16.
        // 17. e_2 <- SamplePolyCBD(PRF (r, N))
        let (y, e_1, e_2) = Coeffs::<{ K * N }, Normal>::sample_poly_cbd_triple(&r.0);

        // 18. y^ <- NTT(y)
        let y_hat = y.ntt();

        // 19. u <- NTT^-1(transpose(A^) ∘ y^) + e_1
        let u = transpose_a_hat.mul_and_inverse_ntt(&y_hat).add(&e_1);

        // 20. µ <- Decompress_1(ByteDecode_1(m))
        let mu = Coeffs::from_message_bits(m);

        // 21. v <- NTT^-1(transpose(t^) ∘ y^) + e_2 + µ
        let v = t_hat.mul_and_inverse_ntt(&y_hat).add(&e_2).add(&mu);

        let mut c = Ciphertext([0; _]);
        let (c_1, c_2) = c.0.split_at_mut(32 * DU * K);

        // 22. c_1 <- ByteEncode_du(Compress_du(u))
        u.compress_into_bytes_du_11(c_1.try_into().unwrap());
        // 23. c_2 <- ByteEncode_dv(Compress_dv(v))
        v.compress_into_bytes_dv_5(c_2.try_into().unwrap());

        // 24. return c <- (c_1 || c_2)
        c
    }
}

/// An ML-KEM-1024 ciphertext.
#[derive(Debug, Clone)]
pub struct Ciphertext([u8; 32 * (DU * K + DV)]);

impl From<[u8; 1568]> for Ciphertext {
    fn from(value: [u8; 1568]) -> Self {
        Self(value)
    }
}

impl AsRef<[u8; 1568]> for Ciphertext {
    fn as_ref(&self) -> &[u8; 1568] {
        &self.0
    }
}

impl Coeffs<{ K * K * N }, Ntt> {
    fn sample_poly(rho: &[u8; 32]) -> Self {
        let mut r = Self(sample_ntt::sample_ntt(rho), PhantomData);
        r.reorder();
        r
    }

    fn sample_poly_transposed(rho: &[u8; 32]) -> Self {
        let mut r = Self(sample_ntt::sample_ntt_transposed(rho), PhantomData);
        r.reorder();
        r
    }

    // a * s + e
    fn mul_add(
        &self,
        s: &Coeffs<{ K * N }, Ntt>,
        e: &Coeffs<{ K * N }, Ntt>,
    ) -> Coeffs<{ K * N }, Ntt> {
        let mut r = e.clone();

        let s_precomp = s.mul_cache();

        let mut term = Coeffs::<_, Ntt>::zero();

        for (aa, rr) in self
            .0
            .as_chunks()
            .0
            .iter()
            .zip(r.0.as_chunks_mut::<N>().0.iter_mut())
        {
            low::mlkem_basemul_k4(&mut term.0, aa, &s.0, &s_precomp.0);
            low::mlkem_tomont(&mut term.0);

            for (r, t) in rr.iter_mut().zip(term.0) {
                *r += t;
            }
        }

        r.reduce_in_place();
        r
    }

    fn mul_and_inverse_ntt(&self, y: &Coeffs<{ K * N }, Ntt>) -> Coeffs<{ K * N }, Normal> {
        let mut r = Coeffs::<_, Ntt>::zero();

        let y_precomp = y.mul_cache();

        let mut term = Coeffs::<_, Ntt>::zero();

        for (aa, rr) in self
            .0
            .as_chunks()
            .0
            .iter()
            .zip(r.0.as_chunks_mut::<N>().0.iter_mut())
        {
            low::mlkem_basemul_k4(&mut term.0, aa, &y.0, &y_precomp.0);

            for (r, t) in rr.iter_mut().zip(term.0) {
                *r += t;
            }
        }

        r.reduce_in_place();
        r.inverse_ntt()
    }
}

impl Coeffs<{ K * N }, Ntt> {
    /// This is `NTT-1(self * s)`
    fn mul_and_inverse_ntt(&self, s: &Coeffs<{ K * N }, Ntt>) -> Coeffs<{ N }, Normal> {
        let mut r = Coeffs::zero();

        let s_precomp = s.mul_cache();

        low::mlkem_basemul_k4(&mut r.0, &self.0, &s.0, &s_precomp.0);
        // nb. no need for a tomont here, as `inverse_ntt` incorporates that

        r.inverse_ntt()
    }
}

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
    /// This is dual, K-wise `SamplePolyCBD`.
    ///
    /// In other words, it produces two noise vectors, diversifying the seed `sigma`
    /// with indices from 0..2K.
    fn sample_poly_cbd_dual(sigma: &[u8; 32]) -> (Self, Self) {
        // We need 2 * K samples.
        let mut samples = [[0; 128]; 2 * K];

        let mut buf = [0; 40];
        buf[..32].copy_from_slice(sigma);
        buf[33] = sha3::SHAKE_PAD_BYTE;
        let inputs = core::array::from_fn(|i| {
            let mut buf_i = buf;
            buf_i[32] = i as u8;
            buf_i
        });

        sha3::Shake256::one_shot_octet(&inputs, &mut samples);

        let mut a = Coeffs::zero();
        let mut b = Coeffs::zero();

        for (sample, poly) in samples.iter().zip(
            a.0.as_chunks_mut()
                .0
                .iter_mut()
                .chain(b.0.as_chunks_mut().0.iter_mut()),
        ) {
            sample_cbd2(sample, poly);
        }

        (a, b)
    }

    /// This is triple `SamplePolyCBD`, as required by `K-PKE.Encrypt`.
    ///
    /// It produces two noise vectors and one noise polynomial, diversifying the
    /// seed `r` with indices from 0..=2K.
    fn sample_poly_cbd_triple(r: &[u8; 32]) -> (Self, Self, Coeffs<N, Normal>) {
        // We need 2 * K + 1 samples: eight together, then one more.
        let mut samples = [[0; 128]; 2 * K + 1];
        let (octet, last) = samples.split_first_chunk_mut::<{ 2 * K }>().unwrap();

        let mut buf = [0; 40];
        buf[..32].copy_from_slice(r);
        buf[33] = sha3::SHAKE_PAD_BYTE;
        let inputs = core::array::from_fn(|i| {
            let mut buf_i = buf;
            buf_i[32] = i as u8;
            buf_i
        });

        sha3::Shake256::one_shot_octet(&inputs, octet);
        sha3::Shake256::new(&[r, &[2 * K_BYTE]]).read(&mut last[0]);

        let mut a = Coeffs::zero();
        let mut b = Coeffs::zero();
        let mut c = Coeffs::zero();

        for (sample, poly) in samples.iter().zip(
            a.0.as_chunks_mut()
                .0
                .iter_mut()
                .chain(b.0.as_chunks_mut().0.iter_mut())
                .chain(c.0.as_chunks_mut().0.iter_mut()),
        ) {
            sample_cbd2(sample, poly);
        }

        (a, b, c)
    }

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
const K_BYTE: u8 = K as u8;
const DU: usize = 11;
const DV: usize = 5;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairwise() {
        let d = DecapKey::generate().unwrap();
        let (ess, ct) = d.encapsulation_key().encaps().unwrap();
        let dss = d.decaps(&ct);
        assert_eq!(ess.0, dss.0);
    }

    #[test]
    fn encaps_modulus_test() {
        assert_eq!(
            EncapKey::from_bytes(&[0xffu8; 1568]).err(),
            Some(Error::OutOfRange)
        );
    }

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
