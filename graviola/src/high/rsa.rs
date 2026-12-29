// Written for Graviola by Joe Birr-Pixton, 2024.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

pub use rsa_priv::KeySize;

use crate::Error;
use crate::high::asn1::{self, Type, pkix};
use crate::high::hash::{self, Hash};
use crate::high::{pkcs1, pkcs8};
use crate::low::Entry;
use crate::low::PosInt;
use crate::low::zeroise;
use crate::mid::rng::SystemRandom;
use crate::mid::{rsa_priv, rsa_pub};

/// An RSA verification public key.
///
/// Keys supported by this library have public moduli between
/// 2048- and 8192-bits.
#[derive(Debug)]
pub struct VerifyingKey(rsa_pub::RsaPublicKey);

impl VerifyingKey {
    /// Decodes an RSA public verification key from PKCS#1 DER format.
    ///
    /// This format is defined in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#appendix-A.1.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn from_pkcs1_der(bytes: &[u8]) -> Result<Self, Error> {
        let _entry = Entry::new_public();
        let decoded = pkix::RSAPublicKey::from_bytes(bytes).map_err(Error::Asn1Error)?;

        if decoded.modulus.is_negative() {
            return Err(Error::OutOfRange);
        }

        let n = PosInt::from_bytes(decoded.modulus.as_ref())?;
        let e = decoded
            .publicExponent
            .as_usize()
            .map_err(Error::Asn1Error)?;
        let e = e.try_into().map_err(|_| Error::OutOfRange)?;

        let pub_key = rsa_pub::RsaPublicKey::new(n, e)?;

        Ok(Self(pub_key))
    }

    /// Encodes this RSA verification key in SubjectPublicKeyInfo DER format.
    ///
    /// The `SubjectPublicKeyInfo.algorithm` identifier is `rsaEncryption`.
    ///
    /// `output` is the output buffer, and the encoding is written to the start
    /// of this buffer.  An error is returned if the encoding is larger than
    /// the supplied buffer.  Otherwise, on success, the range containing the
    /// encoding is returned.
    pub fn to_spki_der<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_public();

        let mut pub_key_buffer = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES + 64];
        let pub_key_buffer = self.to_pkcs1_der(&mut pub_key_buffer)?;

        let spki = pkix::SubjectPublicKeyInfo {
            algorithm: pkix::AlgorithmIdentifier {
                algorithm: asn1::oid::rsaEncryption.clone(),
                parameters: Some(asn1::Any::Null(asn1::Null)),
            },
            subjectPublicKey: asn1::BitString::new(pub_key_buffer),
        };

        let len = spki
            .encode(&mut asn1::Encoder::new(output))
            .map_err(Error::Asn1Error)?;
        Ok(&output[..len])
    }

    /// Encodes this RSA verification key to PKCS#1 DER format.
    ///
    /// `output` is the output buffer, and the encoding is written to the start
    /// of this buffer.  An error is returned if the encoding is larger than
    /// the supplied buffer.  Otherwise, on success, the range containing the
    /// encoding is returned.
    pub fn to_pkcs1_der<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_public();

        let mut buffer = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES + 1];
        let public_modulus = self.0.n.to_bytes_asn1(&mut buffer)?;
        let public_exponent = self.0.e.to_be_bytes();

        let pub_key = pkix::RSAPublicKey {
            modulus: asn1::Integer::new(public_modulus),
            publicExponent: asn1::Integer::new(&public_exponent),
        };
        let used = pub_key
            .encode(&mut asn1::Encoder::new(output))
            .map_err(Error::Asn1Error)?;
        Ok(&output[..used])
    }

    /// Verifies `signature`, using RSASSA-PKCS1-v1_5 with SHA-256.
    ///
    /// `message` is the (unhashed) signed message.  It is hashed
    /// using SHA-256 by this function.
    ///
    /// [`Error::BadSignature`] is returned if the signature is invalid.
    pub fn verify_pkcs1_sha256(&self, signature: &[u8], message: &[u8]) -> Result<(), Error> {
        let _entry = Entry::new_public();
        let hash = hash::Sha256::hash(message);
        self._verify_pkcs1(signature, pkcs1::DIGESTINFO_SHA256, hash.as_ref())
    }

    /// Verifies `signature`, using RSASSA-PKCS1-v1_5 with SHA-384.
    ///
    /// `message` is the (unhashed) signed message.  It is hashed
    /// using SHA-384 by this function.
    ///
    /// [`Error::BadSignature`] is returned if the signature is invalid.
    pub fn verify_pkcs1_sha384(&self, signature: &[u8], message: &[u8]) -> Result<(), Error> {
        let _entry = Entry::new_public();
        let hash = hash::Sha384::hash(message);
        self._verify_pkcs1(signature, pkcs1::DIGESTINFO_SHA384, hash.as_ref())
    }

    /// Verifies `signature`, using RSASSA-PKCS1-v1_5 with SHA-512.
    ///
    /// `message` is the (unhashed) signed message.  It is hashed
    /// using SHA-512 by this function.
    ///
    /// [`Error::BadSignature`] is returned if the signature is invalid.
    pub fn verify_pkcs1_sha512(&self, signature: &[u8], message: &[u8]) -> Result<(), Error> {
        let _entry = Entry::new_public();
        let hash = hash::Sha512::hash(message);
        self._verify_pkcs1(signature, pkcs1::DIGESTINFO_SHA512, hash.as_ref())
    }

    fn _verify_pkcs1(
        &self,
        signature: &[u8],
        digest_info: &[u8],
        hash: &[u8],
    ) -> Result<(), Error> {
        // RFC8017 8.2.2 step 1: the signature must be exactly `k` octets.
        if signature.len() != self.0.modulus_len_bytes() {
            return Err(Error::BadSignature);
        }
        let c = PosInt::from_bytes(signature).map_err(|_| Error::BadSignature)?;
        let m = self.0.public_op(c).map_err(|_| Error::BadSignature)?;

        let mut m_bytes = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES];
        let m_bytes = to_octets(&m, &mut m_bytes[..self.0.modulus_len_bytes()])
            .map_err(|_| Error::BadSignature)?;

        let mut actual_m = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES];
        let actual_m = &mut actual_m[..self.0.modulus_len_bytes()];
        pkcs1::encode_pkcs1_sig(actual_m, digest_info, hash);

        match actual_m == m_bytes {
            true => Ok(()),
            false => Err(Error::BadSignature),
        }
    }

    /// Verifies `signature`, using RSASSA-PSS with SHA-256.
    ///
    /// `saltLength` is fixed as 32 bytes; this is the most common
    /// option when used with SHA-256.
    ///
    /// `message` is the (unhashed) signed message.  It is hashed
    /// using SHA-256 by this function.
    ///
    /// [`Error::BadSignature`] is returned if the signature is invalid.
    ///
    /// RSASSA-PSS is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn verify_pss_sha256(&self, signature: &[u8], message: &[u8]) -> Result<(), Error> {
        let _entry = Entry::new_public();
        self._verify_pss::<hash::Sha256>(signature, message)
    }

    /// Verifies `signature`, using RSASSA-PSS with SHA-384.
    ///
    /// `saltLength` is fixed as 48 bytes; this is the most common
    /// option when used with SHA-384.
    ///
    /// `message` is the (unhashed) signed message.  It is hashed
    /// using SHA-384 by this function.
    ///
    /// [`Error::BadSignature`] is returned if the signature is invalid.
    ///
    /// RSASSA-PSS is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn verify_pss_sha384(&self, signature: &[u8], message: &[u8]) -> Result<(), Error> {
        let _entry = Entry::new_public();
        self._verify_pss::<hash::Sha384>(signature, message)
    }

    /// Verifies `signature`, using RSASSA-PSS with SHA-512.
    ///
    /// `saltLength` is fixed as 64 bytes; this is the most common
    /// option when used with SHA-512.
    ///
    /// `message` is the (unhashed) signed message.  It is hashed
    /// using SHA-512 by this function.
    ///
    /// [`Error::BadSignature`] is returned if the signature is invalid.
    ///
    /// RSASSA-PSS is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn verify_pss_sha512(&self, signature: &[u8], message: &[u8]) -> Result<(), Error> {
        let _entry = Entry::new_public();
        self._verify_pss::<hash::Sha512>(signature, message)
    }

    fn _verify_pss<H: Hash>(&self, signature: &[u8], message: &[u8]) -> Result<(), Error> {
        let hash = H::hash(message);

        // RFC8017 8.1.2 step 1: the signature must be exactly `k` octets.
        if signature.len() != self.0.modulus_len_bytes() {
            return Err(Error::BadSignature);
        }
        let c = PosInt::from_bytes(signature).map_err(|_| Error::BadSignature)?;
        let m = self.0.public_op(c).map_err(|_| Error::BadSignature)?;

        let mut m_bytes = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES];
        let m_bytes = &mut m_bytes[..self.0.modulus_len_bytes()];
        to_octets(&m, m_bytes).map_err(|_| Error::BadSignature)?;

        let em_bits = self.0.modulus_len_bits() - 1;
        let (excess, em) = m_bytes.split_at_mut(m_bytes.len() - em_bits.div_ceil(8));
        if excess.iter().any(|b| *b != 0x00) {
            return Err(Error::BadSignature);
        }

        pkcs1::verify_pss_sig::<H>(em, em_bits, hash.as_ref())
    }
}

/// An RSA signing private key.
///
/// Keys supported by this library have public moduli between
/// 2048- and 8192-bits.  Only two-prime RSA keys are supported.
///
/// You can generate a new key using [`SigningKey::generate()`], and then
/// serialize it using [`SigningKey::to_pkcs1_der()`] or [`SigningKey::to_pkcs8_der()`].
///
/// ```
/// use graviola::signing::rsa::{KeySize, SigningKey};
/// use tempfile::TempDir;
/// let key = SigningKey::generate(KeySize::Rsa2048)?;
/// let mut buffer = [0u8; 2048];
/// let buffer = key.to_pkcs8_der(&mut buffer)?;
/// let tmp_dir = TempDir::new()?;
/// std::fs::write(tmp_dir.path().join("key.der"), buffer)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// You can decode an existing key using [`SigningKey::from_pkcs1_der()`]
/// or [`SigningKey::from_pkcs8_der()`], depending on the format you have it in.
pub struct SigningKey(rsa_priv::RsaPrivateKey);

impl SigningKey {
    /// Generates a new RSA signing key.
    ///
    /// `size` is the desired key size.  This library supports a selection of common key sizes.
    ///
    /// Key generation is a slow process, especially for larger key sizes.  As an indication,
    /// an 2048-bit key takes about 30 milliseconds, while an 8192-bit key may take 15 seconds or more.
    /// The time required is non-deterministic, and does not have an upper bound.
    ///
    /// # Warning
    /// Unlike other private key operations in Graviola, RSA key generation is not side-channel safe.
    /// Avoid generating keys in untrusted multi-tenant or physical environments.
    pub fn generate(size: KeySize) -> Result<Self, Error> {
        let _entry = Entry::new_secret();
        rsa_priv::RsaPrivateKey::generate(size, &mut SystemRandom, &mut SystemRandom)
            .map(SigningKey)
    }

    /// Decodes an RSA signing key from PKCS#1 DER format.
    ///
    /// This format is defined in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#appendix-A.1.2)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn from_pkcs1_der(bytes: &[u8]) -> Result<Self, Error> {
        let _entry = Entry::new_secret();
        let decoded = pkix::RSAPrivateKey::from_bytes(bytes).map_err(Error::Asn1Error)?;

        if !matches!(decoded.version, pkix::Version::two_prime) {
            return Err(Error::OutOfRange);
        }

        if decoded.modulus.is_negative() {
            return Err(Error::OutOfRange);
        }

        let n = PosInt::from_bytes(decoded.modulus.as_ref())?;
        let e = decoded
            .publicExponent
            .as_usize()
            .map_err(Error::Asn1Error)?;
        let e = e.try_into().map_err(|_| Error::OutOfRange)?;

        let p = PosInt::from_bytes(decoded.prime1.as_ref())?;
        let q = PosInt::from_bytes(decoded.prime2.as_ref())?;
        let d = PosInt::from_bytes(decoded.privateExponent.as_ref())?;
        let dp = PosInt::from_bytes(decoded.exponent1.as_ref())?;
        let dq = PosInt::from_bytes(decoded.exponent2.as_ref())?;
        let iqmp = PosInt::from_bytes(decoded.coefficient.as_ref())?;

        let priv_key = rsa_priv::RsaPrivateKey::new(p, q, d, dp, dq, iqmp, n, e)?;
        Ok(Self(priv_key))
    }

    /// Encodes an RSA signing key to PKCS#1 DER format.
    ///
    /// `output` is the output buffer, and the encoding is written to the start
    /// of this buffer.  An error is returned if the encoding is larger than
    /// the supplied buffer.  Otherwise, on success, the range containing the
    /// encoding is returned.
    pub fn to_pkcs1_der<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();

        let mut buf = rsa_priv::RsaComponentsBuffer::default();
        let components = self.0.encode_components(&mut buf)?;

        let used = pkix::RSAPrivateKey {
            version: pkix::Version::two_prime,
            modulus: asn1::Integer::new(components.public_modulus),
            publicExponent: asn1::Integer::new(components.public_exponent),
            prime1: asn1::Integer::new(components.p),
            prime2: asn1::Integer::new(components.q),
            privateExponent: asn1::Integer::new(components.d),
            exponent1: asn1::Integer::new(components.dp),
            exponent2: asn1::Integer::new(components.dq),
            coefficient: asn1::Integer::new(components.iqmp),
        }
        .encode(&mut asn1::Encoder::new(output))
        .map_err(Error::Asn1Error)?;

        output.get(..used).ok_or(Error::WrongLength)
    }

    // this is an over-estimate
    const MAX_PKCS1_BUFFER_LEN: usize = rsa_priv::RsaComponentsBuffer::LEN + 128;

    /// Encodes an RSA signing key to PKCS#8 DER format.
    ///
    /// `output` is the output buffer, and the encoding is written to the start
    /// of this buffer.  An error is returned if the encoding is larger than
    /// the supplied buffer.  Otherwise, on success, the range containing the
    /// encoding is returned.
    pub fn to_pkcs8_der<'a>(&self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();

        let mut pkcs1_buffer = [0u8; Self::MAX_PKCS1_BUFFER_LEN];

        let rc = pkcs8::Key::construct(
            self.to_pkcs1_der(&mut pkcs1_buffer)?,
            None,
            asn1::oid::rsaEncryption.clone(),
            Some(asn1::Any::Null(asn1::Null)),
        )
        .encode(output);

        zeroise(&mut pkcs1_buffer);

        rc
    }

    /// Decodes an RSA signing key from PKCS#8 DER format.
    ///
    /// This format is defined in
    /// [RFC5208](https://datatracker.ietf.org/doc/html/rfc5208#section-5)
    /// (and earlier standards, including the original PKCS#8 standard).
    ///
    /// `privateKeyAlgorithm` inside this encoding must be `rsaEncryption`.
    pub fn from_pkcs8_der(bytes: &[u8]) -> Result<Self, Error> {
        let _entry = Entry::new_secret();
        pkcs8::Key::decode(
            bytes,
            &asn1::oid::rsaEncryption,
            Some(asn1::Any::Null(asn1::Null)),
        )
        .and_then(|k| Self::from_pkcs1_der(k.private_key()))
    }

    /// Returns the matching public key.
    pub fn public_key(&self) -> VerifyingKey {
        let _entry = Entry::new_public();
        VerifyingKey(self.0.public_key())
    }

    /// Returns the public modulus length, in bytes.
    pub fn modulus_len_bytes(&self) -> usize {
        let _entry = Entry::new_public();
        self.0.public_key().modulus_len_bytes()
    }

    /// Signs `message`, using RSASSA-PKCS1-v1_5 with SHA-256.
    ///
    /// The signature is written to the front of `signature`, is
    /// precisely [`Self::modulus_len_bytes()`] in length, and
    /// then the written-to slice is returned.
    ///
    /// RSASSA-PKCS1-v1_5 is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.2)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn sign_pkcs1_sha256<'a>(
        &self,
        signature: &'a mut [u8],
        message: &[u8],
    ) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        let hash = hash::Sha256::hash(message);
        self._sign_pkcs1(signature, pkcs1::DIGESTINFO_SHA256, hash.as_ref())
    }

    /// Signs `message`, using RSASSA-PKCS1-v1_5 with SHA-384.
    ///
    /// The signature is written to the front of `signature`, is
    /// precisely [`Self::modulus_len_bytes()`] in length, and
    /// then the written-to slice is returned.
    ///
    /// RSASSA-PKCS1-v1_5 is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.2)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn sign_pkcs1_sha384<'a>(
        &self,
        signature: &'a mut [u8],
        message: &[u8],
    ) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        let hash = hash::Sha384::hash(message);
        self._sign_pkcs1(signature, pkcs1::DIGESTINFO_SHA384, hash.as_ref())
    }

    /// Signs `message`, using RSASSA-PKCS1-v1_5 with SHA-512.
    ///
    /// The signature is written to the front of `signature`, is
    /// precisely [`Self::modulus_len_bytes()`] in length, and
    /// then the written-to slice is returned.
    ///
    /// RSASSA-PKCS1-v1_5 is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.2)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn sign_pkcs1_sha512<'a>(
        &self,
        signature: &'a mut [u8],
        message: &[u8],
    ) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        let hash = hash::Sha512::hash(message);
        self._sign_pkcs1(signature, pkcs1::DIGESTINFO_SHA512, hash.as_ref())
    }

    /// Signs `message`, using RSASSA-PSS with SHA-256.
    ///
    /// `saltLength` is fixed as 32 bytes; this is the most common
    /// option when used with SHA-256.
    ///
    /// The signature is written to the front of `signature`, is
    /// precisely [`Self::modulus_len_bytes()`] in length, and
    /// then the written-to slice is returned.
    ///
    /// RSASSA-PSS is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn sign_pss_sha256<'a>(
        &self,
        signature: &'a mut [u8],
        message: &[u8],
    ) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        self._sign_pss::<hash::Sha256>(signature, message)
    }

    /// Signs `message`, using RSASSA-PSS with SHA-384.
    ///
    /// `saltLength` is fixed as 48 bytes; this is the most common
    /// option when used with SHA-384.
    ///
    /// The signature is written to the front of `signature`, is
    /// precisely [`Self::modulus_len_bytes()`] in length, and
    /// then the written-to slice is returned.
    ///
    /// RSASSA-PSS is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn sign_pss_sha384<'a>(
        &self,
        signature: &'a mut [u8],
        message: &[u8],
    ) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        self._sign_pss::<hash::Sha384>(signature, message)
    }

    /// Signs `message`, using RSASSA-PSS with SHA-512.
    ///
    /// `saltLength` is fixed as 64 bytes; this is the most common
    /// option when used with SHA-512.
    ///
    /// The signature is written to the front of `signature`, is
    /// precisely [`Self::modulus_len_bytes()`] in length, and
    /// then the written-to slice is returned.
    ///
    /// RSASSA-PSS is described in
    /// [RFC8017](https://datatracker.ietf.org/doc/html/rfc8017#section-8.1)
    /// (and earlier standards, including the original PKCS#1 standard).
    pub fn sign_pss_sha512<'a>(
        &self,
        signature: &'a mut [u8],
        message: &[u8],
    ) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        self._sign_pss::<hash::Sha512>(signature, message)
    }

    fn _sign_pkcs1<'a>(
        &self,
        signature: &'a mut [u8],
        digest_info: &[u8],
        hash: &[u8],
    ) -> Result<&'a [u8], Error> {
        if signature.len() < self.0.modulus_len_bytes() {
            return Err(Error::OutOfRange);
        }

        let mut m = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES];
        let m = &mut m[..self.0.modulus_len_bytes()];
        pkcs1::encode_pkcs1_sig(m, digest_info, hash);

        let m = PosInt::from_bytes(m)?;
        let c = self.0.private_op(&m).map_err(|_| Error::BadSignature)?;
        to_octets(&c, &mut signature[..self.0.modulus_len_bytes()])
    }

    fn _sign_pss<'a, H: Hash>(
        &self,
        signature: &'a mut [u8],
        message: &[u8],
    ) -> Result<&'a [u8], Error> {
        if signature.len() < self.0.modulus_len_bytes() {
            return Err(Error::OutOfRange);
        }

        let hash = H::hash(message);

        let mut m = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES];
        let m = &mut m[..self.0.modulus_len_bytes()];

        let em_bits = self.0.modulus_len_bits() - 1;
        let (_, em) = m.split_at_mut(m.len() - em_bits.div_ceil(8));
        pkcs1::encode_pss_sig::<H>(em, em_bits, &mut SystemRandom, hash.as_ref())?;
        let m = PosInt::from_bytes(m)?;
        let c = self.0.private_op(&m).map_err(|_| Error::BadSignature)?;
        to_octets(&c, &mut signature[..self.0.modulus_len_bytes()])
    }
}

fn to_octets<'a, const N: usize>(value: &PosInt<N>, out: &'a mut [u8]) -> Result<&'a [u8], Error> {
    let mut words = [0u8; rsa_pub::MAX_PUBLIC_MODULUS_BYTES];
    let words = value.to_bytes(&mut words)?;
    let (excess, value) = words.split_at(words.len().saturating_sub(out.len()));
    if excess.iter().any(|b| *b != 0x00) {
        return Err(Error::OutOfRange);
    }
    let (padding, rest) = out.split_at_mut(out.len() - value.len());
    padding.fill(0x00);
    rest.copy_from_slice(value);
    Ok(out)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::mid::rng::SliceRandomSource;

    fn check_all_algs(buf: &mut [u8], private: &SigningKey, public: &VerifyingKey) {
        let sig = private.sign_pkcs1_sha256(buf, b"hello").unwrap();
        public.verify_pkcs1_sha256(sig, b"hello").unwrap();

        let sig = private.sign_pkcs1_sha384(buf, b"hello").unwrap();
        public.verify_pkcs1_sha384(sig, b"hello").unwrap();

        let sig = private.sign_pkcs1_sha512(buf, b"hello").unwrap();
        public.verify_pkcs1_sha512(sig, b"hello").unwrap();

        let sig = private.sign_pss_sha256(buf, b"hello").unwrap();
        public.verify_pss_sha256(sig, b"hello").unwrap();

        let sig = private.sign_pss_sha384(buf, b"hello").unwrap();
        public.verify_pss_sha384(sig, b"hello").unwrap();

        let sig = private.sign_pss_sha512(buf, b"hello").unwrap();
        public.verify_pss_sha512(sig, b"hello").unwrap();
    }

    fn odd_length_keys() -> [(&'static [u8], &'static [u8]); 6] {
        [
            (
                include_bytes!("rsa/rsa2041.der"),
                include_bytes!("rsa/rsa2041-pkcs1-sha256.sig"),
            ),
            (
                include_bytes!("rsa/rsa2047.der"),
                include_bytes!("rsa/rsa2047-pkcs1-sha256.sig"),
            ),
            (
                include_bytes!("rsa/rsa2049.der"),
                include_bytes!("rsa/rsa2049-pkcs1-sha256.sig"),
            ),
            (
                include_bytes!("rsa/rsa2056.der"),
                include_bytes!("rsa/rsa2056-pkcs1-sha256.sig"),
            ),
            (
                include_bytes!("rsa/rsa2111.der"),
                include_bytes!("rsa/rsa2111-pkcs1-sha256.sig"),
            ),
            (
                include_bytes!("rsa/rsa2113.der"),
                include_bytes!("rsa/rsa2113-pkcs1-sha256.sig"),
            ),
        ]
    }

    #[test]
    fn pkcs1_verify_with_any_modulus_length() {
        for (key, sig) in odd_length_keys() {
            let private_key = SigningKey::from_pkcs1_der(key).unwrap();
            assert_eq!(sig.len(), private_key.modulus_len_bytes());
            private_key
                .public_key()
                .verify_pkcs1_sha256(sig, b"hello")
                .unwrap();
        }
    }

    #[test]
    fn signatures_are_modulus_length_for_any_modulus_length() {
        let mut buf = [0u8; 512];
        for (key, _) in odd_length_keys() {
            let private_key = SigningKey::from_pkcs1_der(key).unwrap();
            let public_key = private_key.public_key();

            let sig = private_key.sign_pkcs1_sha256(&mut buf, b"hello").unwrap();
            assert_eq!(sig.len(), private_key.modulus_len_bytes());
            public_key.verify_pkcs1_sha256(sig, b"hello").unwrap();
        }
    }

    fn odd_length_pss_signatures() -> [(&'static [u8], &'static [u8], &'static [u8]); 6] {
        [
            (
                include_bytes!("rsa/rsa2041.der"),
                include_bytes!("rsa/rsa2041-pss-sha256.sig"),
                include_bytes!("rsa/rsa2041-pss-sha512.sig"),
            ),
            (
                include_bytes!("rsa/rsa2047.der"),
                include_bytes!("rsa/rsa2047-pss-sha256.sig"),
                include_bytes!("rsa/rsa2047-pss-sha512.sig"),
            ),
            (
                include_bytes!("rsa/rsa2049.der"),
                include_bytes!("rsa/rsa2049-pss-sha256.sig"),
                include_bytes!("rsa/rsa2049-pss-sha512.sig"),
            ),
            (
                include_bytes!("rsa/rsa2056.der"),
                include_bytes!("rsa/rsa2056-pss-sha256.sig"),
                include_bytes!("rsa/rsa2056-pss-sha512.sig"),
            ),
            (
                include_bytes!("rsa/rsa2111.der"),
                include_bytes!("rsa/rsa2111-pss-sha256.sig"),
                include_bytes!("rsa/rsa2111-pss-sha512.sig"),
            ),
            (
                include_bytes!("rsa/rsa2113.der"),
                include_bytes!("rsa/rsa2113-pss-sha256.sig"),
                include_bytes!("rsa/rsa2113-pss-sha512.sig"),
            ),
        ]
    }

    #[test]
    fn pss_verify_with_any_modulus_length() {
        for (key, sha256, sha512) in odd_length_pss_signatures() {
            let public_key = SigningKey::from_pkcs1_der(key).unwrap().public_key();
            public_key.verify_pss_sha256(sha256, b"hello").unwrap();
            public_key.verify_pss_sha512(sha512, b"hello").unwrap();
        }
    }

    #[test]
    fn pss_sign_verify_with_any_modulus_length() {
        let mut buf = [0u8; 512];
        for (key, _, _) in odd_length_pss_signatures() {
            let private_key = SigningKey::from_pkcs1_der(key).unwrap();
            let public_key = private_key.public_key();

            let sig = private_key.sign_pss_sha256(&mut buf, b"hello").unwrap();
            assert_eq!(sig.len(), private_key.modulus_len_bytes());
            public_key.verify_pss_sha256(sig, b"hello").unwrap();

            let sig = private_key.sign_pss_sha384(&mut buf, b"hello").unwrap();
            public_key.verify_pss_sha384(sig, b"hello").unwrap();

            let sig = private_key.sign_pss_sha512(&mut buf, b"hello").unwrap();
            public_key.verify_pss_sha512(sig, b"hello").unwrap();
        }
    }

    fn sign_encoded_message(private_key: &SigningKey, m: &[u8]) -> Option<Vec<u8>> {
        let m = PosInt::from_bytes(m).ok()?;
        let c = private_key.0.private_op(&m).ok()?;
        let mut sig = vec![0u8; private_key.modulus_len_bytes()];
        to_octets(&c, &mut sig).ok()?;
        Some(sig)
    }

    #[test]
    fn pss_refuses_nonzero_bits_above_em_bits() {
        let hash = hash::Sha256::hash(b"hello");
        for key in [
            &include_bytes!("rsa/rsa2047.der")[..],
            &include_bytes!("rsa/rsa2049.der")[..],
            &include_bytes!("rsa/rsa2111.der")[..],
            &include_bytes!("rsa/rsa2113.der")[..],
        ] {
            let private_key = SigningKey::from_pkcs1_der(key).unwrap();
            let public_key = private_key.public_key();
            let k = private_key.modulus_len_bytes();
            let em_bits = private_key.0.modulus_len_bits() - 1;
            let em_len = em_bits.div_ceil(8);

            let mut refused = false;
            for seed in 0u8..=255 {
                let mut m = [0u8; 512];
                let m = &mut m[..k];
                pkcs1::encode_pss_sig::<hash::Sha256>(
                    &mut m[k - em_len..],
                    em_bits,
                    &mut SliceRandomSource(&[seed; 32]),
                    hash.as_ref(),
                )
                .unwrap();
                let Some(sig) = sign_encoded_message(&private_key, m) else {
                    continue;
                };
                public_key.verify_pss_sha256(&sig, b"hello").unwrap();

                if k > em_len {
                    m[0] = 0x01;
                } else {
                    m[0] |= 0x80 >> (8 * em_len - em_bits - 1);
                }
                let Some(sig) = sign_encoded_message(&private_key, m) else {
                    continue;
                };
                assert_eq!(
                    public_key.verify_pss_sha256(&sig, b"hello"),
                    Err(Error::BadSignature)
                );
                refused = true;
                break;
            }
            assert!(refused);
        }
    }

    #[test]
    fn pairwise_rsa2048_sign_verify() {
        let private_key = SigningKey::from_pkcs1_der(include_bytes!("rsa/rsa2048.der")).unwrap();

        check_all_algs(&mut [0u8; 256], &private_key, &private_key.public_key());
    }

    #[test]
    fn unbalanced_primes() {
        // p is 1024 bits, q is 1536 bits.
        let private_key =
            SigningKey::from_pkcs1_der(include_bytes!("rsa/rsa2560-p1024-q1536.der")).unwrap();
        check_all_algs(&mut [0u8; 320], &private_key, &private_key.public_key());

        // p is 2048 bits, q is 1536 bits.
        let private_key =
            SigningKey::from_pkcs1_der(include_bytes!("rsa/rsa3584-p2048-q1536.der")).unwrap();
        check_all_algs(&mut [0u8; 448], &private_key, &private_key.public_key());
    }

    #[test]
    fn unbalanced_primes_round_trip() {
        // (the other key has p < q, so is reordered when loaded.)
        let bytes = include_bytes!("rsa/rsa3584-p2048-q1536.der");
        let private_key = SigningKey::from_pkcs1_der(bytes).unwrap();
        let mut buf = [0u8; 4096];
        assert_eq!(private_key.to_pkcs1_der(&mut buf).unwrap(), bytes);
    }

    #[test]
    fn signature_must_be_modulus_length() {
        let private_key = SigningKey::from_pkcs1_der(include_bytes!("rsa/rsa2048.der")).unwrap();
        let public_key = private_key.public_key();

        // this signature happens to start with a zero byte
        let mut buf = [0u8; 256];
        let sig = private_key
            .sign_pkcs1_sha256(&mut buf, b"message 651")
            .unwrap();
        assert_eq!(sig[0], 0x00);
        public_key.verify_pkcs1_sha256(sig, b"message 651").unwrap();
        assert_eq!(
            public_key
                .verify_pkcs1_sha256(&sig[1..], b"message 651")
                .unwrap_err(),
            Error::BadSignature
        );
        assert_eq!(
            public_key
                .verify_pkcs1_sha256(&[&[0x00], sig].concat(), b"message 651")
                .unwrap_err(),
            Error::BadSignature
        );

        // likewise
        let sig = hex::decode("002865f20380212218334539ddbb9b1a2a151eadfd446f873e470e1aefc15e89a6f677c7ed82c64c16d248eb1601988c6c1349bf86a770235ab27a179b7e0640eb7135f9f24ae1c98b87e9d185988653553fe663c7f192b1f90a5f7e3229693163d005b9145a8b6d2648b5ed7db75f688130c0b4111bbd30bd8c3a49e51927ab0cca026b9fea8092facc43bf73b026c7c913c9fcdbf8ca45a8afb18ed3bc4b69b65888bcb9e8cb7ab2eceecde921bc3587803aa846bb747bb159c8fa4947e69cdb5dd48009f99a91f5cb1afbee278a03fd27a5f568a5c3790e7bc6cf7a54777994596c00e27b00260c79f4c36ded8a5ac544a16e35c903b81f4697c4eab9a945").unwrap();
        public_key.verify_pss_sha256(&sig, b"hello").unwrap();
        assert_eq!(
            public_key
                .verify_pss_sha256(&sig[1..], b"hello")
                .unwrap_err(),
            Error::BadSignature
        );
        assert_eq!(
            public_key
                .verify_pss_sha256(&[&[0x00], &sig[..]].concat(), b"hello")
                .unwrap_err(),
            Error::BadSignature
        );
    }

    #[test]
    fn pairwise_rsa2048_sign_verify_pkcs8() {
        let private_key =
            SigningKey::from_pkcs8_der(include_bytes!("rsa/rsa2048.pkcs8.der")).unwrap();

        check_all_algs(&mut [0u8; 256], &private_key, &private_key.public_key());
    }

    #[test]
    fn smaller_prime_first_key_signs_and_verifies() {
        let private_key =
            SigningKey::from_pkcs8_der(include_bytes!("rsa/rsa2048-smaller-prime-first.pkcs8.der"))
                .unwrap();
        let public_key = private_key.public_key();

        let mut buf = [0u8; 256];
        let sig = private_key
            .sign_pkcs1_sha256(&mut buf, b"message 20")
            .unwrap();
        public_key.verify_pkcs1_sha256(sig, b"message 20").unwrap();
    }

    #[test]
    fn pairwise_rsa3072_sign_verify() {
        let private_key = SigningKey::from_pkcs1_der(include_bytes!("rsa/rsa3072.der")).unwrap();

        check_all_algs(&mut [0u8; 384], &private_key, &private_key.public_key());
    }

    #[test]
    fn pairwise_rsa4096_sign_verify() {
        let private_key = SigningKey::from_pkcs1_der(include_bytes!("rsa/rsa4096.der")).unwrap();

        check_all_algs(&mut [0u8; 512], &private_key, &private_key.public_key());
    }

    #[test]
    fn pairwise_rsa6144_sign_verify() {
        let private_key = SigningKey::from_pkcs1_der(include_bytes!("rsa/rsa6144.der")).unwrap();

        check_all_algs(&mut [0u8; 768], &private_key, &private_key.public_key());
    }

    #[test]
    fn pairwise_rsa8192_sign_verify() {
        let private_key = SigningKey::from_pkcs1_der(include_bytes!("rsa/rsa8192.der")).unwrap();

        check_all_algs(&mut [0u8; 1024], &private_key, &private_key.public_key());
    }

    #[test]
    fn pairwise_key_formatting() {
        check_pkcs1(include_bytes!("rsa/rsa2048.der"));
        check_pkcs1(include_bytes!("rsa/rsa3072.der"));
        check_pkcs1(include_bytes!("rsa/rsa4096.der"));
        check_pkcs1(include_bytes!("rsa/rsa6144.der"));
        check_pkcs1(include_bytes!("rsa/rsa8192.der"));

        check_pkcs8(include_bytes!("rsa/rsa2048.pkcs8.der"));
        check_pkcs8(include_bytes!("rsa/rsa3072.pkcs8.der"));
        check_pkcs8(include_bytes!("rsa/rsa4096.pkcs8.der"));
        check_pkcs8(include_bytes!("rsa/rsa6144.pkcs8.der"));
        check_pkcs8(include_bytes!("rsa/rsa8192.pkcs8.der"));
    }

    fn check_pkcs1(pkcs1_der: &[u8]) {
        let decoded = SigningKey::from_pkcs1_der(pkcs1_der).unwrap();
        let mut buffer = [0u8; SigningKey::MAX_PKCS1_BUFFER_LEN];
        let encoded = decoded.to_pkcs1_der(&mut buffer).unwrap();
        assert_eq!(encoded, pkcs1_der);
    }

    fn check_pkcs8(pkcs8_der: &[u8]) {
        let decoded = SigningKey::from_pkcs8_der(pkcs8_der).unwrap();
        let mut buffer = [0u8; SigningKey::MAX_PKCS1_BUFFER_LEN];
        let encoded = decoded.to_pkcs8_der(&mut buffer).unwrap();
        assert_eq!(encoded, pkcs8_der);
    }

    #[test]
    fn rejects_out_of_range_crt_components() {
        let key = pkix::RSAPrivateKey::from_bytes(include_bytes!("rsa/rsa2048.der")).unwrap();

        // zero is never a valid dP, dQ or qInv
        assert_eq!(rsa2048_with("dp", &[0]).err(), Some(Error::OutOfRange));
        assert_eq!(rsa2048_with("dq", &[0]).err(), Some(Error::OutOfRange));
        assert_eq!(rsa2048_with("iqmp", &[0]).err(), Some(Error::OutOfRange));

        // components not reduced by their prime
        assert_eq!(
            rsa2048_with("dp", key.prime1.as_ref()).err(),
            Some(Error::OutOfRange)
        );
        assert_eq!(
            rsa2048_with("dq", key.prime2.as_ref()).err(),
            Some(Error::OutOfRange)
        );
        let mut long_iqmp = vec![1u8; 16];
        long_iqmp.extend_from_slice(key.coefficient.as_ref());
        assert_eq!(
            rsa2048_with("iqmp", &long_iqmp).err(),
            Some(Error::OutOfRange)
        );
    }

    /// `rsa2048.der`, with one of its components replaced by `value`.
    fn rsa2048_with(component: &str, value: &[u8]) -> Result<SigningKey, Error> {
        let mut key =
            pkix::RSAPrivateKey::from_bytes(include_bytes!("rsa/rsa2048.der")).unwrap();
        let value = asn1::Integer::new(value);
        match component {
            "dp" => key.exponent1 = value,
            "dq" => key.exponent2 = value,
            "iqmp" => key.coefficient = value,
            _ => unreachable!(),
        }
        let mut buffer = [0u8; SigningKey::MAX_PKCS1_BUFFER_LEN];
        let len = key.encode(&mut asn1::Encoder::new(&mut buffer)).unwrap();
        SigningKey::from_pkcs1_der(&buffer[..len])
    }

    #[test]
    fn key_generation_smoke_test() {
        let mut sizes = vec![2048, 3072];

        if std::env::var_os("SLOW_TESTS").is_some() {
            sizes.extend_from_slice(&[4096, 6144, 8192]);
        }

        for size in sizes {
            println!("generating {size:?}...");
            let start = std::time::Instant::now();
            let key = SigningKey::generate(KeySize::try_from(size).unwrap()).unwrap();
            println!("generated (took {}ms)", start.elapsed().as_millis());
            check_all_algs(&mut [0u8; 1024], &key, &key.public_key());
        }
    }
}
