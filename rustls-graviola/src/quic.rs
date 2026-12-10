use graviola::aead::quic::{AesHeaderProtection, ChaCha20HeaderProtection};
use graviola::aead::{AesGcm as AeadAesGcm, ChaCha20Poly1305 as AeadChaCha20Poly1305};
use rustls::Error;
use rustls::crypto::cipher::{AeadKey, Iv, Nonce};
use rustls::quic;

/// The AEAD tag length of all cipher suites supported by this provider.
const TAG_LEN: usize = 16;

/// AES-GCM packet protection, for AES-128 or AES-256.
pub(crate) struct AesGcm {
    key_len: usize,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

pub(crate) static AES_128_GCM: AesGcm = AesGcm {
    key_len: 16,
    // ref: <https://datatracker.ietf.org/doc/html/rfc9001#section-b.1.1>
    confidentiality_limit: 1 << 23,
    // ref: <https://datatracker.ietf.org/doc/html/rfc9001#section-b.1.2>
    integrity_limit: 1 << 52,
};

pub(crate) static AES_256_GCM: AesGcm = AesGcm {
    key_len: 32,
    // ref: <https://datatracker.ietf.org/doc/html/rfc9001#section-b.1.1>
    confidentiality_limit: 1 << 23,
    // ref: <https://datatracker.ietf.org/doc/html/rfc9001#section-b.1.2>
    integrity_limit: 1 << 52,
};

impl quic::Algorithm for AesGcm {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        Box::new(PacketKey {
            cipher: PacketCipher::AesGcm(Box::new(AeadAesGcm::new(key.as_ref()))),
            iv,
            confidentiality_limit: self.confidentiality_limit,
            integrity_limit: self.integrity_limit,
        })
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        Box::new(HeaderProtectionKey(HeaderProtectionCipher::Aes(Box::new(
            AesHeaderProtection::new(key.as_ref()).expect("QUIC header protection key length"),
        ))))
    }

    fn aead_key_len(&self) -> usize {
        self.key_len
    }
}

/// ChaCha20-Poly1305 packet protection.
pub(crate) struct Chacha20Poly1305;

pub(crate) static CHACHA20_POLY1305: Chacha20Poly1305 = Chacha20Poly1305;

impl quic::Algorithm for Chacha20Poly1305 {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        Box::new(PacketKey {
            cipher: PacketCipher::Chacha20Poly1305(Box::new(AeadChaCha20Poly1305::new(
                key.as_ref().try_into().expect("key length"),
            ))),
            iv,
            confidentiality_limit: u64::MAX,
            integrity_limit: 1 << 36,
        })
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        Box::new(HeaderProtectionKey(HeaderProtectionCipher::ChaCha20(
            ChaCha20HeaderProtection::new(key.as_ref()).expect("QUIC header protection key length"),
        )))
    }

    fn aead_key_len(&self) -> usize {
        32
    }
}

enum PacketCipher {
    AesGcm(Box<AeadAesGcm>),
    Chacha20Poly1305(Box<AeadChaCha20Poly1305>),
}

impl PacketCipher {
    fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], payload: &mut [u8], tag: &mut [u8; TAG_LEN]) {
        match self {
            Self::AesGcm(key) => key.encrypt(nonce, aad, payload, tag),
            Self::Chacha20Poly1305(key) => key.encrypt(nonce, aad, payload, tag),
        }
    }

    fn decrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        payload: &mut [u8],
        tag: &[u8],
    ) -> Result<(), graviola::Error> {
        match self {
            Self::AesGcm(key) => key.decrypt(nonce, aad, payload, tag),
            Self::Chacha20Poly1305(key) => key.decrypt(nonce, aad, payload, tag),
        }
    }
}

struct PacketKey {
    cipher: PacketCipher,
    iv: Iv,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

impl PacketKey {
    fn encrypt_packet(
        &self,
        nonce: Nonce,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        let mut tag = [0u8; TAG_LEN];
        self.cipher.encrypt(&nonce.0, header, payload, &mut tag);
        Ok(quic::Tag::from(&tag[..]))
    }

    fn decrypt_packet<'a>(
        &self,
        nonce: Nonce,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let cipher_len = payload
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(Error::DecryptError)?;
        let (cipher, tag) = payload.split_at_mut(cipher_len);

        self.cipher
            .decrypt(&nonce.0, header, cipher, tag)
            .map_err(|_| Error::DecryptError)?;

        Ok(cipher)
    }
}

impl quic::PacketKey for PacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        self.encrypt_packet(Nonce::new(&self.iv, packet_number), header, payload)
    }

    fn encrypt_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        self.encrypt_packet(
            Nonce::for_path(path_id, &self.iv, packet_number),
            header,
            payload,
        )
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        self.decrypt_packet(Nonce::new(&self.iv, packet_number), header, payload)
    }

    fn decrypt_in_place_for_path<'a>(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        self.decrypt_packet(
            Nonce::for_path(path_id, &self.iv, packet_number),
            header,
            payload,
        )
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality_limit
    }

    fn integrity_limit(&self) -> u64 {
        self.integrity_limit
    }
}

enum HeaderProtectionCipher {
    Aes(Box<AesHeaderProtection>),
    ChaCha20(ChaCha20HeaderProtection),
}

impl HeaderProtectionCipher {
    fn encrypt_in_place(
        &self,
        sample: &[u8; 16],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), graviola::Error> {
        match self {
            Self::Aes(key) => key.encrypt_in_place(sample, first, packet_number),
            Self::ChaCha20(key) => key.encrypt_in_place(sample, first, packet_number),
        }
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8; 16],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), graviola::Error> {
        match self {
            Self::Aes(key) => key.decrypt_in_place(sample, first, packet_number),
            Self::ChaCha20(key) => key.decrypt_in_place(sample, first, packet_number),
        }
    }
}

struct HeaderProtectionKey(HeaderProtectionCipher);

impl quic::HeaderProtectionKey for HeaderProtectionKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        let sample = sample
            .try_into()
            .map_err(|_| Error::General("sample of invalid length".into()))?;
        check_packet_number_len(packet_number)?;

        self.0
            .encrypt_in_place(sample, first, packet_number)
            .map_err(|_| Error::General("packet number shorter than header declares".into()))
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        let sample = sample
            .try_into()
            .map_err(|_| Error::General("sample of invalid length".into()))?;
        check_packet_number_len(packet_number)?;

        self.0
            .decrypt_in_place(sample, first, packet_number)
            .map_err(|_| Error::General("packet number shorter than header declares".into()))
    }

    fn sample_len(&self) -> usize {
        16
    }
}

/// RFC9000 section 17.1 allows packet numbers to be encoded in at most four
/// bytes.
fn check_packet_number_len(packet_number: &[u8]) -> Result<(), Error> {
    if packet_number.len() > 4 {
        return Err(Error::General("packet number too long".into()));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::cipher::{AeadKey, Iv};
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
    };
    use rustls::quic::{Algorithm, KeyChange, Keys, Version};
    use rustls::{
        DigitallySignedStruct, Error, Side, SignatureScheme, SupportedCipherSuite, Tls13CipherSuite,
    };

    use super::*;

    const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    // RFC9001 appendix A.2.
    const CLIENT_PAYLOAD: &str = concat!(
        "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868",
        "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578",
        "616d706c652e636f6dff01000100000a00080006001d00170018001000070005",
        "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba",
        "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400",
        "0d0010000e0403050306030203080408050806002d00020101001c0002400100",
        "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000",
        "75300901100f088394c8f03e51570806048000ffff",
    );
    const CLIENT_HEADER: &str = "c300000001088394c8f03e5157080000449e00000002";
    const CLIENT_PACKET: &str = concat!(
        "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11",
        "d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399",
        "1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c",
        "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212",
        "30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5",
        "457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208",
        "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec",
        "4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3",
        "485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db",
        "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c",
        "7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8",
        "9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556",
        "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74",
        "68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a",
        "c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00",
        "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632",
        "291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964",
        "25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd",
        "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff",
        "ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198",
        "e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd",
        "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73",
        "203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f",
        "cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e",
        "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade",
        "a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047",
        "90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2",
        "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4",
        "40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0",
        "6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e",
        "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0",
        "be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400",
        "54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab",
        "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9",
        "f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4",
        "056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064",
        "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241",
        "e221af44860018ab0856972e194cd934",
    );

    // RFC9001 appendix A.3.
    const SERVER_PAYLOAD: &str = concat!(
        "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739",
        "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94",
        "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00",
        "020304",
    );
    const SERVER_HEADER: &str = "c1000000010008f067a5502a4262b50040750001";
    const SERVER_PACKET: &str = concat!(
        "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a",
        "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3",
        "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84",
        "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4",
        "2158407dd074ee",
    );

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(s.len() % 2, 0, "odd number of hex digits");
        s.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn tls13(suite: SupportedCipherSuite) -> &'static Tls13CipherSuite {
        match suite {
            SupportedCipherSuite::Tls13(inner) => inner,
            SupportedCipherSuite::Tls12(_) => panic!("not a TLS1.3 suite"),
        }
    }

    fn initial_keys(suite: SupportedCipherSuite, side: Side) -> Keys {
        let suite = tls13(suite);
        Keys::initial(
            Version::V1,
            suite,
            suite.quic.expect("suite supports QUIC"),
            &DCID,
            side,
        )
    }

    fn hp_apply(
        hp: &dyn quic::HeaderProtectionKey,
        sample: &[u8; 16],
        header: &mut [u8],
        pn_len: usize,
    ) {
        let pn_offset = header.len() - pn_len;
        let (first, rest) = header.split_at_mut(1);
        hp.encrypt_in_place(sample, &mut first[0], &mut rest[pn_offset - 1..])
            .unwrap();
    }

    fn hp_remove(
        hp: &dyn quic::HeaderProtectionKey,
        sample: &[u8; 16],
        header: &mut [u8],
        pn_len: usize,
    ) {
        let pn_offset = header.len() - pn_len;
        let (first, rest) = header.split_at_mut(1);
        hp.decrypt_in_place(sample, &mut first[0], &mut rest[pn_offset - 1..])
            .unwrap();
    }

    #[test]
    fn rfc9001_client_initial() {
        let suite = crate::suites::TLS13_AES_128_GCM_SHA256;

        let mut header = unhex(CLIENT_HEADER);
        let mut payload = unhex(CLIENT_PAYLOAD);
        payload.resize(1162, 0);

        let keys = initial_keys(suite, Side::Client);
        let tag = keys
            .local
            .packet
            .encrypt_in_place(2, &header, &mut payload)
            .unwrap();
        payload.extend_from_slice(tag.as_ref());

        let sample: [u8; 16] = payload[..16].try_into().unwrap();
        hp_apply(keys.local.header.as_ref(), &sample, &mut header, 4);

        let mut packet = header;
        packet.extend_from_slice(&payload);
        assert_eq!(packet, unhex(CLIENT_PACKET));

        // Now remove protection and decrypt using the server's initial keys.
        let server = initial_keys(suite, Side::Server);
        let mut packet = unhex(CLIENT_PACKET);
        let (header, payload) = packet.split_at_mut(22);
        let sample: [u8; 16] = payload[..16].try_into().unwrap();
        hp_remove(server.remote.header.as_ref(), &sample, header, 4);

        let plain = server
            .remote
            .packet
            .decrypt_in_place(2, header, payload)
            .unwrap();

        let mut expected = unhex(CLIENT_PAYLOAD);
        expected.resize(1162, 0);
        assert_eq!(plain, &expected[..]);
    }

    #[test]
    fn rfc9001_server_initial() {
        let suite = crate::suites::TLS13_AES_128_GCM_SHA256;

        let mut header = unhex(SERVER_HEADER);
        let mut payload = unhex(SERVER_PAYLOAD);

        let keys = initial_keys(suite, Side::Server);
        let tag = keys
            .local
            .packet
            .encrypt_in_place(1, &header, &mut payload)
            .unwrap();
        payload.extend_from_slice(tag.as_ref());

        let sample: [u8; 16] = payload[2..18].try_into().unwrap();
        hp_apply(keys.local.header.as_ref(), &sample, &mut header, 2);

        let mut packet = header;
        packet.extend_from_slice(&payload);
        assert_eq!(packet, unhex(SERVER_PACKET));

        // Now remove protection and decrypt using the client's initial keys.
        let client = initial_keys(suite, Side::Client);
        let mut packet = unhex(SERVER_PACKET);
        let (header, payload) = packet.split_at_mut(20);
        let sample: [u8; 16] = payload[2..18].try_into().unwrap();
        hp_remove(client.remote.header.as_ref(), &sample, header, 2);

        let plain = client
            .remote
            .packet
            .decrypt_in_place(1, header, payload)
            .unwrap();
        assert_eq!(plain, &unhex(SERVER_PAYLOAD)[..]);
    }

    #[test]
    fn rfc9001_chacha20_short_header() {
        // RFC9001 appendix A.5.
        let key = unhex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8");
        let iv = unhex("e0459b3474bdd0e44a41c144");
        let hp_key = unhex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4");
        let expected = unhex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");

        let key: [u8; 32] = key.try_into().unwrap();
        let iv: [u8; 12] = iv.try_into().unwrap();
        let hp_key: [u8; 32] = hp_key.try_into().unwrap();

        let packet = CHACHA20_POLY1305.packet_key(AeadKey::from(key), Iv::from(iv));
        let hp = CHACHA20_POLY1305.header_protection_key(AeadKey::from(hp_key));

        let mut header = vec![0x42, 0x00, 0xbf, 0xf4];
        let mut payload = vec![0x01];
        let tag = packet
            .encrypt_in_place(654_360_564, &header, &mut payload)
            .unwrap();
        payload.extend_from_slice(tag.as_ref());

        let sample: [u8; 16] = payload[1..17].try_into().unwrap();
        hp_apply(hp.as_ref(), &sample, &mut header, 3);

        let mut protected = header;
        protected.extend_from_slice(&payload);
        assert_eq!(protected, expected);

        // Now remove protection and decrypt.
        let mut protected = expected;
        let (header, payload) = protected.split_at_mut(4);
        let sample: [u8; 16] = payload[1..17].try_into().unwrap();
        hp_remove(hp.as_ref(), &sample, header, 3);
        let plain = packet
            .decrypt_in_place(654_360_564, header, payload)
            .unwrap();
        assert_eq!(plain, [0x01]);
    }

    fn roundtrip(alg: &dyn quic::Algorithm, key: [u8; 32], iv: [u8; 12]) {
        let packet = alg.packet_key(AeadKey::from(key), Iv::from(iv));
        let hp = alg.header_protection_key(AeadKey::from(key));

        let header = [0x42, 0x11, 0x22, 0x33];
        let mut payload = b"hello quic".to_vec();
        let tag = packet.encrypt_in_place(42, &header, &mut payload).unwrap();
        payload.extend_from_slice(tag.as_ref());

        let sample: [u8; 16] = payload[1..17].try_into().unwrap();

        let mut protected_header = header;
        hp_apply(hp.as_ref(), &sample, &mut protected_header, 3);
        assert_ne!(protected_header, header);

        hp_remove(hp.as_ref(), &sample, &mut protected_header, 3);
        assert_eq!(protected_header, header);

        let plain = packet
            .decrypt_in_place(42, &protected_header, &mut payload)
            .unwrap();
        assert_eq!(plain, b"hello quic");
    }

    #[test]
    fn aes256_gcm_roundtrip() {
        roundtrip(&AES_256_GCM, [0x11; 32], [0x22; 12]);
    }

    #[test]
    fn chacha20_poly1305_roundtrip() {
        roundtrip(&CHACHA20_POLY1305, [0x33; 32], [0x44; 12]);
    }

    #[test]
    fn header_protection_rejects_bad_input() {
        let hp = AES_256_GCM.header_protection_key(AeadKey::from([0u8; 32]));
        let mut first = 0x42;

        assert!(
            hp.encrypt_in_place(&[0u8; 15], &mut first, &mut [0u8; 4])
                .is_err()
        );
        assert!(
            hp.encrypt_in_place(&[0u8; 16], &mut first, &mut [0u8; 5])
                .is_err()
        );
        assert!(
            hp.decrypt_in_place(&[0u8; 15], &mut first, &mut [0u8; 4])
                .is_err()
        );
        assert!(
            hp.decrypt_in_place(&[0u8; 16], &mut first, &mut [0u8; 5])
                .is_err()
        );

        // A four-byte packet number is the maximum permitted.
        assert!(
            hp.encrypt_in_place(&[0u8; 16], &mut first, &mut [0u8; 4])
                .is_ok()
        );
    }

    #[derive(Debug)]
    struct NoVerify;

    impl ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &crate::verify::ALGORITHMS)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &crate::verify::ALGORITHMS)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            crate::verify::ALGORITHMS.supported_schemes()
        }
    }

    fn provider(suite: SupportedCipherSuite) -> Arc<rustls::crypto::CryptoProvider> {
        let mut provider = crate::default_provider();
        provider.cipher_suites = vec![suite];
        Arc::new(provider)
    }

    fn client_config(provider: Arc<rustls::crypto::CryptoProvider>) -> Arc<rustls::ClientConfig> {
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify))
                .with_no_client_auth(),
        )
    }

    fn server_config(provider: Arc<rustls::crypto::CryptoProvider>) -> Arc<rustls::ServerConfig> {
        // Throwaway self-signed certificate for localhost; the client side
        // uses `NoVerify` in these tests.
        let cert = CertificateDer::from(include_bytes!("testdata/server-cert.der").to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("testdata/server-key.der").to_vec(),
        ));

        Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        )
    }

    fn quic_handshake(suite: SupportedCipherSuite) {
        let provider = provider(suite);
        let name = ServerName::try_from("localhost".to_string()).unwrap();

        let mut client = quic::ClientConnection::new(
            client_config(provider.clone()),
            Version::V1,
            name,
            Vec::new(),
        )
        .unwrap();
        let mut server =
            quic::ServerConnection::new(server_config(provider), Version::V1, Vec::new()).unwrap();

        let mut saw_handshake_keys = false;
        let mut client_one_rtt = None;
        let mut server_one_rtt = None;

        for _ in 0..20 {
            let mut buf = Vec::new();
            if let Some(change) = client.write_hs(&mut buf) {
                match change {
                    KeyChange::Handshake { .. } => saw_handshake_keys = true,
                    KeyChange::OneRtt { keys, .. } => client_one_rtt = Some(keys),
                }
            }
            if !buf.is_empty() {
                server.read_hs(&buf).unwrap();
            }

            let mut buf = Vec::new();
            if let Some(change) = server.write_hs(&mut buf) {
                match change {
                    KeyChange::Handshake { .. } => saw_handshake_keys = true,
                    KeyChange::OneRtt { keys, .. } => server_one_rtt = Some(keys),
                }
            }
            if !buf.is_empty() {
                client.read_hs(&buf).unwrap();
            }

            if !client.is_handshaking()
                && !server.is_handshaking()
                && client_one_rtt.is_some()
                && server_one_rtt.is_some()
            {
                break;
            }
        }

        assert!(!client.is_handshaking(), "client handshake stalled");
        assert!(!server.is_handshaking(), "server handshake stalled");
        assert!(saw_handshake_keys, "no handshake keys were produced");

        let client_keys = client_one_rtt.expect("client 1-RTT keys");
        let server_keys = server_one_rtt.expect("server 1-RTT keys");

        // Exercise the 1-RTT keys in both directions.
        let header = vec![0x42, 0xaa, 0xbb, 0xcc];
        let mut payload = b"ping".to_vec();
        let tag = client_keys
            .local
            .packet
            .encrypt_in_place(7, &header, &mut payload)
            .unwrap();
        payload.extend_from_slice(tag.as_ref());

        let sample: [u8; 16] = payload[1..17].try_into().unwrap();
        let mut protected_header = header.clone();
        hp_apply(
            client_keys.local.header.as_ref(),
            &sample,
            &mut protected_header,
            3,
        );
        hp_remove(
            server_keys.remote.header.as_ref(),
            &sample,
            &mut protected_header,
            3,
        );
        assert_eq!(protected_header, header);

        let plain = server_keys
            .remote
            .packet
            .decrypt_in_place(7, &protected_header, &mut payload)
            .unwrap();
        assert_eq!(plain, b"ping");
    }

    #[test]
    fn all_tls13_suites_support_quic() {
        for suite in [
            crate::suites::TLS13_AES_128_GCM_SHA256,
            crate::suites::TLS13_AES_256_GCM_SHA384,
            crate::suites::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            assert!(tls13(suite).quic.is_some());
        }
    }

    #[test]
    fn quic_handshake_aes128() {
        quic_handshake(crate::suites::TLS13_AES_128_GCM_SHA256);
    }

    #[test]
    fn quic_handshake_aes256() {
        quic_handshake(crate::suites::TLS13_AES_256_GCM_SHA384);
    }

    #[test]
    fn quic_handshake_chacha20() {
        quic_handshake(crate::suites::TLS13_CHACHA20_POLY1305_SHA256);
    }
}
