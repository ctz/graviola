use std::fs::File;
use std::io::BufReader;

use graviola::Error;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use graviola::aead::{AesGcm, ChaCha20Poly1305, XChaCha20Poly1305};
use graviola::hashing::hmac::Hmac;
use graviola::hashing::{Sha256, Sha384, Sha512};
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use graviola::key_agreement::{mlkem768, mlkem1024, p256, p384, x25519};
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use graviola::signing::{ecdsa, eddsa, rsa};
use serde::Deserialize;

#[derive(Deserialize, Debug)]
struct TestFile {
    #[serde(rename(deserialize = "testGroups"))]
    groups: Vec<TestGroup>,
}

#[derive(Deserialize, Debug)]
struct TestGroup {
    #[serde(rename(deserialize = "type"))]
    typ: String,

    #[serde(default, rename(deserialize = "publicKey"))]
    public_key: PublicKey,

    #[serde(default, rename(deserialize = "publicKeyAsn"), with = "hex::serde")]
    public_key_asn: Vec<u8>,

    #[serde(default, rename(deserialize = "publicKeyDer"), with = "hex::serde")]
    public_key_der: Vec<u8>,

    #[serde(default)]
    sha: String,

    #[serde(default, rename(deserialize = "mgfSha"))]
    mgf_sha: String,

    #[serde(default, rename(deserialize = "sLen"))]
    salt_len: usize,

    tests: Vec<Test>,
}

#[derive(Deserialize, Debug)]
struct Test {
    #[serde(rename(deserialize = "tcId"))]
    #[allow(unused)] // for Debug
    id: usize,
    #[allow(unused)] // for Debug
    comment: Option<String>,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(default, with = "hex::serde", alias = "K")]
    key: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    msg: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    tag: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    sig: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    private: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    public: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    shared: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    ct: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    aad: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    iv: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    seed: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    ek: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    dk: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    m: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    c: Vec<u8>,
    result: ExpectedResult,
}

impl Test {
    fn has_flag(&self, s: &str) -> bool {
        self.flags.contains(&s.to_string())
    }
}

#[derive(Deserialize, Debug, Default)]
struct PublicKey {
    #[serde(default, with = "hex::serde")]
    uncompressed: Vec<u8>,
}

#[derive(Copy, Clone, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
enum ExpectedResult {
    Valid,
    Invalid,
    Acceptable,
}

struct Summary {
    started: usize,
    skipped: usize,
    in_test: bool,
}

impl Summary {
    fn new() -> Self {
        Self {
            started: 0,
            skipped: 0,
            in_test: false,
        }
    }

    fn group(&mut self, group: &TestGroup) {
        println!("  group: {:?}", group.typ);
        self.in_test = false;
    }

    fn start(&mut self, test: &Test) {
        println!("    test {}:", test.id);
        self.started += 1;
        self.in_test = true;
    }

    fn skipped(&mut self, why: &str) {
        if self.in_test {
            println!("      skipped: {why}");
            self.skipped += 1;
            self.in_test = false;
        } else {
            println!("    skipped group: {why}");
        }
    }
}

impl Drop for Summary {
    fn drop(&mut self) {
        let passed = self.started - self.skipped;
        println!(
            "DONE: started {} passed {} skipped {}",
            self.started, passed, self.skipped
        );
        assert_ne!(self.started, self.skipped, "all tests were skipped");
    }
}

#[test]
fn hmac_sha256_tests() {
    let data_file = File::open("../thirdparty/wycheproof/testvectors_v1/hmac_sha256_test.json")
        .expect("failed to open data file");

    let reader = BufReader::new(data_file);
    let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
    let mut summary = Summary::new();

    for group in tests.groups {
        summary.group(&group);
        for test in group.tests {
            summary.start(&test);

            let mut ctx = Hmac::<Sha256>::new(test.key);
            ctx.update(test.msg);
            let result = match test.tag.len() {
                32 => ctx.verify(&test.tag),
                16 => match ctx.finish().truncated_ct_equal::<16>(&test.tag) {
                    true => Ok(()),
                    false => Err(Error::BadSignature),
                },
                _ => todo!("unhandled truncated hmac"),
            };

            match (test.result, result) {
                (ExpectedResult::Valid, Ok(())) => {}
                (ExpectedResult::Invalid, Err(Error::BadSignature)) => {}
                _ => panic!("expected {:?} got {:?}", test.result, result),
            }
        }
    }
}

#[test]
fn hmac_sha384_tests() {
    let data_file = File::open("../thirdparty/wycheproof/testvectors_v1/hmac_sha384_test.json")
        .expect("failed to open data file");

    let reader = BufReader::new(data_file);
    let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
    let mut summary = Summary::new();

    for group in tests.groups {
        summary.group(&group);
        for test in group.tests {
            summary.start(&test);

            let mut ctx = Hmac::<Sha384>::new(test.key);
            ctx.update(test.msg);
            let result = match test.tag.len() {
                48 => ctx.verify(&test.tag),
                24 => match ctx.finish().truncated_ct_equal::<24>(&test.tag) {
                    true => Ok(()),
                    false => Err(Error::BadSignature),
                },
                _ => todo!("unhandled truncated hmac"),
            };

            match (test.result, result) {
                (ExpectedResult::Valid, Ok(())) => {}
                (ExpectedResult::Invalid, Err(Error::BadSignature)) => {}
                _ => panic!("expected {:?} got {:?}", test.result, result),
            }
        }
    }
}

#[test]
fn hmac_sha512_tests() {
    let data_file = File::open("../thirdparty/wycheproof/testvectors_v1/hmac_sha512_test.json")
        .expect("failed to open data file");

    let reader = BufReader::new(data_file);
    let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
    let mut summary = Summary::new();

    for group in tests.groups {
        summary.group(&group);

        for test in group.tests {
            summary.start(&test);

            let mut ctx = Hmac::<Sha512>::new(test.key);
            ctx.update(test.msg);
            let result = match test.tag.len() {
                64 => ctx.verify(&test.tag),
                32 => match ctx.finish().truncated_ct_equal::<32>(&test.tag) {
                    true => Ok(()),
                    false => Err(Error::BadSignature),
                },
                _ => todo!("unhandled truncated hmac"),
            };

            match (test.result, result) {
                (ExpectedResult::Valid, Ok(())) => {}
                (ExpectedResult::Invalid, Err(Error::BadSignature)) => {}
                _ => panic!("expected {:?} got {:?}", test.result, result),
            }
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn test_verify_ecdsa_p256() {
    for file in [
        "ecdsa_secp256r1_sha256_p1363_test.json",
        "ecdsa_secp256r1_sha256_test.json",
        "ecdsa_secp256r1_sha512_p1363_test.json",
        "ecdsa_secp256r1_sha512_test.json",
    ] {
        let data_file = File::open(format!("../thirdparty/wycheproof/testvectors_v1/{file}"))
            .unwrap_or_else(|_| panic!("failed to open data file {}", file));

        let reader = BufReader::new(data_file);
        let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
        let mut summary = Summary::new();

        for group in tests.groups {
            summary.group(&group);

            let public_key = ecdsa::VerifyingKey::<ecdsa::P256>::from_x962_uncompressed(
                &group.public_key.uncompressed,
            )
            .unwrap();

            for test in group.tests {
                summary.start(&test);

                let result = match (group.typ.as_ref(), group.sha.as_ref()) {
                    ("EcdsaP1363Verify", "SHA-256") => {
                        public_key.verify::<Sha256>(&[&test.msg], &test.sig)
                    }
                    ("EcdsaVerify", "SHA-256") => {
                        public_key.verify_asn1::<Sha256>(&[&test.msg], &test.sig)
                    }
                    ("EcdsaP1363Verify", "SHA-512") => {
                        public_key.verify::<Sha512>(&[&test.msg], &test.sig)
                    }
                    ("EcdsaVerify", "SHA-512") => {
                        public_key.verify_asn1::<Sha512>(&[&test.msg], &test.sig)
                    }
                    _ => todo!("other ecdsa hashes"),
                };

                match (test.result, result) {
                    (ExpectedResult::Valid, Ok(())) => {}
                    (
                        ExpectedResult::Invalid,
                        Err(Error::BadSignature) | Err(Error::WrongLength),
                    ) => {}
                    _ => panic!("expected {:?} got {:?}", test.result, result),
                }
            }
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn test_verify_ecdsa_p384() {
    for file in [
        "ecdsa_secp384r1_sha256_test.json",
        "ecdsa_secp384r1_sha384_p1363_test.json",
        "ecdsa_secp384r1_sha384_test.json",
        "ecdsa_secp384r1_sha512_p1363_test.json",
        "ecdsa_secp384r1_sha512_test.json",
    ] {
        let data_file = File::open(format!("../thirdparty/wycheproof/testvectors_v1/{file}"))
            .expect("failed to open data file");

        let reader = BufReader::new(data_file);
        let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
        let mut summary = Summary::new();

        for group in tests.groups {
            summary.group(&group);

            let public_key = ecdsa::VerifyingKey::<ecdsa::P384>::from_x962_uncompressed(
                &group.public_key.uncompressed,
            )
            .unwrap();

            for test in group.tests {
                summary.start(&test);

                let result = match (group.typ.as_ref(), group.sha.as_ref()) {
                    ("EcdsaVerify", "SHA-256") => {
                        public_key.verify_asn1::<Sha256>(&[&test.msg], &test.sig)
                    }
                    ("EcdsaP1363Verify", "SHA-384") => {
                        public_key.verify::<Sha384>(&[&test.msg], &test.sig)
                    }
                    ("EcdsaVerify", "SHA-384") => {
                        public_key.verify_asn1::<Sha384>(&[&test.msg], &test.sig)
                    }
                    ("EcdsaP1363Verify", "SHA-512") => {
                        public_key.verify::<Sha512>(&[&test.msg], &test.sig)
                    }
                    ("EcdsaVerify", "SHA-512") => {
                        public_key.verify_asn1::<Sha512>(&[&test.msg], &test.sig)
                    }
                    _ => todo!("other ecdsa hashes"),
                };

                match (test.result, result) {
                    (ExpectedResult::Valid, Ok(())) => {}
                    (
                        ExpectedResult::Invalid,
                        Err(Error::BadSignature) | Err(Error::WrongLength),
                    ) => {}
                    _ => panic!("expected {:?} got {:?}", test.result, result),
                }
            }
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn test_ecdh_p256() {
    let data_file =
        File::open("../thirdparty/wycheproof/testvectors_v1/ecdh_secp256r1_ecpoint_test.json")
            .expect("failed to open data file");

    let reader = BufReader::new(data_file);
    let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
    let mut summary = Summary::new();

    for group in tests.groups {
        summary.group(&group);

        for test in group.tests {
            summary.start(&test);

            let private = p256::StaticPrivateKey::from_bytes(&test.private).unwrap();
            let result = p256::PublicKey::from_x962_uncompressed(&test.public)
                .and_then(|pubkey| private.diffie_hellman(&pubkey));

            // unsupported test cases
            if test.has_flag("CompressedPublic") || test.has_flag("CompressedPoint") {
                assert_eq!(result.err(), Some(Error::NotUncompressed));
                summary.skipped("no support for point compression");
                continue;
            }

            match (test.result, &result) {
                (ExpectedResult::Valid, Ok(shared)) => assert_eq!(&shared.0[..], &test.shared),
                (ExpectedResult::Invalid, Err(Error::NotOnCurve))
                    if test.has_flag("InvalidCurveAttack") => {}
                (ExpectedResult::Invalid, Err(Error::WrongLength))
                    if test.has_flag("InvalidEncoding") => {}
                _ => panic!("expected {:?} got {:?}", test.result, result.err()),
            }
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn test_ecdh_p384() {
    let data_file =
        File::open("../thirdparty/wycheproof/testvectors_v1/ecdh_secp384r1_ecpoint_test.json")
            .expect("failed to open data file");

    let reader = BufReader::new(data_file);
    let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
    let mut summary = Summary::new();

    for group in tests.groups {
        summary.group(&group);

        for test in group.tests {
            summary.start(&test);

            let private = p384::StaticPrivateKey::from_bytes(&test.private).unwrap();
            let result = p384::PublicKey::from_x962_uncompressed(&test.public)
                .and_then(|pubkey| private.diffie_hellman(&pubkey));

            // unsupported test cases
            if test.has_flag("CompressedPublic") || test.has_flag("CompressedPoint") {
                assert_eq!(result.err(), Some(Error::NotUncompressed));
                summary.skipped("no support for point compression");
                continue;
            }

            match (test.result, &result) {
                (ExpectedResult::Valid, Ok(shared)) => assert_eq!(&shared.0[..], &test.shared),
                (ExpectedResult::Invalid, Err(Error::NotOnCurve))
                    if test.has_flag("InvalidCurveAttack") => {}
                (ExpectedResult::Invalid, Err(Error::WrongLength))
                    if test.has_flag("InvalidEncoding") => {}
                _ => panic!("expected {:?} got {:?}", test.result, result.err()),
            }
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn test_ecdh_x25519() {
    let data_file = File::open("../thirdparty/wycheproof/testvectors_v1/x25519_test.json")
        .expect("failed to open data file");

    let reader = BufReader::new(data_file);
    let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
    let mut summary = Summary::new();

    for group in tests.groups {
        summary.group(&group);

        for test in group.tests {
            summary.start(&test);

            let private = x25519::StaticPrivateKey::try_from_slice(&test.private).unwrap();
            let result = x25519::PublicKey::try_from_slice(&test.public)
                .and_then(|pubkey| private.diffie_hellman(&pubkey));
            match (test.result, &result) {
                (ExpectedResult::Acceptable, Err(Error::NotOnCurve))
                    if test.has_flag("ZeroSharedSecret") => {}
                (ExpectedResult::Valid | ExpectedResult::Acceptable, Ok(shared)) => {
                    assert_eq!(&shared.0[..], &test.shared)
                }
                _ => panic!("expected {:?} got {:?}", test.result, result.err()),
            }
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn test_aes_gcm() {
    let data_file = File::open("../thirdparty/wycheproof/testvectors_v1/aes_gcm_test.json")
        .expect("failed to open data file");

    let reader = BufReader::new(data_file);
    let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
    let mut summary = Summary::new();

    for group in tests.groups {
        summary.group(&group);

        for test in group.tests {
            summary.start(&test);

            if test.key.len() == 24 {
                summary.skipped("aes-192 not supported");
                continue;
            }

            let ctx = AesGcm::new(&test.key);
            let nonce = match test.iv.len() {
                12 => test.iv.try_into().unwrap(),
                _ => {
                    summary.skipped("gcm nonces must be 96 bits");
                    continue;
                }
            };

            // try decrypt
            let mut msg = test.ct.clone();
            let result = ctx.decrypt(&nonce, &test.aad, &mut msg, &test.tag);

            match (test.result, &result) {
                (ExpectedResult::Valid, Ok(())) => {
                    assert_eq!(msg, test.msg);
                }
                (ExpectedResult::Invalid, Err(Error::DecryptFailed)) => {}
                _ => panic!("expected {:?} got {:?}", test.result, result.err()),
            }

            // and encrypt
            let mut ct = test.msg.clone();
            let mut tag = [0u8; 16];

            ctx.encrypt(&nonce, &test.aad, &mut ct, &mut tag);

            if test.result == ExpectedResult::Valid {
                assert_eq!(ct, test.ct);
                assert_eq!(&tag, &test.tag[..]);
            }
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn test_aes_gmac() {
    let data_file = File::open("../thirdparty/wycheproof/testvectors_v1/aes_gmac_test.json")
        .expect("failed to open data file");

    let reader = BufReader::new(data_file);
    let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
    let mut summary = Summary::new();

    for group in tests.groups {
        summary.group(&group);

        for test in group.tests {
            summary.start(&test);

            if test.key.len() == 24 {
                summary.skipped("aes-192 not supported");
                continue;
            }

            let ctx = AesGcm::new(&test.key);
            let nonce = match test.iv.len() {
                12 => test.iv.try_into().unwrap(),
                _ => {
                    summary.skipped("gcm nonces must be 96 bits");
                    continue;
                }
            };

            // try decrypt
            let result = ctx.decrypt(&nonce, &test.msg, &mut [], &test.tag);

            match (test.result, &result) {
                (ExpectedResult::Valid, Ok(())) => {}
                (ExpectedResult::Invalid, Err(Error::DecryptFailed)) => {}
                _ => panic!("expected {:?} got {:?}", test.result, result.err()),
            }

            // and encrypt
            let mut tag = [0u8; 16];

            ctx.encrypt(&nonce, &test.msg, &mut [], &mut tag);

            if test.result == ExpectedResult::Valid {
                assert_eq!(&tag, &test.tag[..]);
            }
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn test_rsa_pkcs1_verify() {
    for file in &[
        "rsa_signature_2048_sha256_test.json",
        "rsa_signature_2048_sha384_test.json",
        "rsa_signature_2048_sha512_test.json",
        "rsa_signature_3072_sha256_test.json",
        "rsa_signature_3072_sha384_test.json",
        "rsa_signature_3072_sha512_test.json",
        "rsa_signature_4096_sha256_test.json",
        "rsa_signature_4096_sha384_test.json",
        "rsa_signature_4096_sha512_test.json",
        "rsa_signature_8192_sha256_test.json",
        "rsa_signature_8192_sha384_test.json",
        "rsa_signature_8192_sha512_test.json",
    ] {
        let data_file = File::open(format!("../thirdparty/wycheproof/testvectors_v1/{file}"))
            .expect("failed to open data file");
        println!("file: {data_file:?}");

        let reader = BufReader::new(data_file);
        let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
        let mut summary = Summary::new();

        for group in tests.groups {
            summary.group(&group);

            let key = rsa::VerifyingKey::from_pkcs1_der(&group.public_key_asn).unwrap();
            println!("key is {key:?}");

            for test in group.tests {
                summary.start(&test);

                let result = match group.sha.as_ref() {
                    "SHA-256" => key.verify_pkcs1_sha256(&test.sig, &test.msg),
                    "SHA-384" => key.verify_pkcs1_sha384(&test.sig, &test.msg),
                    "SHA-512" => key.verify_pkcs1_sha512(&test.sig, &test.msg),
                    other => panic!("unhandled sha {other:?}"),
                };

                match (test.result, &result) {
                    (ExpectedResult::Valid, Ok(())) => {}
                    (
                        ExpectedResult::Invalid | ExpectedResult::Acceptable,
                        Err(Error::BadSignature),
                    ) => {}
                    _ => panic!("expected {:?} got {:?}", test.result, result.err()),
                }
            }
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn test_rsa_pss_verify() {
    for file in &[
        "rsa_pss_2048_sha256_mgf1_32_test.json",
        "rsa_pss_2048_sha384_mgf1_48_test.json",
        "rsa_pss_3072_sha256_mgf1_32_test.json",
        "rsa_pss_4096_sha256_mgf1_32_test.json",
        "rsa_pss_4096_sha384_mgf1_48_test.json",
        "rsa_pss_4096_sha512_mgf1_64_test.json",
        "rsa_pss_misc_test.json",
    ] {
        let data_file = File::open(format!("../thirdparty/wycheproof/testvectors_v1/{file}"))
            .expect("failed to open data file");
        println!("file: {data_file:?}");

        let reader = BufReader::new(data_file);
        let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
        let mut summary = Summary::new();

        for group in tests.groups {
            summary.group(&group);

            let key = rsa::VerifyingKey::from_pkcs1_der(&group.public_key_asn).unwrap();
            println!("key is {key:?}");

            match (group.sha.as_ref(), group.mgf_sha.as_ref(), group.salt_len) {
                ("SHA-256", "SHA-256", 32) => {}
                ("SHA-384", "SHA-384", 48) => {}
                ("SHA-512", "SHA-512", 64) => {}
                other => {
                    summary.skipped(&format!(
                        "pss with sha={} mgf={} salt_len={} not supported",
                        other.0, other.1, other.2
                    ));
                    continue;
                }
            }

            for test in group.tests {
                summary.start(&test);

                let result = match group.sha.as_ref() {
                    "SHA-256" => key.verify_pss_sha256(&test.sig, &test.msg),
                    "SHA-384" => key.verify_pss_sha384(&test.sig, &test.msg),
                    "SHA-512" => key.verify_pss_sha512(&test.sig, &test.msg),
                    other => panic!("unhandled sha {other:?}"),
                };

                match (test.result, &result) {
                    (ExpectedResult::Valid, Ok(())) => {}
                    (
                        ExpectedResult::Invalid | ExpectedResult::Acceptable,
                        Err(Error::BadSignature),
                    ) => {}
                    _ => panic!("expected {:?} got {:?}", test.result, result.err()),
                }
            }
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn test_ed25519_verify() {
    let data_file = File::open("../thirdparty/wycheproof/testvectors_v1/ed25519_test.json")
        .expect("failed to open data file");
    println!("file: {data_file:?}");

    let reader = BufReader::new(data_file);
    let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
    let mut summary = Summary::new();

    for group in tests.groups {
        summary.group(&group);

        let key = eddsa::Ed25519VerifyingKey::from_spki_der(&group.public_key_der).unwrap();
        println!("key is {key:?}");

        for test in group.tests {
            summary.start(&test);

            let result = key.verify(&test.sig, &test.msg);
            match (test.result, result) {
                // "acceptable" cases are small- and mixed-order public keys
                (ExpectedResult::Valid | ExpectedResult::Acceptable, Ok(())) => {}
                (
                    ExpectedResult::Invalid | ExpectedResult::Acceptable,
                    Err(Error::BadSignature),
                ) => {}
                _ => panic!("expected {:?} got {:?}", test.result, result.err()),
            }
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn test_chacha20poly1305() {
    let data_file =
        File::open("../thirdparty/wycheproof/testvectors_v1/chacha20_poly1305_test.json")
            .expect("failed to open data file");

    let reader = BufReader::new(data_file);
    let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
    let mut summary = Summary::new();

    for group in tests.groups {
        summary.group(&group);

        for test in group.tests {
            summary.start(&test);

            if test.iv.len() != 12 {
                summary.skipped("chacha20_poly1305 nonce must be 96 bit");
                continue;
            }

            let ctx = ChaCha20Poly1305::new(test.key.try_into().unwrap());
            let nonce = test.iv.try_into().unwrap();

            // try decrypt
            let mut msg = test.ct.clone();
            let result = ctx.decrypt(&nonce, &test.aad, &mut msg, &test.tag);

            match (test.result, &result) {
                (ExpectedResult::Valid, Ok(())) => {
                    assert_eq!(msg, test.msg);
                }
                (ExpectedResult::Invalid, Err(Error::DecryptFailed)) => {}
                _ => panic!("expected {:?} got {:?}", test.result, result.err()),
            }

            // and encrypt
            let mut ct = test.msg.clone();
            let mut tag = [0u8; 16];

            ctx.encrypt(&nonce, &test.aad, &mut ct, &mut tag);

            if test.result == ExpectedResult::Valid {
                assert_eq!(ct, test.ct);
                assert_eq!(&tag, &test.tag[..]);
            }
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn test_xchacha20poly1305() {
    let data_file =
        File::open("../thirdparty/wycheproof/testvectors_v1/xchacha20_poly1305_test.json")
            .expect("failed to open data file");

    let reader = BufReader::new(data_file);
    let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
    let mut summary = Summary::new();

    for group in tests.groups {
        summary.group(&group);

        for test in group.tests {
            summary.start(&test);

            if test.iv.len() != 24 {
                summary.skipped("xchacha20_poly1305 nonce must be 192 bit");
                continue;
            }

            let ctx = XChaCha20Poly1305::new(test.key.try_into().unwrap());
            let nonce = test.iv.try_into().unwrap();

            // try decrypt
            let mut msg = test.ct.clone();
            let result = ctx.decrypt(&nonce, &test.aad, &mut msg, &test.tag);

            match (test.result, &result) {
                (ExpectedResult::Valid, Ok(())) => {
                    assert_eq!(msg, test.msg);
                }
                (ExpectedResult::Invalid, Err(Error::DecryptFailed)) => {}
                _ => panic!("expected {:?} got {:?}", test.result, result.err()),
            }

            // and encrypt
            let mut ct = test.msg.clone();
            let mut tag = [0u8; 16];

            ctx.encrypt(&nonce, &test.aad, &mut ct, &mut tag);

            if test.result == ExpectedResult::Valid {
                assert_eq!(ct, test.ct);
                assert_eq!(&tag, &test.tag[..]);
            }
        }
    }
}

/// Tests one ML-KEM parameter set against its three Wycheproof files.
macro_rules! mlkem_tests {
    (
        $module:ident,
        $file_prefix:literal,
        ek_len = $ek_len:literal,
        c_len = $c_len:literal,
        $keygen_test:ident,
        $encaps_test:ident,
        $kem_test:ident $(,)?
    ) => {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        #[test]
        fn $keygen_test() {
            let data_file = File::open(concat!(
                "../thirdparty/wycheproof/testvectors_v1/",
                $file_prefix,
                "_keygen_seed_test.json"
            ))
            .expect("failed to open data file");

            let reader = BufReader::new(data_file);
            let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
            let mut summary = Summary::new();

            for group in tests.groups {
                summary.group(&group);

                for test in group.tests {
                    summary.start(&test);

                    let decap = $module::DecapKey::keygen_internal(&test.seed.try_into().unwrap());
                    if test.result == ExpectedResult::Valid {
                        assert_eq!(decap.as_bytes().as_slice(), &test.dk);
                        assert_eq!(decap.encapsulation_key().as_bytes().as_slice(), &test.ek);
                    }
                }
            }
        }

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        #[test]
        fn $encaps_test() {
            let data_file = File::open(concat!(
                "../thirdparty/wycheproof/testvectors_v1/",
                $file_prefix,
                "_encaps_test.json"
            ))
            .expect("failed to open data file");

            let reader = BufReader::new(data_file);
            let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
            let mut summary = Summary::new();

            for group in tests.groups {
                summary.group(&group);

                for test in group.tests {
                    summary.start(&test);

                    let Ok(encap_array) = test.ek.try_into() else {
                        summary.skipped("ek wrong size");
                        continue;
                    };

                    let Ok(m_array) = test.m.try_into() else {
                        summary.skipped("m wrong size");
                        continue;
                    };

                    let r = $module::EncapKey::from_bytes(&encap_array)
                        .map(|encap| encap.encaps_internal($module::Message(m_array)));

                    match (test.result, r) {
                        (ExpectedResult::Valid, Ok((shared_secret, ciphertext))) => {
                            assert_eq!(&shared_secret.as_ref(), &test.key.as_slice());
                            assert_eq!(&ciphertext.as_ref(), &test.c.as_slice());
                        }
                        // Each invalid key has a coefficient that is not less than `q`,
                        // so it must fail the modulus check.
                        (ExpectedResult::Invalid, Err(_)) => {}
                        (expect, r) => panic!("unexpected: expected={expect:?} - ok={}", r.is_ok()),
                    }
                }
            }
        }

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        #[test]
        fn $kem_test() {
            let data_file = File::open(concat!(
                "../thirdparty/wycheproof/testvectors_v1/",
                $file_prefix,
                "_test.json"
            ))
            .expect("failed to open data file");

            let reader = BufReader::new(data_file);
            let tests: TestFile = serde_json::from_reader(reader).expect("invalid test JSON");
            let mut summary = Summary::new();

            for group in tests.groups {
                summary.group(&group);

                for test in group.tests {
                    summary.start(&test);

                    let Ok(seed_array) = test.seed.try_into() else {
                        summary.skipped("seed wrong size");
                        continue;
                    };

                    let Ok(c_array): Result<[u8; $c_len], _> = test.c.try_into() else {
                        summary.skipped("ciphertext wrong size");
                        continue;
                    };

                    let Ok(ek_array): Result<[u8; $ek_len], _> = test.ek.as_slice().try_into()
                    else {
                        summary.skipped("ek wrong size");
                        continue;
                    };

                    let decap = $module::DecapKey::keygen_internal(&seed_array);
                    let encap = $module::EncapKey::from_bytes(&ek_array);
                    let shared_secret = decap.decaps(&$module::Ciphertext::from(c_array));

                    match (test.result, encap) {
                        (ExpectedResult::Valid, Ok(encap)) => {
                            assert_eq!(&shared_secret.as_ref(), &test.key.as_slice());
                            assert_eq!(encap.as_bytes().as_slice(), &test.ek);
                        }
                        (ExpectedResult::Invalid, Err(_)) => {}

                        (expect, err) => {
                            panic!("unexpected: expected={expect:?} - err={:?}", err.err())
                        }
                    };
                }
            }
        }
    };
}

mlkem_tests!(
    mlkem768,
    "mlkem_768",
    ek_len = 1184,
    c_len = 1088,
    test_mlkem768_keygen,
    test_mlkem768_encaps,
    test_mlkem768,
);

mlkem_tests!(
    mlkem1024,
    "mlkem_1024",
    ek_len = 1568,
    c_len = 1568,
    test_mlkem1024_keygen,
    test_mlkem1024_encaps,
    test_mlkem1024,
);
