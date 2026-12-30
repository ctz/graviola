use graviola::key_agreement::{mlkem768, mlkem1024};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

#[derive(Debug)]
pub(super) struct MlKem768;

impl MlKem768 {
    pub(super) const ENCAPS_LEN: usize = 1184;
    pub(super) const CIPHERTEXT_LEN: usize = 1088;
}

impl SupportedKxGroup for MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let decaps_key =
            mlkem768::DecapKey::generate().map_err(|_| Error::FailedToGetRandomBytes)?;
        let encaps_key_bytes = decaps_key.encapsulation_key().as_bytes();

        Ok(Box::new(ActiveMlKem768 {
            decaps_key,
            encaps_key_bytes,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let client_share_array = client_share.try_into().map_err(|_| INVALID_KEY_SHARE)?;

        let encaps_key =
            mlkem768::EncapKey::from_bytes(client_share_array).map_err(|_| INVALID_KEY_SHARE)?;

        let (shared_secret, ciphertext) = encaps_key
            .encaps()
            .map_err(|_| Error::FailedToGetRandomBytes)?;

        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: Vec::from(ciphertext.as_ref()),
            secret: SharedSecret::from(shared_secret.as_ref().as_slice()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveMlKem768 {
    decaps_key: mlkem768::DecapKey,
    encaps_key_bytes: [u8; 1184],
}

impl ActiveKeyExchange for ActiveMlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let peer_pub_key_array: [u8; 1088] =
            peer_pub_key.try_into().map_err(|_| INVALID_KEY_SHARE)?;
        let ciphertext = mlkem768::Ciphertext::from(peer_pub_key_array);
        let shared_secret = self.decaps_key.decaps(&ciphertext);

        Ok(SharedSecret::from(shared_secret.as_ref().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.encaps_key_bytes
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }
}

#[derive(Debug)]
pub(super) struct MlKem1024;

impl MlKem1024 {
    pub(super) const ENCAPS_LEN: usize = 1568;
    pub(super) const CIPHERTEXT_LEN: usize = 1568;
}

impl SupportedKxGroup for MlKem1024 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let decaps_key =
            mlkem1024::DecapKey::generate().map_err(|_| Error::FailedToGetRandomBytes)?;
        let encaps_key_bytes = decaps_key.encapsulation_key().as_bytes();

        Ok(Box::new(ActiveMlKem1024 {
            decaps_key,
            encaps_key_bytes,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let client_share_array = client_share.try_into().map_err(|_| INVALID_KEY_SHARE)?;

        let encaps_key =
            mlkem1024::EncapKey::from_bytes(client_share_array).map_err(|_| INVALID_KEY_SHARE)?;

        let (shared_secret, ciphertext) = encaps_key
            .encaps()
            .map_err(|_| Error::FailedToGetRandomBytes)?;

        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: Vec::from(ciphertext.as_ref()),
            secret: SharedSecret::from(shared_secret.as_ref().as_slice()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM1024
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveMlKem1024 {
    decaps_key: mlkem1024::DecapKey,
    encaps_key_bytes: [u8; 1568],
}

impl ActiveKeyExchange for ActiveMlKem1024 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let peer_pub_key_array: [u8; 1568] =
            peer_pub_key.try_into().map_err(|_| INVALID_KEY_SHARE)?;
        let ciphertext = mlkem1024::Ciphertext::from(peer_pub_key_array);
        let shared_secret = self.decaps_key.decaps(&ciphertext);

        Ok(SharedSecret::from(shared_secret.as_ref().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.encaps_key_bytes
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM1024
    }
}

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

#[cfg(test)]
mod tests {
    use rustls::ProtocolVersion;

    use super::*;

    #[test]
    fn test_kx_mlkem768() {
        test_kx_mlkem(&MlKem768, NamedGroup::MLKEM768);
    }

    #[test]
    fn test_kx_mlkem1024() {
        test_kx_mlkem(&MlKem1024, NamedGroup::MLKEM1024);
    }

    fn test_kx_mlkem(key: &dyn SupportedKxGroup, name: NamedGroup) {
        // Create a private key and verify its metadata.
        assert_eq!(key.name(), name);
        assert_eq!(key.ffdhe_group(), None);
        assert!(!key.usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(key.usable_for_version(ProtocolVersion::TLSv1_3));
        assert_eq!(key.start().unwrap().group(), name);

        // A key exchange with an invalid peer public key should fail.
        assert!(key.start_and_complete(&[0u8]).is_err());

        // A key exchange with a valid peer public key should succeed.
        let active = key.start().unwrap();
        assert_eq!(active.ffdhe_group(), None);
        let peer_public_key = active.pub_key();
        assert!(key.start_and_complete(peer_public_key).is_ok());
    }
}
