#![allow(dead_code)] // Wired into NearbyConnection in Step 3+.

//! Long-term device identity.
//!
//! Equivalent to QuickDrop's `IdentityManager`: a persistent P-256 signing key
//! whose public key ID (first 6 bytes of SHA-256 over the serialized
//! `GenericPublicKey`) identifies this device in the trust store.

use std::path::{Path, PathBuf};

use p256::ecdsa::SigningKey;
use prost::Message;

use crate::crypto::{
    generate_p256_signing_key, hex_encode, private_key_bytes, public_key_generic, public_key_id,
    sign_der, signing_key_from_bytes, verifying_key, verifying_key_id,
};
use crate::error::{NearbyError, Result};
use crate::proto::nearby_sharing::PublicCertificate;
use crate::proto::secure_message::GenericPublicKey;
use crate::storage;

pub struct IdentityManager {
    signing_key: SigningKey,
    path: Option<PathBuf>,
}

impl IdentityManager {
    /// Loads the identity from `path`, generating and persisting a new key if
    /// none exists yet. Existing files that fail to load return an error
    /// instead of being silently overwritten.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        match Self::load(path)? {
            Some(manager) => Ok(manager),
            None => Self::create_at(path),
        }
    }

    pub fn load(path: &Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read(path).map_err(|e| {
            NearbyError::InputOutput(format!("failed to read identity {}: {e}", path.display()))
        })?;
        let plain = storage::unprotect(&raw)?;
        let signing_key = signing_key_from_bytes(&plain)?;
        Ok(Some(Self {
            signing_key,
            path: Some(path.to_path_buf()),
        }))
    }

    pub fn create_at(path: &Path) -> Result<Self> {
        let signing_key = generate_p256_signing_key();
        let manager = Self {
            signing_key,
            path: Some(path.to_path_buf()),
        };
        manager.persist()?;
        Ok(manager)
    }

    /// Generates a fresh in-memory identity (used by tests).
    pub fn ephemeral() -> Self {
        Self {
            signing_key: generate_p256_signing_key(),
            path: None,
        }
    }

    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        Self {
            signing_key,
            path: None,
        }
    }

    fn persist(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let protected = storage::protect(&private_key_bytes(&self.signing_key))?;
        storage::write_atomic(path, &protected)
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub fn verifying_key(&self) -> p256::ecdsa::VerifyingKey {
        verifying_key(&self.signing_key)
    }

    pub fn generic_public_key(&self) -> GenericPublicKey {
        public_key_generic(&self.verifying_key())
    }

    pub fn generic_public_key_data(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        self.generic_public_key()
            .encode(&mut buf)
            .map_err(|e| NearbyError::protocol(format!("failed to encode public key: {e}")))?;
        Ok(buf)
    }

    pub fn key_id_bytes(&self) -> [u8; 6] {
        public_key_id(&self.generic_public_key())
            .unwrap_or_else(|| verifying_key_id(&self.verifying_key()))
    }

    pub fn key_id_hex(&self) -> String {
        hex_encode(&self.key_id_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        sign_der(&self.signing_key, message)
    }

    pub fn public_certificate(&self) -> Result<PublicCertificate> {
        Ok(PublicCertificate {
            secret_id: Some(self.key_id_bytes().to_vec()),
            public_key: Some(self.generic_public_key_data()?),
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_or_create_persists_identity() {
        let dir =
            std::env::temp_dir().join(format!("quickdrop-identity-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("identity.bin");
        let first = IdentityManager::load_or_create(&path).unwrap();
        let second = IdentityManager::load_or_create(&path).unwrap();
        assert_eq!(first.key_id_hex(), second.key_id_hex());
        assert_eq!(first.generic_public_key(), second.generic_public_key());
        assert_eq!(first.key_id_hex().len(), 12);

        // File contents are DPAPI-protected, not the raw scalar.
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(&raw[..4], b"QDP1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn certificate_contains_key_id_and_public_key() {
        let id = IdentityManager::ephemeral();
        let cert = id.public_certificate().unwrap();
        assert_eq!(cert.secret_id.as_deref(), Some(&id.key_id_bytes()[..]));
        let parsed =
            crate::crypto::parse_public_key_bytes(cert.public_key.as_deref().unwrap()).unwrap();
        assert_eq!(parsed, id.verifying_key());
    }

    #[test]
    fn load_or_create_preserves_corrupt_existing_file() {
        let dir = std::env::temp_dir().join(format!(
            "quickdrop-identity-corrupt-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identity.bin");
        let corrupt = b"QDP1corrupt";
        std::fs::write(&path, corrupt).unwrap();

        assert!(IdentityManager::load_or_create(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), corrupt);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
